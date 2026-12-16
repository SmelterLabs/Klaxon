"""Regression tests for legacy pre-outbox SQLite migration and DB-outage call withholding.

Every effect is fake and local; pre-outbox SQLite databases are constructed inline.
"""
from contextlib import closing
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

_startup = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ["KLAXON_CONFIG_DIR"] = _startup.name
os.environ["KLAXON_DB_PATH"] = str(Path(_startup.name) / "startup.db")
os.environ["KLAXON_TOKEN_SECRET"] = ""

from broker import klaxon_broker as b
from broker import outbox as ob

SRC = {"source": "workstation", "max_tier": 5}

_LEGACY_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    source TEXT NOT NULL,
    sev_declared INTEGER NOT NULL,
    sev_effective INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT DEFAULT '',
    click_url TEXT,
    ack_required INTEGER DEFAULT 0,
    acked_at TEXT,
    acked_by TEXT,
    suppressed INTEGER DEFAULT 0,
    rules_applied TEXT DEFAULT '',
    delivered TEXT DEFAULT '',
    dedupe_key TEXT,
    retry_count INTEGER DEFAULT 0,
    last_retry_ts TEXT
);
"""


class _LegacyPreOutboxStore:
    """Minimal pre-outbox schema and delivery string semantics for migration tests."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.executescript(_LEGACY_SCHEMA)

    def post_t5_with_call_response(self, call_post_fn) -> dict:
        alert_id = secrets.token_hex(6)
        resp = call_post_fn("https://bridge.example.test/call")
        call_tok = "call" if getattr(resp, "status_code", 0) == 200 else "call-FAILED"
        delivered = f"discord,ntfy,{call_tok}"
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute(
                "INSERT INTO alerts(id,ts,source,sev_declared,sev_effective,title,ack_required,delivered)"
                " VALUES(?,datetime('now'),?,5,5,'review fixture',1,?)",
                (alert_id, SRC["source"], delivered),
            )
        return {"id": alert_id, "delivered": delivered.split(",")}

    def redeliver_empty_rows(self) -> list[str]:
        recovered: list[str] = []
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            rows = conn.execute(
                "SELECT id FROM alerts WHERE suppressed=0 AND acked_at IS NULL AND delivered=''"
            ).fetchall()
            for (aid,) in rows:
                conn.execute(
                    "UPDATE alerts SET delivered='ntfy,redelivered', retry_count=retry_count+1,"
                    " last_retry_ts=datetime('now') WHERE id=?",
                    (aid,),
                )
                recovered.append(aid)
        return recovered


class ReviewSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "alerts.db"
        config = patch.multiple(
            b.cfg,
            db_path=self.path,
            keys={"fixture": SRC},
            ack_key="fixture-renderer",
            public_ack_base="https://example.test",
            token_secret=None,
            rules=[],
            quiet_hours=None,
            action_routes=[],
            dedupe_window_min=30,
            call_enabled=True,
            call_provider="webhook",
            call_key="fixture-call",
            call_to_number="+15550000100",
            call_url="https://bridge.example.test/call",
            discord_webhook=None,
            redelivery_enabled=True,
            redelivery_max_attempts=20,
            redelivery_spacing_s=5,
            redelivery_window_min=60,
            escalation_enabled=True,
            escalation_after_min=3,
            escalation_deadline_min=60,
            escalation_retry_s=5,
            response_wait_s=0,
        )
        config.start()
        self.addCleanup(config.stop)
        self.now = time.time()
        clock = patch.object(b.outbox, "clock", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        for method in ("post", "get"):
            guard = patch.object(b.httpx, method, side_effect=AssertionError("unexpected external HTTP"))
            guard.start()
            self.addCleanup(guard.stop)
        self.addCleanup(b.outbox.stop)

    def legacy(self) -> _LegacyPreOutboxStore:
        return _LegacyPreOutboxStore(self.path)

    def q(self, sql, *args):
        with closing(sqlite3.connect(self.path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(sql, args).fetchall()

    def post(self, **kwargs):
        return b.post_alert(b.AlertIn(severity=5, title="review fixture", **kwargs), SRC)

    def test_control_legacy_schema_migrates_and_version_is_repeatable(self):
        self.legacy()
        self.assertEqual(self.q("PRAGMA user_version")[0][0], 0)
        self.assertNotIn("request_id", {r["name"] for r in self.q("PRAGMA table_info(alerts)")})
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("INSERT INTO alerts(id,ts,source,sev_declared,sev_effective,title,delivered)"
                         " VALUES('legacy',datetime('now'),'workstation',4,4,'old','discord,ntfy-FAILED')")
        b.init_db()
        first = [(r["leg"], r["state"]) for r in b.outbox.legs("legacy")]
        b.init_db()
        self.assertEqual([(r["leg"], r["state"]) for r in b.outbox.legs("legacy")], first)
        self.assertEqual(dict(first), {"discord": ob.SENT, "ntfy": ob.RETRY})
        self.assertEqual(self.q("PRAGMA user_version")[0][0], b.SCHEMA_VERSION)

    def test_legacy_500_after_carrier_acceptance_is_not_redialed_on_migration(self):
        legacy = self.legacy()
        accepted = []

        def accepted_but_proxy_error(*args, **kwargs):
            accepted.append("carrier accepted")
            return Mock(status_code=500, text="response lost after carrier accepted")

        receipt = legacy.post_t5_with_call_response(accepted_but_proxy_error)
        self.assertIn("call-FAILED", self.q("SELECT delivered FROM alerts")[0][0])
        b.init_db()
        migrated_call = dict(next(r for r in b.outbox.legs(receipt["id"]) if r["leg"] == "call"))

        def second_call(*args, **kwargs):
            accepted.append("carrier accepted again")
            return True

        with patch.object(b, "place_call", side_effect=second_call), \
                patch.object(b, "publish_ntfy", return_value=True):
            b.redeliver_failed()
        self.assertEqual(
            len(accepted), 1,
            f"legacy 500 was ambiguous but migration redialed; migrated call={migrated_call}",
        )

    def test_transient_result_write_failure_does_not_strand_the_delivery_forever(self):
        b.init_db()
        receipt_id = "write-failure"
        with b._tx() as conn:
            conn.execute("INSERT INTO alerts(id,ts,source,sev_declared,sev_effective,title)"
                         " VALUES(?,datetime('now'),'workstation',4,4,'write failure')", (receipt_id,))
            b.outbox.enqueue(conn, receipt_id, [ob.Leg("ntfy", self.now, self.now + 3600)])
        original_connect = b.outbox.connect
        fail_once = False
        calls = []

        def connect():
            nonlocal fail_once
            if fail_once:
                fail_once = False
                raise sqlite3.OperationalError("transient database lock writing result")
            return original_connect()

        def handler(*args):
            nonlocal fail_once
            calls.append("notification attempt")
            if len(calls) == 1:
                fail_once = True
                return ob.Outcome.RETRY, "provider temporarily unavailable"
            return ob.Outcome.SENT, "accepted"

        policy = ob.Policy(handler, 20, lambda n: 5)
        with patch.object(b.outbox, "connect", side_effect=connect):
            with self.assertRaises(sqlite3.OperationalError):
                b.outbox.process(receipt_id, "ntfy", policy)
            for _ in range(3):
                self.now += 60
                b.outbox.run_due("ntfy", policy)
        state = b.outbox.legs(receipt_id)[0]["state"]
        self.assertEqual(len(calls), 2,
                         f"DB recovered but no retry occurred; state={state}; attempts={calls}")
        self.assertEqual(state, ob.SENT, "worker passes must settle the recovered provider outcome")

    def test_lost_response_retry_during_db_outage_cannot_place_a_second_call(self):
        b.init_db()
        calls = []

        def accepted(*args, **kwargs):
            calls.append(args[0])
            return True

        with patch.object(b, "place_call", side_effect=accepted), \
                patch.object(b, "publish_ntfy", return_value=True):
            first = self.post(request_id="same-producer-retry")
            with patch.object(b, "_connect", side_effect=sqlite3.OperationalError("database unavailable")):
                retry = self.post(request_id="same-producer-retry")
        self.assertTrue(first["durable"])
        self.assertFalse(retry["durable"])
        self.assertEqual(len(calls), 1,
                         f"same producer retry dialed twice with different alert IDs: {calls}; retry={retry}")

    def test_legacy_failed_string_does_not_erase_call_uncertainty_after_old_redelivery(self):
        legacy = self.legacy()
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("INSERT INTO alerts(id,ts,source,sev_declared,sev_effective,title,ack_required,delivered)"
                         " VALUES('old-recovered',datetime('now','-2 minutes'),'workstation',5,5,'old crash',1,'')")
        self.assertEqual(legacy.redeliver_empty_rows(), ["old-recovered"])
        self.assertEqual(self.q("SELECT delivered FROM alerts")[0][0], "ntfy,redelivered")
        b.init_db()
        legs = {r["leg"]: r["state"] for r in b.outbox.legs("old-recovered")}
        self.assertEqual(legs.get("call"), ob.AMBIGUOUS,
                         f"migration silently forgot the uncertain critical call: {legs}")

    def test_old_helper_without_request_id_cannot_double_dial_during_db_outage(self):
        b.init_db()
        with patch.object(b, "place_call", return_value=True) as calls, \
                patch.object(b, "publish_ntfy", return_value=True):
            self.post()
            with patch.object(b, "_connect", side_effect=sqlite3.OperationalError("database unavailable")):
                self.post()
        self.assertEqual(calls.call_count, 1,
                         "DB-failure fanout bypassed dedupe and double-dialed an old-helper retry")


if __name__ == "__main__":
    unittest.main()
