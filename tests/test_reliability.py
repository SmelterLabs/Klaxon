"""Failure cases found in the 2026-11 reliability review (docs/reliability-review-2026-11.md).

Each test names a way an alert could previously be dropped, delayed or
mis-recorded, and pins the behaviour that now prevents it.
"""
from __future__ import annotations

import http.server
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "reliability.db"))

import _tk_compat  # noqa: F401,E402
import httpx  # noqa: E402
from broker import klaxon_broker as b  # noqa: E402
from renderer.renderer import SseListener  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SRC = {"source": "pc", "max_tier": 5}


class _Resp:
    def __init__(self, status=200, body=None, text=""):
        self.status_code, self._body, self.text = status, body or {}, text

    def json(self):
        return self._body


class _BrokerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys={"test": SRC}, ack_key="renderer-key",
            public_ack_base="https://alerts.example.test/kx",
            ntfy_url="http://ntfy.test", ntfy_topic="klaxon", ntfy_token=None,
            action_routes=[], rules=[], quiet_hours=None,
            dedupe_window_min=30, call_enabled=False, call_key="k", call_to_number="+1",
            call_url="http://bridge.test/call", discord_webhook=None,
            redelivery_window_min=60, redelivery_max_attempts=20, redelivery_spacing_s=60,
            escalation_enabled=True, escalation_after_min=3, escalation_priority=4,
        )
        self.config.start()
        b.init_db()
        self.sleep = patch.object(b.time, "sleep")
        self.sleeps = self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        self.config.stop()
        self.tmp.cleanup()

    def post(self, severity, title="Test", **kw):
        return b.post_alert(b.AlertIn(severity=severity, title=title, body="body", **kw), SRC)

    def row(self, alert_id):
        with closing(sqlite3.connect(b.cfg.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()

    def backdate(self, alert_id, minutes):
        """Age an alert AND its delivery legs, as if admitted `minutes` ago."""
        shift = minutes * 60
        with closing(sqlite3.connect(b.cfg.db_path)) as conn, conn:
            conn.execute("UPDATE alerts SET ts=datetime('now', ?) WHERE id=?",
                         (f"-{minutes} minutes", alert_id))
            conn.execute("UPDATE deliveries SET created_at=created_at-?, not_before=not_before-?,"
                         " next_attempt_at=next_attempt_at-?, deadline=deadline-?, updated_at=updated_at-?"
                         " WHERE alert_id=?", (shift, shift, shift, shift, shift, alert_id))

    def leg(self, alert_id, leg):
        with closing(sqlite3.connect(b.cfg.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM deliveries WHERE alert_id=? AND leg=?",
                                (alert_id, leg)).fetchone()

    def row_by_title(self, title):
        with closing(sqlite3.connect(b.cfg.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM alerts WHERE title=?", (title,)).fetchone()


class _Crash(BaseException):
    """Stands in for the process dying: not an Exception, so nothing catches it."""


# --------------------------------------------------------------------------- #
# F1  dedupe swallowed escalations
# --------------------------------------------------------------------------- #

class DedupeEscalation(_BrokerBase):
    def test_louder_repeat_is_an_escalation_not_a_duplicate(self):
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertFalse(self.post(3, "Disk filling")["suppressed"])
            louder = self.post(5, "Disk filling")
        self.assertFalse(louder["suppressed"], "a tier-5 under a tier-3's title must get through")
        self.assertEqual(louder["severity_effective"], 5)
        self.assertEqual(ntfy.call_count, 2)

    def test_equal_or_quieter_repeat_is_still_suppressed(self):
        with patch.object(b, "publish_ntfy", return_value=True):
            self.post(5, "Disk full")
            self.assertTrue(self.post(5, "Disk full")["suppressed"])
            self.assertTrue(self.post(3, "Disk full")["suppressed"])

    def test_dedupe_compares_effective_not_declared_severity(self):
        b.cfg.rules = [{"match": {"title_contains": "capped"}, "action": {"max_tier": 3}}]
        with patch.object(b, "publish_ntfy", return_value=True):
            self.post(3, "capped thing")
            # Declared 5 but capped to 3: same effective tier -> duplicate.
            self.assertTrue(self.post(5, "capped thing")["suppressed"])


# --------------------------------------------------------------------------- #
# F2 / F3  bad rules.yml used to 500 every matching alert
# --------------------------------------------------------------------------- #

class BadConfigFailsOpen(_BrokerBase):
    def test_malformed_quiet_hours_does_not_drop_tier4(self):
        # Before: dtime.fromisoformat raised inside apply_rules -> HTTP 500 for
        # every tier-4, before the audit INSERT. Now: logged, treated as "not quiet".
        for bad in ({"start": "22h", "end": "07:00"}, {"start": "22:00"}, {"start": None, "end": 7},
                    "22:00-07:00"):
            with self.subTest(quiet_hours=bad):
                b.cfg.quiet_hours = bad
                with patch.object(b, "publish_ntfy", return_value=True):
                    r = self.post(4, f"urgent {bad}")
                self.assertEqual(r["severity_effective"], 4)
                self.assertFalse(r["suppressed"])
                self.assertEqual(r["delivered"], ["discord-skipped", "ntfy"])

    def test_demote_target_falls_back_to_3_when_unparseable(self):
        b.cfg.quiet_hours = {"start": "00:00", "end": "23:59", "demote_4_to": "three"}
        with patch.object(b, "publish_ntfy", return_value=True),                 patch.object(b, "_now_local", return_value=datetime(2026, 1, 1, 12, 0)):
            r = self.post(4)
        self.assertEqual(r["severity_effective"], 3)
        self.assertIn("quiet-hours:3", r["rules_applied"])

    def test_malformed_rule_is_skipped_and_flagged_not_fatal(self):
        b.cfg.rules = [
            {"match": {"title_contains": 42}, "action": {"max_tier": "two"}},   # bad int
            "not even a dict",                                                  # wrong type
            {"match": {"source": "pc"}, "action": {"min_tier": 4}},            # valid, still applied
        ]
        with patch.object(b, "publish_ntfy", return_value=True):
            r = self.post(2, "42 problems")
        self.assertEqual(r["severity_effective"], 4)
        self.assertIn("rule-invalid:0", r["rules_applied"])
        self.assertIn("rule-invalid:1", r["rules_applied"])
        self.assertIn("rule-raise:4", r["rules_applied"])


# --------------------------------------------------------------------------- #
# F4  control characters in the title broke the ntfy header
# --------------------------------------------------------------------------- #

class TitleHeaderSafety(unittest.TestCase):
    def test_multiline_title_is_flattened_for_the_header_only(self):
        self.assertEqual(b.header_safe_title("line one\nline two\r\n\ttabbed"), "line one line two tabbed")
        self.assertEqual(b.header_safe_title("\n\n"), "(untitled)")
        self.assertEqual(b.header_safe_title("Klaxon — fine"), "Klaxon — fine")

    def test_multiline_title_now_reaches_a_real_http_server(self):
        seen = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen["title"] = self.headers.get("Title")
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with patch.multiple(b.cfg, ntfy_url=f"http://127.0.0.1:{server.server_address[1]}",
                                ntfy_topic="klaxon", ntfy_token=None, public_ack_base=None):
                self.assertTrue(b.publish_ntfy("id1", 4, "first line\nsecond line", "body", None, False))
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("first_line_second_line", seen["title"])
        self.assertNotIn("\n", seen["title"])


# --------------------------------------------------------------------------- #
# F5  ntfy retry had no pause; restarts defeated both attempts
# --------------------------------------------------------------------------- #

class NtfyRetry(_BrokerBase):
    def test_second_attempt_waits_and_succeeds(self):
        responses = [httpx.ConnectError("refused"), _Resp(200)]

        def flaky(*a, **kw):
            r = responses.pop(0)
            if isinstance(r, Exception):
                raise r
            return r

        with patch.object(b.httpx, "post", side_effect=flaky):
            self.assertTrue(b.publish_ntfy("id", 4, "t", "b", None, False))
        self.sleeps.assert_called_once_with(b.RETRY_PAUSE_S)

    def test_timeout_budget_fits_inside_sender_timeout(self):
        # alert.sh / alert.ps1 give the broker 15 s. ntfy worst case must leave
        # room for the Discord leg to also time out without the sender giving up
        # before the broker has at least persisted and fanned out.
        self.assertLessEqual(b.NTFY_ATTEMPTS * b.NTFY_TIMEOUT_S + (b.NTFY_ATTEMPTS - 1) * b.RETRY_PAUSE_S, 12)

    def test_both_attempts_failing_is_recorded_and_queued(self):
        with patch.object(b.httpx, "post", side_effect=httpx.ConnectError("down")):
            r = self.post(4)
        self.assertEqual(r["delivered"], ["discord-skipped", "ntfy-FAILED"])
        self.assertEqual(self.row(r["id"])["delivered"], "discord-skipped,ntfy-FAILED")
        self.assertEqual(b.health()["awaiting_redelivery"], 1)


# --------------------------------------------------------------------------- #
# F6  background re-delivery for failed / unknown legs
# --------------------------------------------------------------------------- #

class Redelivery(_BrokerBase):
    def failed_alert(self, severity=4, minutes_ago=2, **kw):
        with patch.object(b.httpx, "post", side_effect=httpx.ConnectError("down")):
            r = self.post(severity, f"failed {severity} {minutes_ago}", **kw)
        self.backdate(r["id"], minutes_ago)
        return r["id"]

    def test_failed_ntfy_leg_is_resent_and_audited(self):
        alert_id = self.failed_alert()
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.redeliver_failed(), [alert_id])
        ntfy.assert_called_once()
        self.assertEqual(ntfy.call_args.args[0], alert_id)
        row = self.row(alert_id)
        self.assertEqual(row["delivered"], "discord-skipped,ntfy,redelivered")
        self.assertEqual(row["retry_count"], 1)
        self.assertIsNotNone(row["last_retry_ts"])
        # Nothing left to do.
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.redeliver_failed(), [])
        ntfy.assert_not_called()

    def test_resend_carries_original_identity_so_pc_dedupes_it(self):
        alert_id = self.failed_alert(5, ack_required=True)
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            b.redeliver_failed()
        args = ntfy.call_args.args
        self.assertEqual((args[0], args[1], args[5]), (alert_id, 5, True))

    def test_still_failing_counts_attempts_and_respects_spacing(self):
        alert_id = self.failed_alert()
        with patch.object(b, "publish_ntfy", return_value=False):
            self.assertEqual(b.redeliver_failed(), [alert_id])
            # Same minute: spacing not elapsed, not hammered.
            self.assertEqual(b.redeliver_failed(), [])
        row = self.row(alert_id)
        self.assertEqual((row["delivered"], row["retry_count"]), ("discord-skipped,ntfy-FAILED", 1))

    def test_attempt_cap_and_window_bound_the_retries(self):
        capped = self.failed_alert(minutes_ago=5)
        with closing(sqlite3.connect(b.cfg.db_path)) as conn, conn:
            conn.execute("UPDATE deliveries SET attempts=? WHERE alert_id=? AND leg='ntfy'",
                         (b.cfg.redelivery_max_attempts, capped))
        old = self.failed_alert(minutes_ago=b.cfg.redelivery_window_min + 5)
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            # Both legs settle (failed / expired) without another send.
            self.assertEqual(sorted(b.redeliver_failed()), sorted([capped, old]))
            self.assertEqual(b.redeliver_failed(), [])
        ntfy.assert_not_called()
        self.assertEqual((self.leg(capped, "ntfy")["state"], self.leg(old, "ntfy")["state"]),
                         ("failed", "expired"))
        self.assertIn("ntfy-FAILED", self.row(old)["delivered"])
        self.assertEqual(b.health()["expired_legs_24h"], 2)

    def test_acked_and_suppressed_alerts_are_never_resent(self):
        acked = self.failed_alert()
        b.ack_alert(acked, {"source": "renderer"})
        with patch.object(b, "publish_ntfy", return_value=True):
            self.post(4, "dup")  # delivered
        with patch.object(b.httpx, "post", side_effect=httpx.ConnectError("down")):
            dup = self.post(4, "dup")  # suppressed as duplicate, delivered=''
        self.backdate(dup["id"], 3)
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.redeliver_failed(), [])
        ntfy.assert_not_called()

    def test_broker_killed_after_admission_still_delivers_every_leg(self):
        # Died between the durable commit and the first send: legs wait as pending.
        with patch.object(b.outbox, "process", side_effect=_Crash), self.assertRaises(_Crash):
            self.post(4, "admitted then died")
        alert_id = self.row_by_title("admitted then died")["id"]
        self.assertEqual(self.leg(alert_id, "ntfy")["state"], "pending")
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.redeliver_failed(), [alert_id])
        ntfy.assert_called_once()
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy")

    def test_broker_killed_mid_send_is_recovered_not_double_sent_meanwhile(self):
        with patch.object(b, "publish_ntfy", side_effect=_Crash), self.assertRaises(_Crash):
            self.post(4, "died mid send")
        alert_id = self.row_by_title("died mid send")["id"]
        self.assertEqual(self.leg(alert_id, "ntfy")["state"], "in_flight")
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            # Only the Discord leg runs: an in-flight leg belongs to its worker.
            self.assertEqual(b.redeliver_failed(), [alert_id])
            ntfy.assert_not_called()
            b.outbox.recover(ambiguous_legs={"call"})  # next broker start
            self.assertEqual(b.redeliver_failed(), [alert_id])
        ntfy.assert_called_once()
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy,redelivered")

    def test_tier5_failed_call_is_retried_only_while_calls_enabled(self):
        b.cfg.call_enabled = True
        with patch.object(b, "publish_ntfy", return_value=True), \
                patch.object(b, "place_call", return_value=False):
            alert_id = self.post(5, "bridge down")["id"]
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy,call-FAILED")
        self.backdate(alert_id, 2)
        with patch.object(b, "place_call", return_value=True) as call, \
                patch.object(b, "publish_ntfy") as ntfy:
            self.assertEqual(b.redeliver_failed(), [alert_id])
        call.assert_called_once()
        ntfy.assert_not_called()
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy,call,redelivered")

    def test_tier1_discord_failure_is_retried_durably_within_bounds(self):
        # Discord is tier 1's only channel, so its leg is retried like any other
        # (review item 3: choose durable retry or label it best effort).
        b.cfg.discord_webhook = "https://discord.test/hook"
        with patch.object(b.httpx, "post", side_effect=httpx.ConnectError("down")):
            alert_id = self.post(1, "info")["id"]
        self.assertEqual(self.row(alert_id)["delivered"], "discord-FAILED")
        self.assertEqual(b.health()["awaiting_redelivery"], 1)
        self.backdate(alert_id, 2)
        with patch.object(b, "publish_discord", return_value="") as discord, \
                patch.object(b, "publish_ntfy") as ntfy:
            self.assertEqual(b.redeliver_failed(), [alert_id])
        discord.assert_called_once()
        ntfy.assert_not_called()
        self.assertEqual(self.row(alert_id)["delivered"], "discord,redelivered")
        self.assertEqual(b.health()["awaiting_redelivery"], 0)

    def test_failed_call_is_not_retried_once_calls_are_disabled(self):
        b.cfg.call_enabled = True
        with patch.object(b, "publish_ntfy", return_value=True), \
                patch.object(b, "place_call", return_value=False):
            alert_id = self.post(5, "bridge down")["id"]
        self.backdate(alert_id, 2)
        b.cfg.call_enabled = False
        with patch.object(b, "place_call") as call:
            self.assertEqual(b.redeliver_failed(), [])
        call.assert_not_called()
        self.assertEqual(b.health()["awaiting_redelivery"], 0)

    def test_workers_start_with_app_one_per_leg_and_stop_cleanly(self):
        from fastapi.testclient import TestClient
        expected = {f"klaxon-outbox-{leg}" for leg in b.LEG_ORDER}
        with TestClient(b.app):
            self.assertTrue(b.outbox.running)
            self.assertLessEqual(expected, {t.name for t in threading.enumerate()})
        self.assertFalse(b.outbox.running)
        self.assertFalse(expected & {t.name for t in threading.enumerate()})


# --------------------------------------------------------------------------- #
# F14  tier-5 escalation to the phone (default OFF until the channel is audible)
# --------------------------------------------------------------------------- #

class Tier5Escalation(_BrokerBase):
    def unacked_t5(self, minutes_ago=5, title="Server room on fire"):
        with patch.object(b, "publish_ntfy", return_value=True):
            alert_id = self.post(5, title)["id"]
        self.backdate(alert_id, minutes_ago)
        return alert_id

    def test_enabled_by_default_and_disable_switch_works(self):
        self.assertTrue(b.Cfg.__init__ and b.health()["escalation_enabled"])
        b.cfg.escalation_enabled = False
        self.unacked_t5()
        with patch.object(b, "publish_ntfy") as ntfy:
            self.assertEqual(b.escalate_unacked_t5(), [])
        ntfy.assert_not_called()

    def test_unacked_tier5_is_republished_once_marked_unacknowledged(self):
        alert_id = self.unacked_t5()
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
            self.assertEqual(b.escalate_unacked_t5(), [], "one escalation per alert")
        ntfy.assert_called_once()
        args, kwargs = ntfy.call_args
        self.assertEqual((args[0], args[1], args[2], args[5]),
                         (alert_id, 5, "UNACKNOWLEDGED: Server room on fire", True))
        self.assertEqual(kwargs["extra_tags"], ["kx-escalated"])
        self.assertEqual(kwargs["priority"], 4, "phone's audible channel; priority 5 is muted there")
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy,escalated")

    def _load_cfg(self, text):
        config_dir = Path(self.tmp.name) / "config"
        config_dir.mkdir(exist_ok=True)
        (config_dir / "broker.yml").write_text(text, encoding="utf-8")
        with patch.object(b, "CONFIG_DIR", config_dir):
            config = b.Cfg()
        b._apply_saved_defaults(config)
        return config

    def _make_pre_upgrade_db(self):
        with closing(sqlite3.connect(b.cfg.db_path)) as conn, conn:
            conn.execute("DELETE FROM broker_state")
            conn.execute("PRAGMA user_version=2")

    def test_new_install_follow_up_priority_depends_on_calls(self):
        b.init_db()  # a restart of a new install must not look like an upgrade
        for text, expected in (("", 5), ("call: {enabled: false}", 5), ("call: {enabled: true}", 4),
                               ("escalation: {priority: 3}", 3),
                               ("call: {enabled: true}\nescalation: {priority: 5}", 5)):
            with self.subTest(text):
                self.assertEqual(self._load_cfg(text).escalation_priority, expected)

    def test_upgraded_install_keeps_its_follow_up_priority(self):
        self._make_pre_upgrade_db()
        b.init_db()
        b.init_db()  # and it survives later restarts
        for text, expected in (("", 4), ("call: {enabled: false}", 4), ("call: {enabled: true}", 4),
                               ("escalation: {after_minutes: 5}", 4),
                               ("escalation: {priority: 5}", 5), ("escalation: {priority: 2}", 2)):
            with self.subTest(text):
                self.assertEqual(self._load_cfg(text).escalation_priority, expected)

    def test_upgrade_does_not_repeat_the_outbox_backfill(self):
        self._make_pre_upgrade_db()
        with patch.object(b, "_backfill_legacy_legs") as backfill:
            b.init_db()
        backfill.assert_not_called()

    def test_failed_call_escalates_immediately_without_waiting(self):
        b.cfg.call_enabled = True
        with patch.object(b, "publish_ntfy", return_value=True), \
                patch.object(b, "place_call", return_value=False):
            alert_id = self.post(5, "bridge unreachable")["id"]  # seconds old
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
        self.assertEqual(ntfy.call_args.args[2], "UNACKNOWLEDGED: bridge unreachable")
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy,call-FAILED,escalated")

    def test_escalation_wire_format_phone_audible_pc_still_tier5(self):
        # Real transport: original kx-<id> survives, marker added, priority 4 on the wire,
        # STOP ALARM action kept; the PC renderer reads it back as tier 5 with the same id.
        from renderer.renderer import Alert
        with patch.object(b.httpx, "post", return_value=_Resp(200)) as post:
            b.publish_ntfy("abc123def456", 5, "UNACKNOWLEDGED: x", "", None, True,
                           extra_tags=["kx-escalated"], priority=4)
        headers = post.call_args.kwargs["headers"]
        tags = headers["Tags"].split(",")
        self.assertEqual(tags[:3], ["kx-abc123def456", "kx-escalated", "ack"])
        self.assertEqual(headers["Priority"], "4")
        self.assertTrue(headers["Actions"].startswith("http, STOP ALARM"))
        alert = Alert.from_ntfy({"priority": 4, "tags": tags, "title": "UNACKNOWLEDGED: x"})
        self.assertEqual((alert.severity, alert.broker_id, alert.ack_required), (5, "abc123def456", True))
        # Tag order must not matter for identity.
        shuffled = Alert.from_ntfy({"priority": 4, "tags": ["kx-escalated", "ack", "kx-abc123def456"]})
        self.assertEqual(shuffled.broker_id, "abc123def456")

    def test_waits_for_grace_period_and_skips_acked_and_lower_tiers(self):
        fresh = self.unacked_t5(minutes_ago=1, title="fresh")
        acked = self.unacked_t5(title="acked")
        b.ack_alert(acked, {"source": "renderer"})
        with patch.object(b, "publish_ntfy", return_value=True):
            t4 = self.post(4, "urgent but not critical", ack_required=True)["id"]
        self.backdate(t4, 10)
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.escalate_unacked_t5(), [])
        ntfy.assert_not_called()
        for alert_id in (fresh, acked, t4):
            self.assertNotIn("escalated", self.row(alert_id)["delivered"])

    def test_failed_escalation_is_recorded_and_not_hammered(self):
        alert_id = self.unacked_t5()
        with patch.object(b, "publish_ntfy", return_value=False):
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
            self.assertEqual(b.escalate_unacked_t5(), [])
        self.assertEqual(self.row(alert_id)["delivered"], "discord-skipped,ntfy,escalated-FAILED")


# --------------------------------------------------------------------------- #
# F7  audit DB failure used to 500 before any fan-out
# --------------------------------------------------------------------------- #

class AuditDbFailure(_BrokerBase):
    @contextmanager
    def _broken_insert(self):
        real_connect = b._connect

        class Conn:
            def __init__(self, inner):
                self._inner = inner

            def execute(self, sql, *a):
                if sql.lstrip().upper().startswith("INSERT INTO ALERTS"):
                    raise sqlite3.OperationalError("database or disk is full")
                return self._inner.execute(sql, *a)

            def __getattr__(self, name):
                return getattr(self._inner, name)

        with patch.object(b, "_connect", lambda: Conn(real_connect())):
            yield

    def test_alert_is_still_delivered_and_response_says_db_failed(self):
        with self._broken_insert(), patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            r = self.post(5, "disk is full")
        ntfy.assert_called_once()
        self.assertEqual(r["delivered"], ["db-FAILED", "discord-skipped", "ntfy"])
        self.assertIs(r["durable"], False, "never a durable receipt for a record that was not saved")
        self.assertIsNone(self.row(r["id"]))

    def test_dedupe_lookup_failure_delivers_rather_than_guessing(self):
        with patch.object(b, "is_duplicate", side_effect=sqlite3.OperationalError("locked")), \
                patch.object(b, "publish_ntfy", return_value=True):
            r = self.post(4)
        self.assertFalse(r["suppressed"])
        self.assertIn("ntfy", r["delivered"])


# --------------------------------------------------------------------------- #
# F8  Discord failure looked like a deliberate skip
# --------------------------------------------------------------------------- #

class DiscordAudit(_BrokerBase):
    def test_unconfigured_vs_failed_are_distinguishable(self):
        with patch.object(b, "publish_ntfy", return_value=True):
            self.assertEqual(self.post(2, "a")["delivered"], ["discord-skipped", "ntfy"])
            b.cfg.discord_webhook = "https://discord.test/hook"
            with patch.object(b.httpx, "post", return_value=_Resp(404, text="Unknown Webhook")):
                self.assertEqual(self.post(2, "b")["delivered"], ["discord-FAILED", "ntfy"])

    def test_rate_limit_gets_one_paused_retry(self):
        b.cfg.discord_webhook = "https://discord.test/hook"
        with patch.object(b.httpx, "post", side_effect=[_Resp(429), _Resp(204)]), \
                patch.object(b, "_discord_ids_lookup", return_value=None):
            self.assertEqual(b.publish_discord("t", "b", 2), "")
        self.sleeps.assert_called_once_with(b.RETRY_PAUSE_S)

    def test_transport_error_is_not_retried_against_a_slow_discord(self):
        b.cfg.discord_webhook = "https://discord.test/hook"
        with patch.object(b.httpx, "post", side_effect=httpx.ReadTimeout("slow")) as post:
            self.assertIs(b.publish_discord("t", "b", 2), False)
        self.assertEqual(post.call_count, 1)


# --------------------------------------------------------------------------- #
# F9  health shows failed deliveries, not just "is ntfy up"
# --------------------------------------------------------------------------- #

class HealthVisibility(_BrokerBase):
    def test_failed_legs_surface_in_health(self):
        with patch.object(b.httpx, "get", return_value=_Resp(200)), \
                patch.object(b.httpx, "post", side_effect=httpx.ConnectError("down")):
            self.post(4, "x")
            h = b.health()
        self.assertEqual((h["healthy"], h["ntfy"], h["db"]), (True, True, True))
        self.assertEqual((h["failed_deliveries_1h"], h["awaiting_redelivery"]), (1, 1))

    def test_unreadable_db_marks_unhealthy_instead_of_raising(self):
        with patch.object(b.httpx, "get", return_value=_Resp(200)), \
                patch.object(b.cfg, "db_path", Path(self.tmp.name) / "missing" / "x.db"):
            h = b.health()
        self.assertEqual((h["healthy"], h["db"], h["open_unacked_t5"]), (False, False, None))


# --------------------------------------------------------------------------- #
# F10 / F11  renderer: resume point survives restarts; one bad message is not fatal
# --------------------------------------------------------------------------- #

class RendererStream(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.state = Path(self.tmp.name) / "sse-last-id"
        self.log = Mock()

    def tearDown(self):
        self.tmp.cleanup()

    def listener(self, on_alert=None):
        return SseListener("http://ntfy.test", "klaxon", on_alert or Mock(), self.log, state_path=self.state)

    def test_last_id_persists_and_is_used_as_since_on_reconnect(self):
        got = []
        sse = self.listener(got.append)
        sse._dispatch(json.dumps({"id": "m1", "event": "message", "priority": 3, "title": "a", "tags": ["kx-1"]}))
        sse._dispatch(json.dumps({"id": "m2", "event": "message", "priority": 3, "title": "b", "tags": ["kx-2"]}))
        sse._dispatch(json.dumps({"id": "k9", "event": "keepalive"}))
        self.assertEqual([a.broker_id for a in got], ["1", "2"])
        self.assertEqual(self.state.read_text(), "m2")

        restarted = self.listener()
        self.assertEqual(restarted._last_id, "m2")
        with patch("renderer.renderer.requests.get", side_effect=RuntimeError("stop here")) as get:
            with self.assertRaises(RuntimeError):
                restarted._listen_once()
        self.assertEqual(get.call_args.kwargs["params"], {"since": "m2"})

    def test_damaged_or_missing_state_starts_live(self):
        self.assertIsNone(self.listener()._last_id)
        self.state.write_text("not an id\nat all" * 10)
        self.assertIsNone(self.listener()._last_id)
        with patch("renderer.renderer.requests.get", side_effect=RuntimeError("stop")) as get:
            with self.assertRaises(RuntimeError):
                self.listener()._listen_once()
        self.assertEqual(get.call_args.kwargs["params"], {})

    def test_unusable_message_is_logged_skipped_and_stream_continues(self):
        got = []
        sse = self.listener(got.append)
        sse._dispatch(json.dumps({"id": "bad", "event": "message", "priority": "urgent", "title": "x"}))
        sse._dispatch(json.dumps({"id": "ok", "event": "message", "priority": 4, "title": "y", "tags": ["kx-7"]}))
        self.assertEqual([a.broker_id for a in got], ["7"])
        self.log.error.assert_called_once()
        self.assertEqual(self.state.read_text(), "ok")

    def test_renderer_crash_inside_on_alert_still_records_progress(self):
        sse = self.listener(Mock(side_effect=RuntimeError("ui exploded")))
        with self.assertRaises(RuntimeError):
            sse._dispatch(json.dumps({"id": "m5", "event": "message", "priority": 4, "title": "y"}))
        self.assertEqual(self.state.read_text(), "m5")


# --------------------------------------------------------------------------- #
# F12  alert.sh: retries, and a non-zero exit when the alert was not accepted
# --------------------------------------------------------------------------- #

class _FakeBroker(http.server.BaseHTTPRequestHandler):
    script: list[int] = []
    requests: list[dict] = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        self.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        status = self.script.pop(0) if self.script else 200
        payload = json.dumps({"id": "abc", "severity_effective": body.get("severity"),
                              "delivered": ["ntfy"], "suppressed": False, "rules_applied": []}
                             if status == 200 else {"detail": f"status {status}"}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


@unittest.skipUnless(os.name == "posix", "alert.sh is a bash helper")
class AlertShHelper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _FakeBroker)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.home = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        (Path(cls.home.name) / ".klaxon-key").write_text("secret-key\n")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.home.cleanup()

    def run_helper(self, *args, broker=None, script=()):
        _FakeBroker.script = list(script)
        _FakeBroker.requests = []
        env = {**os.environ, "HOME": self.home.name, "KLAXON_BROKER": broker or self.url, "KLAXON_RETRIES": "2"}
        return subprocess.run(["bash", str(ROOT / "helpers" / "alert.sh"), *args],
                              capture_output=True, text=True, env=env, timeout=60)

    def test_payload_shape_is_unchanged_and_exit_zero_on_success(self):
        import uuid

        p = self.run_helper("4", "Title — unicode", "the body", "https://example.test/x")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["id"], "abc")
        req = _FakeBroker.requests[0]
        self.assertEqual(req["path"], "/v1/alert")
        self.assertEqual(req["auth"], "Bearer secret-key")
        body = dict(req["body"])
        uuid.UUID(body.pop("request_id"))
        self.assertEqual(body, {"severity": 4, "title": "Title — unicode", "body": "the body",
                                "click_url": "https://example.test/x"})

    def test_optional_fields_are_omitted_exactly_as_before(self):
        import uuid

        p = self.run_helper("2", "Just a title")
        self.assertEqual(p.returncode, 0, p.stderr)
        body = dict(_FakeBroker.requests[0]["body"])
        uuid.UUID(body.pop("request_id"))
        self.assertEqual(body, {"severity": 2, "title": "Just a title", "body": ""})

    def test_transient_5xx_is_retried_then_succeeds(self):
        p = self.run_helper("3", "flaky", script=[503, 200])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(_FakeBroker.requests), 2)
        self.assertEqual(json.loads(p.stdout)["id"], "abc")

    def test_rejected_alert_exits_nonzero_and_says_so(self):
        p = self.run_helper("3", "bad key", script=[401])
        self.assertEqual(p.returncode, 1)
        self.assertIn("HTTP 401", p.stderr)
        self.assertIn("NOT accepted", p.stderr)
        self.assertEqual(json.loads(p.stdout), {"detail": "status 401"})
        self.assertEqual(len(_FakeBroker.requests), 1, "4xx is not retried")

    def test_unreachable_broker_exits_nonzero_with_a_reason(self):
        p = self.run_helper("5", "nobody home", broker="http://127.0.0.1:9")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("could not deliver to broker", p.stderr)
        self.assertIn("nobody home", p.stderr)


if __name__ == "__main__":
    unittest.main()
