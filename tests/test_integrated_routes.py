"""Real FastAPI route integration: access_policy, presentation rules, schemes, and outbox.

Isolated temp DB, fake keys/secret only, all transports mocked.
No TestClient context manager, so outbox workers do not run; post_alert
processes first attempts synchronously through the real routes.
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "integrated.db"))

import _tk_compat  # noqa: F401,E402
from fastapi.testclient import TestClient  # noqa: E402
from broker import klaxon_broker as b  # noqa: E402
from broker.click_targets import normalize_schemes  # noqa: E402

SECRET = "fake-server-secret-for-integrated-tests-1234"
KEYS = {
    "pub-key": {"source": "monitor", "max_tier": 5, "roles": ["publisher"]},
    "low-key": {"source": "lowcap", "max_tier": 3, "roles": ["publisher"]},
    "rend-key": {"source": "renderer", "max_tier": 1, "roles": ["renderer"]},
    "legacy-key": {"source": "workstation", "max_tier": 5},
}
PUB = {"Authorization": "Bearer pub-key"}
LOW = {"Authorization": "Bearer low-key"}
REND = {"Authorization": "Bearer rend-key"}
LEGACY = {"Authorization": "Bearer legacy-key"}


class IntegratedRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys=KEYS, ack_key="rend-key",
            public_ack_base="https://alerts.example.test/kx",
            ntfy_url="http://ntfy.test", ntfy_topic="klaxon", ntfy_token=None,
            action_routes=[], rules=[], quiet_hours=None,
            allowed_schemes=normalize_schemes(),
            dedupe_window_min=30, call_enabled=False, call_key="k", call_to_number="+1",
            call_url="http://bridge.test/call", discord_webhook=None,
            token_secret=SECRET,
            redelivery_enabled=True, redelivery_window_min=60, redelivery_max_attempts=20,
            redelivery_spacing_s=60, escalation_enabled=True, escalation_after_min=3,
            escalation_priority=4, escalation_retry_s=30, escalation_max_attempts=30,
            escalation_deadline_min=60, response_wait_s=0.5, outbox_poll_s=0.2,
        )
        self.config.start()
        b.init_db()
        self.ntfy = patch.object(b, "publish_ntfy", return_value=True)
        self.ntfy_mock = self.ntfy.start()
        self.discord = patch.object(b, "publish_discord", return_value=None)
        self.discord.start()
        self.client = TestClient(b.app)

    def tearDown(self):
        b.outbox.stop()
        self.discord.stop()
        self.ntfy.stop()
        self.config.stop()
        self.tmp.cleanup()

    def post(self, headers=PUB, **payload):
        payload.setdefault("severity", 4)
        payload.setdefault("title", "service failed")
        return self.client.post("/v1/alert", json=payload, headers=headers)

    def rows(self, sql, *args):
        with closing(sqlite3.connect(b.cfg.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(sql, args)]

    # --- RBAC through real routes -------------------------------------------
    def test_rbac_denials_and_legacy_compat(self):
        self.assertEqual(self.post(headers={}).status_code, 401)
        self.assertEqual(self.post(headers={"Authorization": "Bearer nope"}).status_code, 401)
        self.assertEqual(self.post(headers=REND).status_code, 403, "renderer cannot publish")
        self.assertEqual(self.client.get("/v1/alerts", headers=PUB).status_code, 403)
        r = self.post()
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.post(f"/v1/ack/{r.json()['id']}", headers=PUB).status_code, 403)
        self.assertEqual(self.client.get("/v1/alerts", headers=REND).status_code, 200)
        self.assertEqual(self.post(headers=LEGACY, title="legacy ok").status_code, 200)
        self.assertEqual(self.client.get("/v1/alerts", headers=LEGACY).status_code, 200)

    # --- final tier policy ----------------------------------------------------
    def test_final_hard_cap_and_mandatory_t5_ack(self):
        b.cfg.rules = [{"match": {"source": "lowcap"}, "action": {"min_tier": 5}}]
        r = self.post(headers=LOW, severity=2, title="raise me")
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["severity_effective"], 3, "rule-raise must not pass source cap 3")
        self.assertIn("hard-cap-enforced:3", body["rules_applied"])
        b.cfg.rules = []
        r = self.post(headers=LEGACY, severity=5, title="critical", ack_required=False)
        body = r.json()
        self.assertEqual(body["severity_effective"], 5)
        self.assertIn("t5-ack-mandatory-override", body["rules_applied"])
        alert = self.rows("SELECT ack_required FROM alerts WHERE id=?", body["id"])[0]
        self.assertEqual(alert["ack_required"], 1)
        self.assertIn("escalation", body["legs"], "mandatory ack creates the escalation leg")

    # --- scoped phone/detail tokens ------------------------------------------
    def test_scoped_tokens_are_purpose_and_alert_bound(self):
        r = self.post(severity=4, title="needs ack", ack_required=True)
        alert_id = r.json()["id"]
        policy = b._access_policy()
        ack_tok = policy.create_phone_action_token(alert_id)
        detail_tok = policy.create_detail_token(alert_id)
        other = self.post(title="other alert").json()["id"]
        self.assertEqual(self.client.post(f"/v1/ack/{other}?action_token={ack_tok}").status_code, 403)
        self.assertEqual(self.client.post(f"/v1/ack/{alert_id}?action_token={ack_tok}").status_code, 200)
        self.assertEqual(self.client.post(f"/v1/ack/{other}?action_token={detail_tok}").status_code, 403)
        self.assertEqual(self.client.get(f"/v1/detail/{alert_id}?token={ack_tok}").status_code, 403)
        self.assertEqual(self.client.get(f"/v1/detail/{alert_id}?token={detail_tok}").status_code, 200)
        self.assertEqual(self.client.get(f"/v1/detail/{other}?token={detail_tok}").status_code, 403)
        with patch.object(b.httpx, "post") as http_post:
            http_post.return_value.status_code = 200
            self.ntfy.stop()
            try:
                b.publish_ntfy(alert_id, 5, "t", "body", None, True)
            finally:
                self.ntfy_mock = self.ntfy.start()
            header = http_post.call_args.kwargs["headers"]["Actions"]
        self.assertIn("action_token=kx1.ack.", header)
        self.assertNotIn("rend-key", header)
        self.assertTrue(self.rows("SELECT acked_at FROM alerts WHERE id=?", alert_id)[0]["acked_at"] is not None)

    # --- request_id replay, rules presentation, and allowed_schemes ----------
    def test_request_id_idempotency_and_custom_schemes(self):
        b.cfg.allowed_schemes = normalize_schemes(["customapp"])
        first = self.post(title="svc down", request_id="r1", click_url="customapp://open/42")
        self.assertEqual(first.status_code, 200, first.text)
        first_doc = first.json()
        self.assertFalse(first_doc["replayed"])
        self.assertEqual(first_doc["click_url"], "customapp://open/42")
        calls = self.ntfy_mock.call_count
        replay = self.post(title="svc down", request_id="r1", click_url="customapp://open/42").json()
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["id"], first_doc["id"])
        self.assertEqual(self.ntfy_mock.call_count, calls)

    # --- heartbeat + silent route check ---------------------------------------
    def test_heartbeat_and_silent_route_check_no_fanout(self):
        self.assertEqual(self.client.post("/v1/renderer/heartbeat", headers={},
                                          json={"renderer_id": "desktop", "version": 1}).status_code, 401)
        self.assertEqual(self.client.post("/v1/renderer/heartbeat", headers=PUB,
                                          json={"renderer_id": "desktop", "version": 1}).status_code, 403)
        ok = self.client.post("/v1/renderer/heartbeat", headers=REND,
                              json={"renderer_id": "desktop", "version": 1})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertTrue(ok.json()["ok"])
        before_alerts = self.rows("SELECT COUNT(*) c FROM alerts")[0]["c"]
        before_calls = self.ntfy_mock.call_count
        check = self.client.post("/v1/route-check", json={"mode": "silent"})
        self.assertEqual(check.status_code, 200, check.text)
        self.assertEqual(check.json(), {"ok": True, "mode": "silent", "sent_alert": False,
                                        "fanout": False, "db": True})
        self.assertEqual(self.client.post("/v1/route-check", json={"mode": "loud"}).status_code, 422)
        self.assertEqual(self.client.post("/v1/route-check", headers={"Authorization": "Bearer bad"},
                                          json={"mode": "silent"}).status_code, 401)
        self.assertEqual(self.rows("SELECT COUNT(*) c FROM alerts")[0]["c"], before_alerts)
        self.assertEqual(self.ntfy_mock.call_count, before_calls)
        with patch.object(b.httpx, "get") as get:
            get.return_value.status_code = 200
            health = self.client.get("/v1/health").json()
        self.assertIsNotNone(health["renderer_heartbeat_age_s"])
        self.assertIsNotNone(health["seconds_since_route_check"])
        self.assertIn("expired_critical_retries", health)

    # --- outbox still wired through routes ------------------------------------
    def test_outbox_legs_recorded_and_ack_cancels(self):
        r = self.post(severity=4, title="leg check").json()
        self.assertEqual(r["legs"]["ntfy"]["state"], "sent")
        self.assertEqual(r["legs"]["discord"]["state"], "skipped")
        self.assertEqual(self.client.post(f"/v1/ack/{r['id']}", headers=REND).status_code, 200)
        self.assertIsNotNone(self.rows("SELECT acked_at FROM alerts WHERE id=?", r["id"])[0]["acked_at"])


if __name__ == "__main__":
    unittest.main()
