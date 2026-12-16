"""Regression tests for access-policy and database-outage safety boundaries.

Loopback only: temp DB, fake keys, fake secret, every transport mocked.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "review.db"))

import _tk_compat  # noqa: F401,E402
from fastapi.testclient import TestClient  # noqa: E402
from broker import access_policy as ap  # noqa: E402
from broker import klaxon_broker as b  # noqa: E402

GOOD_SECRET = "fake-review-secret-0123456789abcdef"
SHORT_SECRET = "fake-15-chars-x"  # 15 chars: create_scoped_token rejects < 16
KEYS = {
    "pub-key": {"source": "monitor", "max_tier": 5, "roles": ["publisher"]},
    "legacy-rend-key": {"source": "renderer", "max_tier": 1},
}
PUB = {"Authorization": "Bearer pub-key"}
LEGACY_REND = {"Authorization": "Bearer legacy-rend-key"}


class _Base(unittest.TestCase):
    secret = GOOD_SECRET

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys=KEYS, ack_key="legacy-rend-key",
            public_ack_base="https://alerts.example.test/kx",
            ntfy_url="http://ntfy.test", ntfy_topic="klaxon", ntfy_token=None,
            action_routes=[], rules=[], quiet_hours=None,
            dedupe_window_min=30, call_enabled=False, call_key="k", call_to_number="+1",
            call_url="http://bridge.test/call", discord_webhook=None,
            token_secret=self.secret,
            redelivery_enabled=True, redelivery_window_min=60, redelivery_max_attempts=20,
            redelivery_spacing_s=60, escalation_enabled=True, escalation_after_min=3,
            escalation_priority=4, escalation_retry_s=30, escalation_max_attempts=30,
            escalation_deadline_min=60, response_wait_s=0.5, outbox_poll_s=0.2,
        )
        self.config.start()
        b.init_db()
        self.client = TestClient(b.app, raise_server_exceptions=False)

    def tearDown(self):
        b.outbox.stop()
        patch.stopall()
        self.config.stop()
        self.tmp.cleanup()

    def count_alerts(self) -> int:
        with closing(sqlite3.connect(b.cfg.db_path)) as conn:
            return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


class ShortTokenSecretLosesAlerts(_Base):
    secret = SHORT_SECRET

    def test_plain_alert_is_admitted_with_a_short_secret(self):
        patch.object(b, "publish_ntfy", return_value=True).start()
        patch.object(b, "publish_discord", return_value=None).start()
        r = self.client.post("/v1/alert", json={"severity": 5, "title": "disk full"}, headers=PUB)
        self.assertEqual(r.status_code, 200, f"alert rejected: HTTP {r.status_code} {r.text[:120]}")
        self.assertEqual(self.count_alerts(), 1, "the alert was not saved")

    def test_t5_phone_push_is_sent_with_a_short_secret(self):
        sent = MagicMock(return_value=MagicMock(status_code=200))
        with patch.object(b.httpx, "post", sent):
            try:
                ok = b.publish_ntfy("abc123def456", 5, "disk full", "body", None, True)
            except ValueError as e:
                self.fail(f"publish_ntfy raised before sending: {e}")
        self.assertTrue(ok)
        self.assertEqual(sent.call_count, 1)


class StrictModeCannotRemoveLegacyKeys(_Base):
    def test_unannotated_renderer_key_cannot_publish_once_legacy_is_off(self):
        strict = ap.AccessPolicy(
            keys_config=[{"key": k, **{f: v for f, v in m.items() if v is not None}}
                         for k, m in KEYS.items()],
            server_secret=GOOD_SECRET, allow_legacy_keys=False, legacy_ack_key="legacy-rend-key")
        patch.object(b, "_access_policy", return_value=strict).start()
        patch.object(b, "publish_ntfy", return_value=True).start()
        patch.object(b, "publish_discord", return_value=None).start()
        r = self.client.post("/v1/alert", json={"severity": 1, "title": "unauthorized"}, headers=LEGACY_REND)
        self.assertIn(r.status_code, (401, 403), "legacy key still has full access in strict mode")


class LegacyDetailLinkNeverExpires(_Base):
    def test_legacy_detail_link_is_refused_once_scoped_tokens_are_on(self):
        patch.object(b, "publish_ntfy", return_value=True).start()
        patch.object(b, "publish_discord", return_value=None).start()
        r = self.client.post("/v1/alert", json={"severity": 4, "title": "t",
                                                "body": "SECRET-BODY-TEXT"}, headers=PUB)
        self.assertEqual(r.status_code, 200, r.text)
        alert_id = r.json()["id"]
        legacy = hmac.new(b"legacy-rend-key", ("detail:" + alert_id).encode(), hashlib.sha256).hexdigest()
        page = self.client.get(f"/v1/detail/{alert_id}", params={"token": legacy})
        self.assertNotIn("SECRET-BODY-TEXT", page.text)
        self.assertEqual(page.status_code, 403, "non-expiring legacy detail link still opens the body")


class ShortSecretIsReported(_Base):
    secret = SHORT_SECRET

    def test_config_drops_a_short_secret_and_logs_it(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "token-secret").write_text(SHORT_SECRET + "\n")
            (Path(d) / "broker.yml").write_text(f"token_secret_file: {Path(d) / 'token-secret'}\n")
            with patch.object(b, "CONFIG_DIR", Path(d)), patch.dict(os.environ, {"KLAXON_TOKEN_SECRET": ""}), \
                    self.assertLogs("klaxon", "ERROR") as logs:
                c = b.Cfg()
        self.assertIsNone(c.token_secret)
        self.assertTrue(c.token_secret_error)
        self.assertNotIn(SHORT_SECRET, "\n".join(logs.output), "the secret itself must not be logged")

    def test_health_is_not_healthy_with_an_unusable_secret(self):
        with patch.object(b.httpx, "get", return_value=MagicMock(status_code=200)):
            h = self.client.get("/v1/health").json()
        self.assertTrue(h["token_secret_invalid"])
        self.assertFalse(h["healthy"])

    def test_health_is_healthy_with_a_good_secret(self):
        with patch.object(b.cfg, "token_secret", GOOD_SECRET), \
                patch.object(b.httpx, "get", return_value=MagicMock(status_code=200)):
            h = self.client.get("/v1/health").json()
        self.assertFalse(h["token_secret_invalid"])
        self.assertTrue(h["healthy"])


class LegacyKeysAreDecidedByPolicy(_Base):
    def setUp(self):
        super().setUp()
        patch.object(b, "publish_ntfy", return_value=True).start()
        patch.object(b, "publish_discord", return_value=None).start()

    def test_explicit_empty_roles_grants_no_permission(self):
        keys = dict(KEYS, **{"empty-key": {"source": "workstation", "max_tier": 5, "roles": [], "permissions": []}})
        with patch.object(b.cfg, "keys", keys):
            r = self.client.post("/v1/alert", json={"severity": 5, "title": "x"},
                                 headers={"Authorization": "Bearer empty-key"})
            ack = self.client.post("/v1/ack/abc", headers={"Authorization": "Bearer empty-key"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(ack.status_code, 403)

    def test_allow_legacy_keys_false_in_broker_yml_switches_unannotated_keys_off(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "broker.yml").write_text("allow_legacy_keys: false\n")
            with patch.object(b, "CONFIG_DIR", Path(d)):
                self.assertIs(b.Cfg().allow_legacy_keys, False)
        with patch.object(b.cfg, "allow_legacy_keys", False):
            r = self.client.post("/v1/alert", json={"severity": 1, "title": "x"}, headers=LEGACY_REND)
            read = self.client.get("/v1/alerts", headers=LEGACY_REND)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(read.status_code, 403)

    def test_allow_legacy_keys_defaults_to_on_with_historic_rights_only(self):
        with tempfile.TemporaryDirectory() as d, patch.object(b, "CONFIG_DIR", Path(d)):
            self.assertIs(b.Cfg().allow_legacy_keys, True)
        self.assertEqual(self.client.get("/v1/alerts", headers=LEGACY_REND).status_code, 200)
        caller = b._access_policy().authenticate_token("legacy-rend-key")
        self.assertEqual(caller.permissions, {ap.PERM_PUBLISH, ap.PERM_READ, ap.PERM_ACK})


class LegacyDetailLinkWithoutSecret(_Base):
    secret = None

    def test_legacy_detail_link_still_opens_when_no_secret_is_configured(self):
        patch.object(b, "publish_ntfy", return_value=True).start()
        patch.object(b, "publish_discord", return_value=None).start()
        alert_id = self.client.post("/v1/alert", json={"severity": 4, "title": "t", "body": "BODY"},
                                    headers=PUB).json()["id"]
        legacy = hmac.new(b"legacy-rend-key", ("detail:" + alert_id).encode(), hashlib.sha256).hexdigest()
        self.assertEqual(self.client.get(f"/v1/detail/{alert_id}", params={"token": legacy}).status_code, 200)


class ApiKeysOnlyInTheHeader(_Base):
    def test_api_key_in_query_string_is_refused(self):
        for param in ("token", "action_token"):
            r = self.client.get("/v1/alerts", params={param: "legacy-rend-key"})
            self.assertEqual(r.status_code, 401, f"API key accepted from ?{param}=")
        self.assertEqual(self.client.get("/v1/alerts", headers=LEGACY_REND).status_code, 200)

    def test_scoped_token_in_query_string_still_acks(self):
        patch.object(b, "publish_ntfy", return_value=True).start()
        patch.object(b, "publish_discord", return_value=None).start()
        alert_id = self.client.post("/v1/alert", json={"severity": 4, "title": "t"}, headers=PUB).json()["id"]
        tok = ap.create_scoped_token(GOOD_SECRET, alert_id, ap.PURPOSE_ACK)
        self.assertEqual(self.client.post(f"/v1/ack/{alert_id}", params={"action_token": tok}).status_code, 200)


class DbDownWithholdsTheCall(_Base):
    def test_t5_during_db_outage_withholds_call_and_uses_the_audible_priority(self):
        b.cfg.call_enabled = True
        with patch.object(b, "_connect", side_effect=sqlite3.OperationalError("unable to open")), \
                patch.object(b, "publish_ntfy", return_value=True) as ntfy, \
                patch.object(b, "publish_discord", return_value=None) as discord, \
                patch.object(b, "place_call", return_value=True) as call:
            r = self.client.post("/v1/alert", json={"severity": 5, "title": "db gone"}, headers=PUB).json()
        call.assert_not_called()
        self.assertEqual(ntfy.call_args.kwargs["priority"], b.cfg.escalation_priority)
        discord.assert_called_once()
        self.assertIs(r["durable"], False)
        self.assertIs(r["call_withheld"], True)
        self.assertIn("call-WITHHELD", r["delivered"])

    def test_t4_during_db_outage_keeps_its_own_priority(self):
        with patch.object(b, "_connect", side_effect=sqlite3.OperationalError("unable to open")), \
                patch.object(b, "publish_ntfy", return_value=True) as ntfy, \
                patch.object(b, "publish_discord", return_value=None):
            r = self.client.post("/v1/alert", json={"severity": 4, "title": "db gone"}, headers=PUB).json()
        self.assertIsNone(ntfy.call_args.kwargs["priority"])
        self.assertIs(r["call_withheld"], False)


if __name__ == "__main__":
    unittest.main()
