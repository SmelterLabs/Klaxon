"""Behavior checks for persistent delivery, rule-driven presentation, action routing, and restart recovery.

All network/sound/browser effects are mocked; the database is disposable.
"""
import logging
import os
from pathlib import Path
import queue
import tempfile
import unittest
from unittest.mock import Mock, patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ["KLAXON_CONFIG_DIR"] = _sandbox.name
os.environ["KLAXON_DB_PATH"] = str(Path(_sandbox.name) / "startup.db")

import _tk_compat  # noqa: F401  (tkinter stand-in for Linux)
from fastapi.testclient import TestClient
from broker import klaxon_broker as b
from broker.click_targets import action_target, normalize_schemes, valid_target
from renderer.renderer import Alert, BrokerClient, RendererApp, load_backlog

GENERIC_DASHBOARD = "https://dashboard.example.test/quotas"


class BrokerActions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys={"test": {"source": "workstation", "max_tier": 5}},
            ack_key="read-only-test-signing-secret",
            public_ack_base="https://alerts.example.test/kx",
            action_routes=[],
            allowed_schemes=normalize_schemes(),
            rules=[],
            quiet_hours=None,
            call_enabled=False,
        )
        self.config.start()
        b.init_db()
        self.discord = patch.object(b, "publish_discord", return_value="")
        self.ntfy = patch.object(b, "publish_ntfy", return_value=True)
        self.discord.start()
        self.publish = self.ntfy.start()
        self.client = TestClient(b.app)
        self.headers = {"Authorization": "Bearer test"}

    def tearDown(self):
        self.ntfy.stop()
        self.discord.stop()
        self.config.stop()
        self.tmp.cleanup()

    def post(self, title="Quota reset: Primary", severity=4, **kwargs):
        return b.post_alert(
            b.AlertIn(title=title, severity=severity, **kwargs),
            {"source": "workstation", "max_tier": 5},
        )

    def test_default_retains_t4_and_replace_url_makes_action_specific(self):
        b.cfg.action_routes = [
            {
                "source": "workstation",
                "title_prefix": "Quota reset: Primary",
                "replace_url": GENERIC_DASHBOARD,
                "url": GENERIC_DASHBOARD + "#account=primary",
                "label": "Open Primary",
            }
        ]
        r = self.post(click_url=GENERIC_DASHBOARD)
        self.assertEqual((r["severity_effective"], r["presentation"]), (4, "default"))
        self.assertEqual(r["click_url"], GENERIC_DASHBOARD + "#account=primary")
        self.assertEqual(r["action_label"], "Open Primary")

    def test_rules_apply_quiet_persistent_and_group_key_prefix(self):
        b.cfg.rules = [
            {
                "match": {"source": "workstation", "title_prefix": "Quota reset: "},
                "action": {
                    "max_tier": 3,
                    "presentation": "quiet-persistent",
                    "group_key_prefix": "quota:",
                },
            }
        ]
        for title, severity, expected, expected_group in [
            ("Quota reset: Primary", 4, 3, "quota:primary"),
            ("Unrelated failure", 4, 4, None),
        ]:
            with self.subTest(title=title, severity=severity):
                r = self.post(title, severity)
                self.assertEqual(r["severity_effective"], expected)
                self.assertEqual(
                    r["presentation"],
                    "quiet-persistent" if expected == 3 else "default",
                )
                self.assertEqual(r["group_key"], expected_group)
        quiet = self.client.get("/v1/alerts?state=pending", headers=self.headers).json()["alerts"]
        self.assertEqual(len(quiet), 2)
        self.assertTrue(next(a for a in quiet if a["severity_effective"] == 3)["ack_required"])

    def test_quiet_hours_preserve_rule_quiet_persistent_presentation(self):
        b.cfg.rules = [
            {
                "match": {"title_prefix": "Quota reset: "},
                "action": {"presentation": "quiet-persistent", "group_key_prefix": "quota:"},
            }
        ]
        with patch.object(b, "apply_rules", return_value=(3, False, ["quiet-hours:3"])):
            r = self.post()
            self.assertEqual(r["presentation"], "quiet-persistent")
            self.assertEqual(r["group_key"], "quota:primary")

    def test_record_exists_before_notification_and_fast_ack_survives(self):
        def fast_open(alert_id, *args):
            b.ack_alert(alert_id, {"source": "test"})
            return True

        self.publish.side_effect = fast_open
        r = self.post()
        self.assertIsNotNone(b.get_alert(r["id"], {})["acked_at"])

    def test_pending_pagination_cannot_be_buried_by_low_priority(self):
        with b._db() as conn:
            conn.executemany(
                "INSERT INTO alerts(id,ts,source,sev_declared,sev_effective,title,presentation)"
                " VALUES(?, '2026-10-20 00:00:00','workstation',?,?,?,?)",
                [(f"{i:06}", 3 if i % 2 else 4, 3 if i % 2 else 4, str(i),
                  "quiet-persistent" if i % 2 else "default") for i in range(505)] +
                [(f"noise{i}", 2, 2, "noise", "default") for i in range(600)])
        first = b.list_alerts("pending", 500, None, {})
        second = b.list_alerts("pending", 500, first["next_cursor"], {})
        self.assertEqual(len(first["alerts"]), 500)
        self.assertEqual(len(second["alerts"]), 5)
        self.assertEqual(len({a["id"] for a in first["alerts"] + second["alerts"]}), 505)
        self.assertIsNone(second["next_cursor"])

    def test_detail_fallback_scoped_escaped_and_read_only(self):
        r = self.post(title="<script>alert(1)</script>", body="<img src=x onerror=evil()>")
        path = r["click_url"].split("/kx", 1)[1]
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertIn("&lt;img", response.text)
        self.assertNotIn("<script>", response.text)
        self.assertEqual(self.client.get(path.replace(r["id"], "other")).status_code, 403)
        self.assertEqual(self.client.get(f"/v1/detail/{r['id']}").status_code, 403)
        self.assertIsNone(b.get_alert(r["id"], {})["acked_at"])

    def test_fallback_route_applies_when_click_url_is_omitted(self):
        b.cfg.action_routes = [{"source": "workstation", "title_prefix": "Service failed",
                               "url": "mailto:owner@example.test", "label": "Email owner"}]
        r = self.post(title="Service failed: test")
        self.assertTrue(r["click_url"].startswith("mailto:owner@example.test?subject="))
        self.assertEqual(r["action_label"], "Email owner")

    def test_explicit_destination_wins(self):
        target, label = action_target("workstation", "Quota reset: Primary", "",
                                     "https://example.test/account", "Fix account", [])
        self.assertEqual((target, label), ("https://example.test/account", "Fix account"))
        for bad in ("javascript:alert(1)", "file:///etc/passwd", "https://[", "https://x\nbad"):
            self.assertFalse(valid_target(bad))

    def test_quiet_transport_round_trip_is_silent_and_retains_identity(self):
        self.ntfy.stop()
        with patch.object(b.httpx, "post", return_value=Mock(status_code=200)) as post:
            self.assertTrue(b.publish_ntfy("abc", 3, "Reset", "ready", GENERIC_DASHBOARD,
                True, "quiet-persistent", "Open account", "quota:primary"))
            headers = post.call_args.kwargs["headers"]
        self.assertEqual(headers["Priority"], "2")
        alert = Alert.from_ntfy({"priority": int(headers["Priority"]),
                                "tags": headers["Tags"].split(","), "title": "Reset"})
        self.assertEqual((alert.severity, alert.broker_id, alert.presentation,
                          alert.action_label, alert.group_key),
                         (3, "abc", "quiet-persistent", "Open account", "quota:primary"))


class RendererRecovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = Path(self.tmp.name) / "pending.json"
        self.log = logging.getLogger("test")

    def tearDown(self):
        self.tmp.cleanup()

    def client(self):
        return BrokerClient("http://example.test", "test", self.log, self.path)

    def test_dismissal_survives_offline_restart_until_acknowledged(self):
        client = self.client()
        self.assertTrue(client.ack_later("a"))
        restarted = self.client()
        self.assertTrue(restarted.pending_ack("a"))
        with patch.object(restarted, "ack", return_value=False):
            restarted.flush_acks()
        self.assertTrue(self.client().pending_ack("a"))
        with patch.object(restarted, "ack", return_value=True):
            restarted.flush_acks()
        self.assertFalse(self.client().pending_ack("a"))

    def test_failed_local_save_keeps_alert_pending(self):
        client = self.client()
        with patch.object(client, "_save_acks", side_effect=OSError("disk unavailable")):
            self.assertFalse(client.ack_later("a"))
        self.assertFalse(client.pending_ack("a"))

    def test_damaged_receipt_does_not_disable_alert_renderer(self):
        self.path.write_text("{damaged", encoding="utf-8")
        client = self.client()
        self.assertFalse(client.pending_ack("a"))
        preserved = list(self.path.parent.glob("pending.json.corrupt-*"))
        self.assertEqual(len(preserved), 1)
        self.assertEqual(preserved[0].read_text(), "{damaged")
        self.assertTrue(client.ack_later("new"))

    def test_offline_open_uses_alert_click_when_present(self):
        import requests
        client = self.client()
        alert = Alert(4, "Old alert", broker_id="a", click=None)
        with patch("renderer.renderer.requests.get", side_effect=requests.ConnectionError("offline")):
            self.assertIsNone(client.current_action(alert))
            alert.click = "https://example.test/status"
            self.assertEqual(client.current_action(alert), alert.click)

    def test_quiet_dispatch_does_not_call_toast_chime_or_urgent_ui(self):
        app = RendererApp.__new__(RendererApp)
        app.broker, app.log, app._seen_ids = self.client(), self.log, set()
        app._render_quiet = Mock()
        app._render_tier4 = Mock()
        app._render_tier5 = Mock()
        app._render_toast = Mock()
        alert = Alert(3, "Ready", broker_id="a", presentation="quiet-persistent")
        app._render(alert)
        app._render(alert)
        app._render_quiet.assert_called_once()
        app._render_toast.assert_not_called()
        app._render_tier4.assert_not_called()
        app._render_tier5.assert_not_called()

    def test_open_reports_handoff_failure_and_success_on_ui_queue(self):
        app = RendererApp.__new__(RendererApp)
        app.broker, app.log, app.queue = self.client(), self.log, queue.Queue()
        success, failure = Mock(), Mock()
        alert = Alert(4, "Failure", click="https://example.test/fix")
        for accepted, expected in [(False, failure), (True, success)]:
            with patch.object(app, "_open_click", return_value=accepted):
                app._open_alert(alert, success, failure)
                callback = app.queue.get(timeout=2)
                self.assertIs(callback, expected)
                callback()
        success.assert_called_once()
        failure.assert_called_once()

    def test_replay_includes_quiet_but_excludes_regular_t3(self):
        broker, app = Mock(), Mock()
        broker.fetch_open_alerts.return_value = [
            {"id": "quiet", "severity_effective": 3, "presentation": "quiet-persistent"},
            {"id": "toast", "severity_effective": 3},
            {"id": "acked", "severity_effective": 4, "acked_at": "yesterday"}]
        load_backlog(broker, app, self.log)
        app.submit.assert_called_once()
        self.assertEqual(app.submit.call_args.args[0].broker_id, "quiet")


if __name__ == "__main__":
    unittest.main()
