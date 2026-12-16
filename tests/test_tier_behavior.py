"""Pins how each severity tier behaves TODAY, end to end.

sender payload -> broker rules -> audit row -> ntfy headers -> renderer Alert
-> renderer dispatch (which window/toast) -> startup replay.

Every network, sound and window effect is replaced; only the broker's own code
and the renderer's own parsing/dispatch run. If a change alters a tier's
routing, one of these fails and names the tier.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime
from email.header import decode_header, make_header
from pathlib import Path
from unittest.mock import Mock, patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "tiers.db"))

import _tk_compat  # noqa: F401,E402  (tkinter stand-in for Linux)
from broker import klaxon_broker as b  # noqa: E402
from renderer.renderer import Alert, RendererApp, load_backlog  # noqa: E402

SRC = {"source": "pc", "max_tier": 5}


class _Resp:
    def __init__(self, status=200, body=None):
        self.status_code, self._body, self.text = status, body or {}, ""

    def json(self):
        return self._body


class _Fanout:
    """Records every outbound HTTP post the broker makes, by destination."""

    def __init__(self):
        self.ntfy: list[dict] = []
        self.calls: list[dict] = []

    def post(self, url, **kw):
        if url.startswith(b.cfg.ntfy_url):
            self.ntfy.append({"url": url, "headers": kw["headers"], "body": kw["content"]})
            return _Resp(200)
        if url == b.cfg.call_url:
            self.calls.append(kw["json"])
            return _Resp(200, {"ok": True})
        raise AssertionError(f"unexpected outbound post {url}")


def ntfy_to_renderer(post: dict) -> Alert:
    """Shape an ntfy SSE message exactly as the PC renderer would receive it."""
    h = post["headers"]
    return Alert.from_ntfy({
        "id": "ntfy1", "time": 1700000000, "event": "message",
        "priority": int(h["Priority"]),
        "title": str(make_header(decode_header(h["Title"]))),
        "message": post["body"].decode("utf-8"),
        "tags": h["Tags"].split(","),
        "click": h.get("Click"),
    })


class TierRouting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys={"test": SRC},
            ack_key="renderer-key", public_ack_base="https://alerts.example.test/kx",
            ntfy_url="http://ntfy.test", ntfy_topic="klaxon", ntfy_token=None,
            action_routes=[], rules=[], quiet_hours=None,
            dedupe_window_min=30,
            call_enabled=True, call_provider="webhook", call_key="call-key", call_to_number="+15550000100",
            call_url="http://bridge.test/outbound-call",
            discord_webhook="https://discord.test/hook",
        )
        self.config.start()
        b.init_db()
        self.fan = _Fanout()
        self.posts = patch.object(b.httpx, "post", side_effect=self.fan.post)
        self.posts.start()
        self.discord = patch.object(b, "publish_discord", return_value="https://discord.test/msg/1")
        self.discord.start()
        self.sleep = patch.object(b.time, "sleep")
        self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        self.discord.stop()
        self.posts.stop()
        self.config.stop()
        self.tmp.cleanup()

    def post(self, severity, title=None, **kw):
        title = title or f"Tier {severity} test"
        return b.post_alert(b.AlertIn(severity=severity, title=title, body="body text", **kw), SRC)

    def pending_ids(self):
        return {a["id"] for a in b.list_alerts("pending", 50, None, SRC)["alerts"]}

    # ---- tier 1: Discord only ------------------------------------------------

    def test_tier1_is_discord_only_and_never_reaches_ntfy_or_pc(self):
        r = self.post(1)
        self.assertEqual(r["severity_effective"], 1)
        self.assertEqual(r["delivered"], ["discord"])
        self.assertEqual(self.fan.ntfy, [])
        self.assertEqual(self.fan.calls, [])
        self.assertFalse(r["suppressed"])
        self.assertNotIn(r["id"], self.pending_ids())
        self.assertEqual(b.get_alert(r["id"], SRC)["ack_required"], 0)

    # ---- tier 2: silent toast, silent push ----------------------------------

    def test_tier2_ntfy_priority_2_no_ack_no_phone_action(self):
        r = self.post(2)
        self.assertEqual(r["delivered"], ["discord", "ntfy"])
        h = self.fan.ntfy[0]["headers"]
        self.assertEqual(h["Priority"], "2")
        tags = h["Tags"].split(",")
        self.assertIn(f"kx-{r['id']}", tags)
        self.assertNotIn("ack", tags)
        self.assertNotIn("Actions", h)
        self.assertNotIn(r["id"], self.pending_ids())
        alert = ntfy_to_renderer(self.fan.ntfy[0])
        self.assertEqual((alert.severity, alert.broker_id, alert.ack_required, alert.presentation),
                         (2, r["id"], False, "default"))

    # ---- tier 3: toast with sound, silent push ------------------------------

    def test_tier3_ntfy_priority_3_not_replayed_on_restart(self):
        r = self.post(3)
        self.assertEqual(r["delivered"], ["discord", "ntfy"])
        self.assertEqual(self.fan.ntfy[0]["headers"]["Priority"], "3")
        self.assertNotIn(r["id"], self.pending_ids())
        self.assertEqual(ntfy_to_renderer(self.fan.ntfy[0]).severity, 3)

    def test_tier3_quiet_persistent_is_silent_on_phone_but_persistent_on_pc(self):
        r = self.post(3, presentation="quiet-persistent", group_key="usage:test")
        h = self.fan.ntfy[0]["headers"]
        self.assertEqual(h["Priority"], "2", "phone must stay silent")
        self.assertIn("kx-quiet-persistent", h["Tags"].split(","))
        self.assertTrue(b.get_alert(r["id"], SRC)["ack_required"], "quiet cards are always ack-tracked")
        self.assertIn(r["id"], self.pending_ids(), "quiet cards survive a renderer restart")
        alert = ntfy_to_renderer(self.fan.ntfy[0])
        self.assertEqual((alert.severity, alert.presentation, alert.group_key, alert.ack_required),
                         (3, "quiet-persistent", "usage:test", True))

    def test_quiet_presentation_is_ignored_unless_effective_tier_is_3(self):
        r = self.post(4, presentation="quiet-persistent")
        self.assertEqual(r["presentation"], "default")
        self.assertEqual(self.fan.ntfy[0]["headers"]["Priority"], "4")

    # ---- tier 4: persistent popup, normal push ------------------------------

    def test_tier4_priority_4_pending_but_not_ack_required_by_default(self):
        r = self.post(4)
        self.assertEqual(r["delivered"], ["discord", "ntfy"])
        h = self.fan.ntfy[0]["headers"]
        self.assertEqual(h["Priority"], "4")
        self.assertNotIn("ack", h["Tags"].split(","))
        self.assertNotIn("Actions", h, "no phone Dismiss button unless ack_required")
        self.assertIn(r["id"], self.pending_ids(), "tier 4 is replayed to the PC on restart")
        self.assertEqual(self.fan.calls, [], "tier 4 never places a call")
        self.assertEqual(ntfy_to_renderer(self.fan.ntfy[0]).severity, 4)

    def test_tier4_with_ack_required_gets_phone_dismiss_button(self):
        r = self.post(4, ack_required=True)
        h = self.fan.ntfy[0]["headers"]
        self.assertIn("ack", h["Tags"].split(","))
        self.assertTrue(h["Actions"].startswith("http, Dismiss, https://alerts.example.test/kx/v1/ack/" + r["id"]))
        self.assertIn("clear=true", h["Actions"])

    # ---- tier 5: siren popup, push with STOP, outbound call ----------------

    def test_tier5_priority_5_ack_required_stop_button_and_call(self):
        r = self.post(5)
        self.assertEqual(r["delivered"], ["discord", "ntfy", "call"])
        h = self.fan.ntfy[0]["headers"]
        self.assertEqual(h["Priority"], "5")
        self.assertIn("ack", h["Tags"].split(","))
        self.assertTrue(h["Actions"].startswith("http, STOP ALARM, https://alerts.example.test/kx/v1/ack/" + r["id"]))
        self.assertIn("headers.Authorization=Bearer renderer-key", h["Actions"])
        self.assertEqual(len(self.fan.calls), 1)
        call = self.fan.calls[0]
        self.assertEqual((call["to_number"], call["context_pack"]["severity"], call["context_pack"]["alert_id"]),
                         ("+15550000100", 5, r["id"]))
        self.assertIn("Tier 5 test", call["greeting"])
        self.assertIn(r["id"], self.pending_ids())
        self.assertEqual(b.health()["open_unacked_t5"], 1)
        alert = ntfy_to_renderer(self.fan.ntfy[0])
        self.assertEqual((alert.severity, alert.ack_required), (5, True))

    def test_tier5_call_is_skipped_when_disabled_and_recorded_when_failing(self):
        b.cfg.call_enabled = False
        self.assertEqual(self.post(5)["delivered"], ["discord", "ntfy"])
        b.cfg.call_enabled = True
        with patch.object(b, "place_call", return_value=False):
            self.assertEqual(self.post(5, "Second")["delivered"], ["discord", "ntfy", "call-FAILED"])

    def test_tier5_ack_clears_pending_and_health_count(self):
        r = self.post(5)
        b.ack_alert(r["id"], {"source": "renderer"})
        self.assertNotIn(r["id"], self.pending_ids())
        self.assertEqual(b.health()["open_unacked_t5"], 0)
        # Acking twice is idempotent; unknown ids are 404.
        b.ack_alert(r["id"], {"source": "renderer"})
        with self.assertRaises(b.HTTPException):
            b.ack_alert("nope", {"source": "renderer"})

    # ---- rules layer, as configured today ------------------------------------

    def test_source_cap_fails_open_at_cap_never_drops(self):
        r = b.post_alert(b.AlertIn(severity=5, title="capped"), {"source": "renderer", "max_tier": 1})
        self.assertEqual((r["severity_effective"], r["suppressed"]), (1, False))
        self.assertIn("source-cap:1", r["rules_applied"])
        self.assertEqual(r["delivered"], ["discord"])

    def test_quiet_hours_demote_only_tier4(self):
        b.cfg.quiet_hours = {"start": "00:00", "end": "23:59", "demote_4_to": 3}
        # Pin the clock: the window excludes 23:59, so the real time made this
        # fail for one minute a day.
        with patch.object(b, "_now_local", return_value=datetime(2026, 1, 1, 12, 0)):
            self.assertEqual(self.post(4)["severity_effective"], 3)
            self.assertEqual(self.post(5, "still loud")["severity_effective"], 5)
            self.assertEqual(self.post(3, "unchanged")["severity_effective"], 3)

    def test_rule_cap_raise_and_mute(self):
        b.cfg.rules = [
            {"match": {"source": "pc", "title_contains": "noisy"}, "action": {"max_tier": 2}},
            {"match": {"title_contains": "insurance"}, "action": {"min_tier": 4}},
            {"match": {"source": "pc", "title_contains": "ignore me"}, "action": {"mute": True}},
        ]
        self.assertEqual(self.post(5, "noisy thing")["severity_effective"], 2)
        self.assertEqual(self.post(2, "insurance lapse")["severity_effective"], 4)
        muted = self.post(5, "ignore me please")
        self.assertTrue(muted["suppressed"])
        self.assertIn("suppressed:mute", muted["rules_applied"])
        self.assertEqual(muted["delivered"], [])
        # Muted alerts are still on the record (never silently vanish).
        self.assertEqual(b.get_alert(muted["id"], SRC)["suppressed"], 1)

    def test_dedupe_suppresses_exact_repeat_within_window_but_records_it(self):
        first = self.post(4, "Disk full")
        repeat = self.post(4, "Disk full")
        self.assertFalse(first["suppressed"])
        self.assertTrue(repeat["suppressed"])
        self.assertIn("suppressed:dedupe-30m", repeat["rules_applied"])
        self.assertEqual(len(self.fan.ntfy), 1)
        self.assertEqual(b.get_alert(repeat["id"], SRC)["suppressed"], 1)
        # A different dedupe_key under the same title is a different alert.
        self.assertFalse(self.post(4, "Disk full", dedupe_key="disk:/var")["suppressed"])


class RendererDispatchByTier(unittest.TestCase):
    """Which surface each tier reaches on the PC, and what restart replays."""

    def app(self):
        app = RendererApp.__new__(RendererApp)
        app.broker = Mock(pending_ack=Mock(return_value=False))
        app.log = Mock()
        app._seen_ids = set()
        for name in ("_render_quiet", "_render_tier4", "_render_tier5", "_render_toast"):
            setattr(app, name, Mock())
        return app

    def test_dispatch_table(self):
        cases = [
            (Alert(5, "t"), "_render_tier5", None),
            (Alert(4, "t"), "_render_tier4", None),
            (Alert(3, "t"), "_render_toast", False),
            (Alert(3, "t", presentation="quiet-persistent"), "_render_quiet", None),
            (Alert(2, "t"), "_render_toast", True),
        ]
        for alert, method, silent in cases:
            with self.subTest(tier=alert.severity, presentation=alert.presentation):
                app = self.app()
                app._render(alert)
                called = [n for n in ("_render_quiet", "_render_tier4", "_render_tier5", "_render_toast")
                          if getattr(app, n).called]
                self.assertEqual(called, [method])
                if silent is not None:
                    self.assertEqual(getattr(app, method).call_args.kwargs["silent"], silent)

    def test_same_broker_id_renders_once_even_if_queued_twice(self):
        app = self.app()
        a = Alert(4, "dup", broker_id="x")
        app._render(a)
        app._render(a)
        app._render_tier4.assert_called_once()

    def test_restart_replay_only_tier4_tier5_and_quiet(self):
        broker, app = Mock(), Mock()
        broker.fetch_open_alerts.return_value = [
            {"id": "t5", "severity_effective": 5, "ts": "2026-10-30 10:00:00"},
            {"id": "t4", "severity_effective": 4, "ts": "2026-10-30 10:00:00"},
            {"id": "q3", "severity_effective": 3, "presentation": "quiet-persistent"},
            {"id": "t3", "severity_effective": 3},
            {"id": "t2", "severity_effective": 2},
            {"id": "done", "severity_effective": 5, "acked_at": "2026-10-30 10:05:00"},
        ]
        load_backlog(broker, app, Mock())
        self.assertEqual([c.args[0].broker_id for c in app.submit.call_args_list], ["t5", "t4", "q3"])


if __name__ == "__main__":
    unittest.main()
