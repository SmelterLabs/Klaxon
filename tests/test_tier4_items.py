"""End-to-end tests for Tier-4 multi-item cards and HTTP action buttons."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "tier4_items.db"))

import _tk_compat  # noqa: F401,E402
from fastapi.testclient import TestClient  # noqa: E402
from broker import klaxon_broker as b  # noqa: E402
from renderer.renderer import Alert, BrokerClient, RendererApp, load_backlog  # noqa: E402

SRC = {"source": "server", "max_tier": 5}


def _triage_items(count: int) -> list[dict]:
    return [
        {
            "id": str(i),
            "text": f"Action item #{i}: Send architecture summary and schedule follow-up",
            "meta": "Due: Friday" if i % 2 else None,
            "action": {
                "label": "Create Task",
                "url": f"https://tasks.example.test/api/promote?meeting_id=m1&item_n={i}&t=tok{i}",
                "method": "POST",
            },
        }
        for i in range(1, count + 1)
    ]


class Tier4ItemsBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys={"pub": SRC, "rend": {"source": "renderer", "max_tier": 1}},
            ack_key="rend",
            public_ack_base="https://alerts.example.test/kx",
            ntfy_url="http://ntfy.test",
            ntfy_topic="klaxon",
            ntfy_token=None,
            action_routes=[],
            rules=[],
            quiet_hours=None,
            dedupe_window_min=30,
            call_enabled=False,
            discord_webhook="https://discord.test/hook",
        )
        self.config.start()
        b.init_db()
        self.ntfy_posts: list[dict] = []
        self.discord_posts: list[tuple] = []

        def fake_http_post(url, **kw):
            self.ntfy_posts.append({"url": url, "headers": kw["headers"], "body": kw["content"].decode("utf-8")})
            return Mock(status_code=200, text="")

        def fake_discord(title, body, tier):
            self.discord_posts.append((title, body, tier))
            return "https://discord.test/msg/1"

        self.p_http = patch.object(b.httpx, "post", side_effect=fake_http_post)
        self.p_disc = patch.object(b, "publish_discord", side_effect=fake_discord)
        self.p_http.start()
        self.p_disc.start()
        self.client = TestClient(b.app)

    def tearDown(self):
        self.p_disc.stop()
        self.p_http.stop()
        self.config.stop()
        self.tmp.cleanup()

    def test_validation_rejects_bad_schemes_duplicate_ids_and_over_20_items(self):
        for bad_payload in [
            {
                "severity": 4,
                "title": "Bad scheme",
                "actions": [{"label": "Run", "url": "javascript:alert(1)", "method": "POST"}],
            },
            {
                "severity": 4,
                "title": "Mailto POST",
                "actions": [{"label": "Mail", "url": "mailto:a@example.test", "method": "POST"}],
            },
            {
                "severity": 4,
                "title": "Dup item id",
                "items": [{"id": "1", "text": "A"}, {"id": "1", "text": "B"}],
            },
            {
                "severity": 4,
                "title": "Too many items",
                "items": _triage_items(21),
            },
        ]:
            r = self.client.post("/v1/alert", json=bad_payload, headers={"Authorization": "Bearer pub"})
            self.assertEqual(r.status_code, 422, f"expected 422 for {bad_payload}")

    def test_single_item_alert_includes_phone_action_and_triage_buttons(self):
        triage_url = "https://tasks.example.test/triage/m1?t=triagetok"
        r = self.client.post(
            "/v1/alert",
            headers={"Authorization": "Bearer pub"},
            json={
                "severity": 4,
                "title": "Meeting triage: Integration review",
                "body": "Notes filed: integration",
                "click_url": triage_url,
                "action_label": "Open Triage",
                "items": _triage_items(1),
            },
        )
        self.assertEqual(r.status_code, 200)
        receipt = r.json()
        self.assertEqual(len(receipt["items"]), 1)
        h = self.ntfy_posts[0]["headers"]
        tags = h["Tags"].split(",")
        self.assertIn("kx-rich", tags)
        self.assertIn("http, Create Task,", h["Actions"])
        self.assertIn("view, Open Triage,", h["Actions"])
        parsed = Alert.from_ntfy({
            "priority": 4,
            "title": "Meeting triage: Integration review",
            "message": self.ntfy_posts[0]["body"],
            "tags": tags,
            "click": h.get("Click"),
        })
        self.assertEqual(parsed.broker_id, receipt["id"])
        self.assertTrue(parsed.rich_notice)

    def test_ten_items_round_trip_completion_and_backlog_replay(self):
        triage_url = "https://tasks.example.test/triage/m10?t=tok"
        r = self.client.post(
            "/v1/alert",
            headers={"Authorization": "Bearer pub"},
            json={
                "severity": 4,
                "title": "Weekly pipeline review",
                "body": "10 proposed action items",
                "click_url": triage_url,
                "action_label": "Open Triage",
                "items": _triage_items(10),
            },
        )
        self.assertEqual(r.status_code, 200)
        aid = r.json()["id"]

        ntfy_msg = self.ntfy_posts[0]
        self.assertIn("10. Action item #10", ntfy_msg["body"])
        self.assertIn("10. Action item #10", self.discord_posts[0][1])
        self.assertLessEqual(len(ntfy_msg["headers"]["Actions"].split("; ")), 3)

        card_url = "https://tasks.example.test/items/card-123"
        comp = self.client.post(
            f"/v1/alerts/{aid}/items/3",
            headers={"Authorization": "Bearer rend"},
            json={"completed": True, "result_url": card_url},
        )
        self.assertEqual(comp.status_code, 200)
        self.assertEqual(comp.json()["result_url"], card_url)

        pending = self.client.get("/v1/alerts?state=pending", headers={"Authorization": "Bearer rend"}).json()
        fake_broker = Mock(fetch_open_alerts=Mock(return_value=pending["alerts"]))
        submitted: list[Alert] = []
        fake_app = Mock(submit=Mock(side_effect=lambda a: (submitted.append(a), True)[1]))
        load_backlog(fake_broker, fake_app, logging.getLogger("test"))
        self.assertEqual(len(submitted), 1)
        replayed = submitted[0]
        self.assertEqual(len(replayed.items), 10)
        item3 = next(it for it in replayed.items if it["id"] == "3")
        self.assertTrue(item3["completed"])
        self.assertEqual(item3["result_url"], card_url)

        bc = BrokerClient("http://testserver", "rend", logging.getLogger("test"))
        with patch.object(bc, "fetch_alert", side_effect=lambda bid: self.client.get(
            f"/v1/alerts/{bid}", headers={"Authorization": "Bearer rend"}
        ).json()):
            sse_alert = Alert.from_ntfy({
                "priority": 4,
                "title": "Weekly pipeline review",
                "message": ntfy_msg["body"],
                "tags": ntfy_msg["headers"]["Tags"].split(","),
                "click": triage_url,
            })
            hydrated = bc.hydrate_alert(sse_alert)
        self.assertEqual(hydrated.body, "10 proposed action items")
        self.assertEqual(len(hydrated.items), 10)
        self.assertTrue(next(it for it in hydrated.items if it["id"] == "3")["completed"])


class Tier4ActionExecutionTests(unittest.TestCase):
    def test_invoke_action_handles_success_and_failure_against_http_receiver(self):
        calls: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                calls.append(self.path)
                if "fail" in self.path:
                    raw = json.dumps({"ok": False, "error": "Task board offline"}).encode()
                    self.send_response(500)
                else:
                    raw = json.dumps({
                        "ok": True,
                        "already_promoted": False,
                        "task_url": "https://tasks.example.test/items/card1",
                    }).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            import queue
            app = RendererApp.__new__(RendererApp)
            app.log = logging.getLogger("test")
            app.queue = queue.Queue()
            app.broker = Mock(complete_item=Mock(return_value=True))
            app._open_click = Mock(return_value=True)
            alert = Alert(severity=4, title="Test", broker_id="a1")

            results: list[tuple] = []
            app._invoke_action(
                alert,
                {"label": "Create Task", "url": f"http://127.0.0.1:{port}/promote?item=1", "method": "POST"},
                lambda ok, url, alr, err: results.append((ok, url, alr, err)),
                item_id="1",
            )
            app.queue.get(timeout=5)()
            self.assertEqual(results[-1], (True, "https://tasks.example.test/items/card1", False, ""))
            app.broker.complete_item.assert_called_once_with(
                "a1", "1", "https://tasks.example.test/items/card1"
            )

            app._invoke_action(
                alert,
                {"label": "Create Task", "url": f"http://127.0.0.1:{port}/fail", "method": "POST"},
                lambda ok, url, alr, err: results.append((ok, url, alr, err)),
                item_id="2",
            )
            app.queue.get(timeout=5)()
            self.assertEqual(results[-1][0], False)
            self.assertIn("Task board offline", results[-1][3])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_powershell_helper_serializes_nested_items_json_above_depth_2(self):
        received: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                received.append(json.loads(self.rfile.read(n).decode("utf-8")))
                body = json.dumps({
                    "id": "abc123456789",
                    "durable": True,
                    "suppressed": False,
                    "delivered": ["ntfy"],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        if os.name != "nt":
            self.skipTest("Windows PowerShell helper check")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                key_file = Path(td) / "pc.key"
                key_file.write_text("test-key", encoding="utf-8")
                items_json = json.dumps(_triage_items(1))
                env = dict(os.environ, KLAXON_KEY_FILE=str(key_file), KLAXON_BROKER=f"http://127.0.0.1:{port}")
                proc = subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(Path(__file__).resolve().parents[1] / "helpers" / "alert.ps1"),
                        "-Severity",
                        "4",
                        "-Title",
                        "Triage helper test",
                        "-ClickUrl",
                        "https://tasks.example.test/triage/m1?t=x",
                        "-ActionLabel",
                        "Open Triage",
                        "-ItemsJson",
                        items_json,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(len(received), 1)
                sent_item = received[0]["items"][0]
                self.assertIsInstance(sent_item["action"], dict)
                self.assertEqual(sent_item["action"]["label"], "Create Task")
                self.assertEqual(received[0]["action_label"], "Open Triage")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
