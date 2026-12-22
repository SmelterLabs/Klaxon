"""End-to-end release journeys against the combined broker and desktop client.

No dependency overrides, replacement routes, production configuration, external
connections, alerts, or phone calls. Only HTTP delivery is faked. The real
SQLite/outbox/app routes execute; a fake clock drives retries.
"""
from __future__ import annotations

from contextlib import ExitStack, closing
import importlib
import importlib.util
import json
import logging
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx
from fastapi.testclient import TestClient


ROOT = Path(os.environ.get("KLAXON_RELEASE_ROOT", Path(__file__).resolve().parents[1])).resolve()
PUBLISHER = "fixture-publisher"
OTHER = "fixture-other-publisher"
RENDERER = "fixture-renderer"
OPERATOR = "fixture-operator"
SOURCE = "release-monitor"
ACTION = "https://repairs.example.test/existing-card"


class ReleaseJourney(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT))
        cls.addClassCleanup(lambda: sys.path.remove(str(ROOT)))
        package = importlib.import_module("broker")
        if not any(Path(p).resolve() == ROOT / "broker" for p in package.__path__):
            raise AssertionError("Wrong broker package cached; run acceptance in a fresh interpreter")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.db = self.directory / "release.sqlite"
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, {
            "KLAXON_CONFIG_DIR": str(self.directory), "KLAXON_DB_PATH": str(self.db),
            "KLAXON_TOKEN_SECRET": "fixture-server-secret-for-release-only-123456789",
        }))
        (self.directory / "signing.fixture").write_text(
            "fixture-server-secret-for-release-only-123456789", encoding="utf-8")
        config = {
            "ntfy_url": "https://ntfy.example.test", "ntfy_topic": "release-fixture",
            "public_ack_base": "https://release.example.test",
            "token_secret_file": str(self.directory / "signing.fixture"),
            "call": {"enabled": False},
            "redelivery": {"enabled": True, "max_attempts": 5, "min_spacing_seconds": 5},
            "escalation": {"enabled": True, "after_minutes": 1, "retry_seconds": 5},
            "admission": {"response_wait_seconds": 0},
        }
        keys = {"keys": [
            {"key": PUBLISHER, "source": SOURCE, "max_tier": 5, "roles": ["publisher"]},
            {"key": OTHER, "source": "release-other", "max_tier": 5, "roles": ["publisher"]},
            {"key": RENDERER, "source": "renderer", "max_tier": 1, "roles": ["renderer"]},
            {"key": OPERATOR, "source": "release-operator", "max_tier": 5, "roles": ["operator"]},
        ]}
        for filename, contents in (("broker.yml", config), ("keys.yml", keys),
                                   ("rules.yml", {"dedupe_window_minutes": 30, "rules": []})):
            (self.directory / filename).write_text(json.dumps(contents), encoding="utf-8")
        self.sent = []
        self.attempted = []
        self.fail_notifications = 0
        self.now = time.time()
        self.stack.enter_context(patch("httpx.post", side_effect=self.delivery))
        self.stack.enter_context(patch("httpx.get", side_effect=AssertionError("unexpected external GET")))
        self.stack.enter_context(patch.object(socket, "create_connection",
            side_effect=AssertionError("offline release acceptance forbids external connections")))
        self.stack.enter_context(patch("requests.sessions.Session.request",
            side_effect=AssertionError("unexpected physical requests transport")))
        self.load_application()

    def load_application(self):
        if hasattr(self, "broker"):
            self.broker.outbox.stop()
        name = "broker._release_journey_" + str(time.time_ns())
        spec = importlib.util.spec_from_file_location(name, ROOT / "broker" / "klaxon_broker.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        self.addCleanup(lambda: sys.modules.pop(name, None))
        spec.loader.exec_module(module)
        self.broker = module
        self.assertTrue(hasattr(module, "outbox"), "combined candidate has no durable outbox")
        module.outbox.clock = lambda: self.now
        self.addCleanup(module.outbox.stop)
        self.stack.enter_context(patch.object(module, "RETRY_PAUSE_S", 0))
        module.init_db()
        self.client = TestClient(module.app)
        self.addCleanup(self.client.close)

    def delivery(self, url, **kwargs):
        self.assertEqual(url, "https://ntfy.example.test/release-fixture",
                         "unexpected external delivery destination")
        status = 503 if self.fail_notifications else 200
        if self.fail_notifications:
            self.fail_notifications -= 1
        record = {"headers": dict(kwargs.get("headers", {})), "content": kwargs.get("content")}
        self.attempted.append(record)
        if status == 200:
            self.sent.append(record)
        return httpx.Response(status, request=httpx.Request("POST", url), text="fixture transport")

    def request(self, method, path, *, key=RENDERER, expected=200, **kwargs):
        response = self.client.request(method, path, headers={"Authorization": f"Bearer {key}"}, **kwargs)
        if expected is not None:
            allowed = expected if isinstance(expected, tuple) else (expected,)
            self.assertIn(response.status_code, allowed,
                          f"{method} {path}: HTTP {response.status_code}: {response.text[:800]}")
        return response

    def publish(self, request_id, *, key=PUBLISHER, **fields):
        payload = {"request_id": request_id, "severity": 4, "title": "Release fixture failure",
                   "body": "Offline test report", "click_url": ACTION}
        payload.update(fields)
        response = self.request("POST", "/v1/alert", key=key, expected=None, json=payload)
        self.assertIn(response.status_code, (200, 201, 202), response.text)
        receipt = response.json()
        self.assertIs(receipt.get("durable"), True, receipt)
        self.assertIsInstance(receipt.get("id"), str, receipt)
        self.assertIsInstance(receipt.get("suppressed"), bool, receipt)
        self.assertIsInstance(receipt.get("delivered"), list, receipt)
        return receipt

    def sweep(self, seconds=61):
        self.now += seconds
        self.broker.redeliver_failed()
        self.broker.escalate_unacked_t5()

    def alert(self, identity):
        return self.request("GET", f"/v1/alerts/{identity}").json()

    def test_lost_response_retry_reuses_receipt_without_second_notification(self):
        first = self.publish("lost-response")
        retried = self.publish("lost-response")
        self.assertEqual(retried["id"], first["id"], (first, retried))
        self.assertFalse(retried["suppressed"], retried)
        self.sweep()
        self.assertEqual(len(self.sent), 1, self.sent)
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM alerts").fetchone()[0], 1)

    def test_pending_notification_survives_restart_and_eventually_delivers(self):
        self.fail_notifications = 2
        first = self.publish("temporary-outage")
        self.assertEqual(self.sent, [])
        self.assertTrue(any("ntfy" in leg for leg in first["delivered"]), first)
        self.load_application()
        self.broker.outbox.recover(ambiguous_legs={"call"})
        retried = self.publish("temporary-outage")
        self.assertEqual(first["id"], retried["id"])
        self.sweep()
        self.assertEqual(len(self.sent), 1, self.sent)
        self.assertIn("kx-" + first["id"], self.sent[0]["headers"]["Tags"])
        self.sweep()
        self.assertEqual(len(self.sent), 1, "sent notification must not be redelivered")

    def test_retry_identity_is_source_scoped_over_actual_http_routes(self):
        first = self.publish("same-request")
        other = self.publish("same-request", key=OTHER)
        self.assertNotEqual(first["id"], other["id"])
        self.assertEqual(self.publish("same-request")["id"], first["id"])
        self.assertEqual(self.publish("same-request", key=OTHER)["id"], other["id"])
        self.assertEqual(len(self.sent), 2)

    def test_critical_escalation_retries_until_explicit_ack_cancels_it(self):
        first = self.publish("critical-first", severity=5, ack_required=False)
        self.assertTrue(self.alert(first["id"])["ack_required"], "effective T5 cannot opt out of ack")
        before = len(self.attempted)
        self.fail_notifications = 2
        self.sweep()
        self.assertEqual(len(self.attempted), before + 2)
        self.assertIn("kx-escalated", self.attempted[-1]["headers"]["Tags"])
        self.assertEqual(self.attempted[-1]["headers"]["Priority"], "5", "calls are off: as loud as the first push")
        self.request("POST", f"/v1/ack/{first['id']}", key=RENDERER)
        self.assertIsNotNone(self.alert(first["id"])["acked_at"])
        accepted, attempted = len(self.sent), len(self.attempted)
        self.sweep(seconds=600)
        self.assertEqual(len(self.sent), accepted, "explicit critical ack must cancel fallback delivery")
        self.assertEqual(len(self.attempted), attempted, "acked fallback must not even be attempted")

    def test_renderer_backlog_and_durable_ack_queue_cross_real_routes(self):
        renderer = importlib.import_module("renderer.renderer")
        self.assertEqual(Path(renderer.__file__).resolve(), ROOT / "renderer" / "renderer.py")
        receipt = self.publish("pending-alert")
        pending = self.request("GET", "/v1/alerts", params={"state": "pending"}).json()["alerts"]
        self.assertIn(receipt["id"], [row["id"] for row in pending])
        ack_path = self.directory / "pending-acks.json"
        client = renderer.BrokerClient("https://release.example.test", RENDERER,
                                       logging.getLogger("release"), ack_path=ack_path)
        self.assertTrue(client.ack_later(receipt["id"]))
        restarted = renderer.BrokerClient("https://release.example.test", RENDERER,
                                          logging.getLogger("release"), ack_path=ack_path)
        self.assertTrue(restarted.pending_ack(receipt["id"]))

        def bridge(method, url, **kw):
            self.assertEqual(urlsplit(url).hostname, "release.example.test")
            kw.pop("timeout", None)
            response = self.client.request(method, urlsplit(url).path, **kw)
            return types.SimpleNamespace(status_code=response.status_code, ok=response.is_success,
                text=response.text, json=response.json, raise_for_status=response.raise_for_status)

        with patch.object(renderer.requests, "get", side_effect=lambda url, **kw: bridge("GET", url, **kw)), \
                patch.object(renderer.requests, "post", side_effect=lambda url, **kw: bridge("POST", url, **kw)):
            self.assertIn(receipt["id"], [r["id"] for r in restarted.fetch_open_alerts()])
            restarted.flush_acks()
            self.assertFalse(restarted.pending_ack(receipt["id"]))
            self.assertNotIn(receipt["id"], [r["id"] for r in restarted.fetch_open_alerts()])
        self.assertIsNotNone(self.alert(receipt["id"])["acked_at"])


if __name__ == "__main__":
    unittest.main()
