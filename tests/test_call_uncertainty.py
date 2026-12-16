"""A call the provider may already have accepted must never be redialed on a guess.

Layers verified:
  * the outbox guard (``Policy.strict_retry`` + ``Outcome.NOT_SENT``), driven by a
    fake adapter that follows docs/call-uncertainty.md;
  * the broker's ``place_call`` webhook adapter against a loopback fake endpoint;
  * the broker's ``place_call`` Twilio Voice adapter against a loopback fake Twilio server.
    No live calls, no real credentials, no external traffic.
"""
from __future__ import annotations

import base64
import dataclasses
import http.server
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "call-uncertainty.db"))

import _tk_compat  # noqa: F401,E402
import httpx  # noqa: E402
from broker import klaxon_broker as b  # noqa: E402
from broker import outbox as ob  # noqa: E402

SRC = {"source": "workstation", "max_tier": 5}
REAL_POST = httpx.post


class _Crash(BaseException):
    """The broker process dying mid-call: nothing in the outbox catches it."""


class FakeClock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


# --------------------------------------------------------------------------- #
# Layer 1: the outbox guard, with a contract-following adapter
# --------------------------------------------------------------------------- #

class Carrier:
    """Records each call that actually reached the provider."""

    def __init__(self):
        self.dials: list[str] = []


class OutboxGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        path = Path(self.tmp.name) / "o.db"

        def connect():
            conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            return conn

        self.clock = FakeClock()
        self.box = ob.Outbox(connect, self.clock)
        with closing(connect()) as conn:
            ob.Outbox.init_schema(conn)
        self.carrier = Carrier()
        with self.box.tx() as conn:
            self.box.enqueue(conn, "a1", [ob.Leg("call", self.clock(), self.clock() + 3600, critical=True)])

    def tearDown(self):
        self.tmp.cleanup()

    def policy(self, script, strict=True):
        """script: one callable per attempt, each returning (Outcome, detail) or raising."""
        script = list(script)

        def handler(alert_id, row):
            return script.pop(0)(alert_id)
        return ob.Policy(handler, max_attempts=20, backoff=lambda n: 5,
                         ambiguous_on_crash=True, strict_retry=strict)

    def dial_then(self, outcome, detail=""):
        def attempt(alert_id):
            self.carrier.dials.append(alert_id)
            return outcome, detail
        return attempt

    def dial_then_raise(self, exc):
        def attempt(alert_id):
            self.carrier.dials.append(alert_id)
            raise exc
        return attempt

    def refused(self, alert_id):
        return ob.Outcome.NOT_SENT, "connection refused"

    def drive(self, policy, passes=10, step=120):
        for _ in range(passes):
            self.box.run_due("call", policy)
            self.clock.advance(step)

    def state(self):
        return self.box.legs("a1")[0]["state"]

    def test_timeout_after_send_is_ambiguous_and_never_redialed(self):
        p = self.policy([self.dial_then(ob.Outcome.AMBIGUOUS, "read timeout")])
        self.drive(p)
        self.assertEqual((self.state(), self.carrier.dials), (ob.AMBIGUOUS, ["a1"]))

    def test_server_error_reported_as_plain_retry_is_not_redialed_in_strict_mode(self):
        p = self.policy([self.dial_then(ob.Outcome.RETRY, "HTTP 502")] + [self.dial_then(ob.Outcome.SENT)])
        self.drive(p)
        self.assertEqual((self.state(), self.carrier.dials), (ob.AMBIGUOUS, ["a1"]))
        self.assertIn("not proven unsent", self.box.legs("a1")[0]["detail"])

    def test_accepted_then_disconnect_is_ambiguous_and_never_redialed(self):
        p = self.policy([self.dial_then_raise(ConnectionResetError("peer closed after accept"))])
        self.drive(p)
        self.assertEqual((self.state(), self.carrier.dials), (ob.AMBIGUOUS, ["a1"]))

    def test_proven_not_sent_is_retried_and_places_exactly_one_call(self):
        p = self.policy([self.refused, self.refused, self.dial_then(ob.Outcome.SENT)])
        self.drive(p)
        self.assertEqual((self.state(), self.carrier.dials), (ob.SENT, ["a1"]))
        self.assertEqual(self.box.legs("a1")[0]["attempts"], 3)

    def test_call_acceptance_settlement_retries_storage_without_redialing(self):
        policy = self.policy([self.dial_then(ob.Outcome.SENT)])
        original = self.box._finish
        first = [True]

        def finish(*args):
            if first:
                first.pop()
                with patch.object(self.box, "connect", side_effect=sqlite3.OperationalError("locked")):
                    return original(*args)
            return original(*args)

        with patch.object(self.box, "_finish", side_effect=finish):
            with self.assertRaises(sqlite3.OperationalError):
                self.box.process("a1", "call", policy)
            self.assertEqual(self.carrier.dials, ["a1"])
            self.clock.advance(120)
            self.box.run_due("call", policy)
            self.box.run_due("call", policy)
        self.assertEqual(self.state(), ob.SENT)
        self.assertEqual(self.carrier.dials, ["a1"])
        self.assertEqual(self.box.legs("a1")[0]["attempts"], 1)

    def test_stale_call_before_dispatch_is_retried_by_live_worker_pass(self):
        with patch.object(self.box, "_mark_dispatched", side_effect=_Crash), self.assertRaises(_Crash):
            self.box.process("a1", "call", self.policy([self.dial_then(ob.Outcome.SENT)]))
        self.clock.advance(120)
        self.box.run_due("call", self.policy([self.dial_then(ob.Outcome.SENT)]))
        self.assertEqual((self.state(), self.carrier.dials), (ob.SENT, ["a1"]))

    def test_crash_after_dispatch_is_ambiguous_after_restart(self):
        p = self.policy([self.dial_then_raise(_Crash())])
        with self.assertRaises(_Crash):
            self.box.process("a1", "call", p)
        self.box.recover(ambiguous_legs={"call"})
        self.drive(self.policy([self.dial_then(ob.Outcome.SENT)]))
        self.assertEqual((self.state(), self.carrier.dials), (ob.AMBIGUOUS, ["a1"]))

    def test_crash_before_dispatch_is_safely_retried_once(self):
        with patch.object(self.box, "_mark_dispatched", side_effect=_Crash), self.assertRaises(_Crash):
            self.box.process("a1", "call", self.policy([]))
        self.box.recover(ambiguous_legs={"call"})
        self.drive(self.policy([self.dial_then(ob.Outcome.SENT)]))
        self.assertEqual((self.state(), self.carrier.dials), (ob.SENT, ["a1"]))

    def test_only_a_confirmed_not_placed_reconciliation_allows_a_redial(self):
        self.drive(self.policy([self.dial_then(ob.Outcome.AMBIGUOUS)]), passes=1)
        self.assertEqual(self.box.resolve_ambiguous("call", lambda a: None), [])
        self.assertEqual(self.state(), ob.AMBIGUOUS)
        self.assertEqual(self.box.resolve_ambiguous("call", lambda a: False), ["a1"])
        self.drive(self.policy([self.dial_then(ob.Outcome.SENT)]))
        self.assertEqual((self.state(), self.carrier.dials), (ob.SENT, ["a1", "a1"]))

    def test_acknowledgement_retires_an_ambiguous_call(self):
        self.drive(self.policy([self.dial_then(ob.Outcome.AMBIGUOUS)]), passes=1)
        with self.box.tx() as conn:
            self.assertEqual(self.box.cancel(conn, "a1", ["call"], "acknowledged"), ["call"])
        self.assertEqual(self.state(), ob.CANCELLED)

    def test_non_strict_policy_keeps_the_wave_one_retry_behaviour(self):
        p = self.policy([self.dial_then(ob.Outcome.RETRY), self.dial_then(ob.Outcome.SENT)], strict=False)
        self.drive(p)
        self.assertEqual((self.state(), self.carrier.dials), (ob.SENT, ["a1", "a1"]))


# --------------------------------------------------------------------------- #
# Layer 2: webhook call adapter against a loopback fake voice endpoint
# --------------------------------------------------------------------------- #

class FakeVoiceEndpoint(http.server.BaseHTTPRequestHandler):
    """Behaviour per request is taken from ``script`` (default: accept)."""
    script: list[str] = []
    dials: list[dict] = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        mode = self.script.pop(0) if self.script else "accept"
        self.dials.append({"alert_id": body["context_pack"]["alert_id"],
                           "key": self.headers.get("Idempotency-Key")})
        if mode == "timeout":
            time.sleep(1.5)
        if mode == "disconnect":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        status, reply = {"accept": (200, {"ok": True}), "timeout": (200, {"ok": True}),
                         "error500": (500, {"error": "upstream"}),
                         "error502": (502, {"error": "bad gateway"})}[mode]
        data = json.dumps(reply).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def log_message(self, format, *args):
        pass


class BrokerCallPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeVoiceEndpoint)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/voice/outbound-call"
        with closing(socket.socket()) as s:
            s.bind(("127.0.0.1", 0))
            cls.dead_url = f"http://127.0.0.1:{s.getsockname()[1]}/voice/outbound-call"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db", keys={"test": SRC}, ack_key="renderer-key",
            public_ack_base="https://alerts.example.test/kx", ntfy_url="http://ntfy.test",
            ntfy_topic="klaxon", ntfy_token=None, action_routes=[],
            rules=[], quiet_hours=None, dedupe_window_min=30, discord_webhook=None,
            call_enabled=True, call_provider="webhook", call_key="test-only-key",
            call_to_number="+15550000100", call_url=self.url,
            redelivery_enabled=True, redelivery_window_min=60, redelivery_max_attempts=20,
            redelivery_spacing_s=60, escalation_enabled=True, escalation_after_min=3,
            escalation_priority=4, escalation_retry_s=30, escalation_max_attempts=30,
            escalation_deadline_min=60, response_wait_s=0.5, outbox_poll_s=0.2,
        )
        self.config.start()
        self.clock = FakeClock()
        self.clock_patch = patch.object(b.outbox, "clock", self.clock)
        self.clock_patch.start()
        b.init_db()
        self.post_patch = patch.object(b.httpx, "post", lambda url, **kw: REAL_POST(url, **{**kw, "timeout": 0.5}))
        self.post_patch.start()
        self.ntfy = patch.object(b, "publish_ntfy", return_value=True)
        self.ntfy_mock = self.ntfy.start()
        FakeVoiceEndpoint.script, FakeVoiceEndpoint.dials = [], []

    def tearDown(self):
        self.ntfy.stop()
        self.post_patch.stop()
        self.clock_patch.stop()
        self.config.stop()
        self.tmp.cleanup()

    def t5(self, *bridge_script, title="call uncertainty"):
        FakeVoiceEndpoint.script = list(bridge_script)
        return b.post_alert(b.AlertIn(severity=5, title=title, body="body"), SRC)

    def drive(self, passes=6):
        for _ in range(passes):
            self.clock.advance(120)
            b.redeliver_failed()
            b.escalate_unacked_t5()

    def call_leg(self, alert_id):
        return b.outbox.legs(alert_id)[[r["leg"] for r in b.outbox.legs(alert_id)].index("call")]

    def escalations(self):
        return [c for c in self.ntfy_mock.call_args_list if c.kwargs.get("extra_tags") == [b.ESCALATION_TAG]]

    def test_classification_of_each_transport_outcome(self):
        cases = [("accept", self.url, True), ("timeout", self.url, None),
                 ("disconnect", self.url, None), (None, self.dead_url, False)]
        for mode, url, expected in cases:
            with self.subTest(mode=mode or "refused"), patch.object(b.cfg, "call_url", url):
                FakeVoiceEndpoint.script = [mode] if mode else []
                self.assertIs(b.place_call("abc123", "workstation", "t", "b"), expected)

    def test_timeout_after_the_bridge_has_the_call_is_not_redialed(self):
        r = self.t5("timeout")
        self.assertIn("call-UNCONFIRMED", r["delivered"])
        self.drive()
        self.assertEqual(len(FakeVoiceEndpoint.dials), 1, "no automatic duplicate call")
        self.assertEqual(self.call_leg(r["id"])["state"], ob.AMBIGUOUS)
        self.assertEqual(len(self.escalations()), 1, "the audible push replaces the redial")

    def test_accepted_then_disconnect_is_not_redialed(self):
        r = self.t5("disconnect")
        self.assertIn("call-UNCONFIRMED", r["delivered"])
        self.drive()
        self.assertEqual(len(FakeVoiceEndpoint.dials), 1)
        self.assertEqual(self.call_leg(r["id"])["state"], ob.AMBIGUOUS)
        self.assertEqual(len(self.escalations()), 1)

    def test_connection_refused_is_redialed_with_the_same_idempotency_key(self):
        with patch.object(b.cfg, "call_url", self.dead_url):
            r = self.t5()
        self.assertIn("call-FAILED", r["delivered"])
        self.drive(passes=1)
        self.assertEqual(len(FakeVoiceEndpoint.dials), 1, "nothing reached the bridge the first time")
        self.assertEqual(FakeVoiceEndpoint.dials[0]["key"], f"klaxon-call-{r['id']}")
        self.assertEqual(self.call_leg(r["id"])["state"], ob.SENT)

    def test_server_error_after_send_is_not_redialed(self):
        self.t5("error500", "accept", "accept")
        self.drive()
        self.assertEqual(len(FakeVoiceEndpoint.dials), 1, "a 5xx may follow a placed call: no redial")

    def test_strict_outbox_guard_stops_the_5xx_redial_with_the_broker_unchanged(self):
        real_policy = b._policy

        def strict(leg):
            p = real_policy(leg)
            return dataclasses.replace(p, strict_retry=True) if leg == "call" else p

        with patch.object(b, "_policy", strict):
            r = self.t5("error502", "accept", "accept")
            self.drive()
        self.assertEqual(len(FakeVoiceEndpoint.dials), 1)
        self.assertEqual(self.call_leg(r["id"])["state"], ob.AMBIGUOUS)
        self.assertEqual(len(self.escalations()), 1)


# --------------------------------------------------------------------------- #
# Layer 3: Twilio Voice REST adapter against a loopback fake Twilio server
# --------------------------------------------------------------------------- #

class FakeTwilioServer(http.server.BaseHTTPRequestHandler):
    script: list[str] = []
    requests: list[dict] = []

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        mode = self.script.pop(0) if self.script else "queued"
        self.requests.append({
            "path": self.path,
            "auth": self.headers.get("Authorization"),
            "key": self.headers.get("Idempotency-Key"),
            "form": form,
        })
        status, reply = {
            "queued": (201, {"sid": "CA11111111111111111111111111111111", "status": "queued"}),
            "auth401": (401, {"code": 20003, "message": "Authenticate"}),
            "error500": (500, {"message": "Internal error"}),
            "failed_status": (201, {"sid": "CA2222", "status": "failed"}),
        }[mode]
        data = json.dumps(reply).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        pass


class TwilioCallPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeTwilioServer)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.api_base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.sid = "AC00000000000000000000000000000001"
        self.token = "fake-twilio-auth-token"
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db", keys={"test": SRC}, ack_key="renderer-key",
            public_ack_base="https://alerts.example.test/kx", ntfy_url="http://ntfy.test",
            ntfy_topic="klaxon", ntfy_token=None, action_routes=[],
            rules=[], quiet_hours=None, dedupe_window_min=30, discord_webhook=None,
            call_enabled=True, call_provider="twilio",
            twilio_account_sid=self.sid, twilio_auth_token=self.token,
            twilio_from_number="+15550000199", call_to_number="+15550000100",
            twilio_api_base=self.api_base, twilio_voice="alice",
            redelivery_enabled=True, redelivery_window_min=60, redelivery_max_attempts=20,
            redelivery_spacing_s=60, escalation_enabled=True, escalation_after_min=3,
            escalation_priority=4, escalation_retry_s=30, escalation_max_attempts=30,
            escalation_deadline_min=60, response_wait_s=0.5, outbox_poll_s=0.2,
        )
        self.config.start()
        self.clock = FakeClock()
        self.clock_patch = patch.object(b.outbox, "clock", self.clock)
        self.clock_patch.start()
        b.init_db()
        self.ntfy = patch.object(b, "publish_ntfy", return_value=True)
        self.ntfy_mock = self.ntfy.start()
        FakeTwilioServer.script, FakeTwilioServer.requests = [], []

    def tearDown(self):
        self.ntfy.stop()
        self.clock_patch.stop()
        self.config.stop()
        self.tmp.cleanup()

    def test_twilio_places_call_with_basic_auth_and_escaped_twiml(self):
        FakeTwilioServer.script = ["queued"]
        ok = b.place_call("tw1", "server", "Disk <critical> & full", "/var > 95%")
        self.assertIs(ok, True)
        self.assertEqual(len(FakeTwilioServer.requests), 1)
        req = FakeTwilioServer.requests[0]
        self.assertEqual(req["path"], f"/2010-04-01/Accounts/{self.sid}/Calls.json")
        expected_basic = base64.b64encode(f"{self.sid}:{self.token}".encode()).decode()
        self.assertEqual(req["auth"], f"Basic {expected_basic}")
        self.assertEqual(req["key"], "klaxon-call-tw1")
        self.assertEqual(req["form"]["To"], "+15550000100")
        self.assertEqual(req["form"]["From"], "+15550000199")
        twiml = req["form"]["Twiml"]
        self.assertIn("&lt;critical&gt; &amp; full", twiml)
        self.assertIn("Repeating: Disk &lt;critical&gt; &amp; full.", twiml)

    def test_twilio_401_is_not_sent_and_500_is_ambiguous_without_redial(self):
        FakeTwilioServer.script = ["auth401"]
        self.assertIs(b.place_call("tw2", "server", "Auth fail", ""), False)

        FakeTwilioServer.script = ["error500", "queued"]
        r = b.post_alert(b.AlertIn(severity=5, title="Twilio 500", body="check"), SRC)
        self.assertIn("call-UNCONFIRMED", r["delivered"])
        for _ in range(4):
            self.clock.advance(120)
            b.redeliver_failed()
            b.escalate_unacked_t5()
        self.assertEqual(len(FakeTwilioServer.requests), 2, "500 must not trigger an automatic redial")

    def test_twilio_missing_credentials_returns_false_without_http(self):
        with patch.object(b.cfg, "twilio_auth_token", None):
            self.assertIs(b.place_call("tw3", "server", "No token", ""), False)
        self.assertEqual(len(FakeTwilioServer.requests), 0)


if __name__ == "__main__":
    unittest.main()
