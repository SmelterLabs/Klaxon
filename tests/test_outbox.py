"""Durable admission and the per-leg delivery outbox (review 2026-11-18, items 2, 3, 5 and pass two).

Every transport is mocked and every database is disposable. Crashes are
simulated with a BaseException that nothing in the broker catches, plus one
real child process killed with os._exit right after the carrier "accepted" a call.
"""
from __future__ import annotations

import os
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

_sandbox = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.setdefault("KLAXON_CONFIG_DIR", _sandbox.name)
os.environ.setdefault("KLAXON_DB_PATH", str(Path(_sandbox.name) / "outbox.db"))

import _tk_compat  # noqa: F401,E402
import httpx  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from broker import klaxon_broker as b  # noqa: E402
from broker import outbox as ob  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SRC = {"source": "pc", "max_tier": 5}
OTHER = {"source": "server", "max_tier": 5}


class _Crash(BaseException):
    """The process dying: not an Exception, so no handler in the broker catches it."""


class FakeClock:
    """Starts at real time (rows written by SQL or another process line up) and only moves on demand."""

    def __init__(self, t=None):
        self.t = time.time() if t is None else t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class _Resp:
    def __init__(self, status=200, body=None, text=""):
        self.status_code, self._body, self.text = status, body or {}, text

    def json(self):
        return self._body


class _Base(unittest.TestCase):
    fake_clock = True

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.config = patch.multiple(
            b.cfg,
            db_path=Path(self.tmp.name) / "alerts.db",
            keys={"test": SRC, "other": OTHER}, ack_key="renderer-key",
            public_ack_base="https://alerts.example.test/kx",
            ntfy_url="http://ntfy.test", ntfy_topic="klaxon", ntfy_token=None,
            action_routes=[], rules=[], quiet_hours=None,
            dedupe_window_min=30, call_enabled=False, call_provider="webhook", call_key="k", call_to_number="+1",
            call_url="http://bridge.test/call", discord_webhook=None,
            redelivery_enabled=True, redelivery_window_min=60, redelivery_max_attempts=20,
            redelivery_spacing_s=60, escalation_enabled=True, escalation_after_min=3,
            escalation_priority=4, escalation_retry_s=30, escalation_max_attempts=30,
            escalation_deadline_min=60, response_wait_s=0.5, outbox_poll_s=0.2,
        )
        self.config.start()
        self.clock = FakeClock()
        if self.fake_clock:
            self.clock_patch = patch.object(b.outbox, "clock", self.clock)
            self.clock_patch.start()
        b.init_db()
        self.sleep = patch.object(b.time, "sleep")
        self.sleep.start()
        # Health assertions here test SQLite/outbox metrics. Keep their ntfy
        # probe offline too; a placeholder hostname must not reach a proxy.
        self.health_get = patch.object(b.httpx, "get", return_value=_Resp(200))
        self.health_get.start()

    def tearDown(self):
        b.outbox.stop()
        self.health_get.stop()
        self.sleep.stop()
        if self.fake_clock:
            self.clock_patch.stop()
        self.config.stop()
        self.tmp.cleanup()

    def post(self, severity, title="Test", src=SRC, **kw):
        return b.post_alert(b.AlertIn(severity=severity, title=title, body="body", **kw), src)

    def q(self, sql, *args):
        with closing(sqlite3.connect(b.cfg.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(sql, args).fetchall()

    def leg(self, alert_id, leg):
        rows = self.q("SELECT * FROM deliveries WHERE alert_id=? AND leg=?", alert_id, leg)
        return rows[0] if rows else None

    def delivered(self, alert_id):
        return self.q("SELECT delivered FROM alerts WHERE id=?", alert_id)[0][0]


# --------------------------------------------------------------------------- #
# The outbox state machine on its own
# --------------------------------------------------------------------------- #

class OutboxStateMachine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = Path(self.tmp.name) / "o.db"
        self.clock = FakeClock()
        self.changes = []

        def connect():
            conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            return conn

        self.box = ob.Outbox(connect, self.clock,
                             on_change=lambda conn, a, leg, state: self.changes.append((a, leg, state)))
        with closing(connect()) as conn:
            ob.Outbox.init_schema(conn)
        self.outcomes = []

    def tearDown(self):
        self.tmp.cleanup()

    def enqueue(self, alert_id="a1", leg="x", deadline=3600, delay=0):
        now = self.clock()
        with self.box.tx() as conn:
            self.box.enqueue(conn, alert_id, [ob.Leg(leg, now + delay, now + deadline)])

    def policy(self, max_attempts=3, ambiguous_on_crash=False, backoff=10):
        def handler(alert_id, row):
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome, "test"
        return ob.Policy(handler, max_attempts, lambda n: backoff, ambiguous_on_crash)

    def state(self, alert_id="a1"):
        return self.box.legs(alert_id)[0]["state"]

    def test_transient_failures_back_off_then_stop_at_the_attempt_cap(self):
        self.enqueue()
        self.outcomes = [ob.Outcome.RETRY] * 3
        p = self.policy()
        self.assertEqual(self.box.run_due("x", p), ["a1"])
        self.assertEqual(self.state(), ob.RETRY)
        self.assertEqual(self.box.run_due("x", p), [], "backoff not elapsed")
        self.clock.advance(10)
        self.box.run_due("x", p)
        self.clock.advance(10)
        self.box.run_due("x", p)
        self.assertEqual((self.state(), self.box.legs("a1")[0]["attempts"]), (ob.FAILED, 3))
        self.clock.advance(1000)
        self.assertEqual(self.box.run_due("x", p), [])

    def test_unsent_leg_expires_at_its_deadline_and_is_never_sent_late(self):
        self.enqueue(deadline=60)
        self.outcomes = [ob.Outcome.RETRY]
        self.box.run_due("x", self.policy(backoff=120))
        self.clock.advance(120)
        self.assertEqual(self.box.run_due("x", self.policy()), ["a1"])
        self.assertEqual(self.state(), ob.EXPIRED)
        self.assertEqual(self.outcomes, [])

    def test_scheduled_leg_waits_for_not_before(self):
        self.enqueue(delay=180)
        self.outcomes = [ob.Outcome.SENT]
        self.assertEqual(self.box.run_due("x", self.policy()), [])
        self.clock.advance(180)
        self.assertEqual(self.box.run_due("x", self.policy()), ["a1"])
        self.assertEqual(self.state(), ob.SENT)

    def test_reschedule_only_pulls_forward(self):
        self.enqueue(delay=180)
        with self.box.tx() as conn:
            self.assertFalse(self.box.reschedule(conn, "a1", "x", self.clock() + 500))
            self.assertTrue(self.box.reschedule(conn, "a1", "x", self.clock()))
        self.assertEqual(self.box.due("x"), ["a1"])

    def test_cancel_touches_waiting_and_ambiguous_but_not_finished_legs(self):
        for alert_id in ("w", "s", "amb"):
            self.enqueue(alert_id)
        self.outcomes = [ob.Outcome.SENT, ob.Outcome.AMBIGUOUS]
        self.box.process("s", "x", self.policy())
        self.box.process("amb", "x", self.policy())
        with self.box.tx() as conn:
            for alert_id in ("w", "s", "amb"):
                self.box.cancel(conn, alert_id, ["x"], "acknowledged")
        states = {a: self.box.legs(a)[0]["state"] for a in ("w", "s", "amb")}
        self.assertEqual(states, {"w": ob.CANCELLED, "s": ob.SENT, "amb": ob.CANCELLED})

    def test_handler_bug_is_a_retry_not_a_stranded_leg(self):
        self.enqueue()
        self.outcomes = [RuntimeError("bug")]
        self.assertEqual(self.box.process("a1", "x", self.policy()), ob.RETRY)

    def test_handler_bug_after_dispatch_of_a_call_is_ambiguous(self):
        self.enqueue()
        self.outcomes = [RuntimeError("bug")]
        self.assertEqual(self.box.process("a1", "x", self.policy(ambiguous_on_crash=True)), ob.AMBIGUOUS)

    def test_recovery_distinguishes_before_and_after_dispatch(self):
        self.enqueue("before")
        self.enqueue("after")
        self.enqueue("plain")
        with patch.object(self.box, "_mark_dispatched", side_effect=_Crash), self.assertRaises(_Crash):
            self.box.process("before", "x", self.policy(ambiguous_on_crash=True))
        self.outcomes = [_Crash(), _Crash()]
        with self.assertRaises(_Crash):
            self.box.process("after", "x", self.policy(ambiguous_on_crash=True))
        with self.assertRaises(_Crash):
            self.box.process("plain", "x", self.policy())
        result = self.box.recover(ambiguous_legs={"x"})
        self.assertEqual(sorted(result[ob.RETRY]), ["before", "plain"])
        self.assertEqual(result[ob.AMBIGUOUS], ["after"])

    def test_resolve_ambiguous(self):
        for alert_id in ("yes", "no", "unknown"):
            self.enqueue(alert_id)
            self.outcomes = [ob.Outcome.AMBIGUOUS]
            self.box.process(alert_id, "x", self.policy())
        verdicts = {"yes": True, "no": False, "unknown": None}
        self.assertEqual(sorted(self.box.resolve_ambiguous("x", verdicts.get)), ["no", "yes"])
        states = {a: self.box.legs(a)[0]["state"] for a in verdicts}
        self.assertEqual(states, {"yes": ob.SENT, "no": ob.RETRY, "unknown": ob.AMBIGUOUS})

    def test_every_state_change_reaches_on_change(self):
        self.enqueue()
        self.outcomes = [ob.Outcome.SENT]
        self.box.process("a1", "x", self.policy())
        self.assertEqual(self.changes, [("a1", "x", ob.SENT)])

    def test_successful_side_effect_is_not_repeated_when_settlement_write_recovers(self):
        self.enqueue()
        handler = Mock(return_value=(ob.Outcome.SENT, "provider accepted"))
        policy = ob.Policy(handler, 3, lambda n: 5)
        original = self.box._finish
        failures = [True]
        def finish(*args):
            if failures:
                failures.pop()
                with patch.object(self.box, "connect", side_effect=sqlite3.OperationalError("locked")):
                    return original(*args)
            return original(*args)
        with patch.object(self.box, "_finish", side_effect=finish):
            with self.assertRaises(sqlite3.OperationalError):
                self.box.process("a1", "x", policy)
            self.assertEqual(self.state(), ob.IN_FLIGHT)
            self.clock.advance(120)  # owned outcome must survive the stale threshold
            self.box.run_due("x", policy)
            self.box.run_due("x", policy)
        self.assertEqual(self.state(), ob.SENT)
        self.assertEqual(self.box.legs("a1")[0]["attempts"], 1)
        handler.assert_called_once()

    def test_worker_settles_a_failed_write_without_restart_or_repeating_provider(self):
        self.enqueue()
        settled = threading.Event()
        handler = Mock(return_value=(ob.Outcome.SENT, "accepted"))
        policy = ob.Policy(handler, 3, lambda n: 5)
        original = self.box._finish
        first = [True]
        def finish(*args):
            if first:
                first.pop()
                with patch.object(self.box, "connect", side_effect=sqlite3.OperationalError("locked")):
                    return original(*args)
            result = original(*args)
            settled.set()
            return result
        with patch.object(self.box, "_finish", side_effect=finish):
            self.box.start(["x"], lambda leg: policy, poll_s=0.01)
            try:
                self.assertTrue(settled.wait(3), "live worker never retried the settlement")
            finally:
                self.box.stop()
        self.assertEqual(self.state(), ob.SENT)
        handler.assert_called_once()

    def test_stale_in_flight_ntfy_is_retried_without_startup_recovery(self):
        self.enqueue()
        with self.box.tx() as conn:
            conn.execute("UPDATE deliveries SET leg='ntfy', state=?, claim='orphan', updated_at=?",
                         (ob.IN_FLIGHT, self.clock() - 120))
        handler = Mock(return_value=(ob.Outcome.SENT, "accepted"))
        self.box.run_due("ntfy", ob.Policy(handler, 3, lambda n: 5))
        self.assertEqual(self.box.legs("a1")[0]["state"], ob.SENT)
        handler.assert_called_once()

    def test_stale_dispatched_call_becomes_ambiguous_without_provider_attempt(self):
        self.enqueue()
        with self.box.tx() as conn:
            conn.execute("UPDATE deliveries SET leg='call', state=?, claim='orphan',"
                         " updated_at=?, dispatched_at=?", (ob.IN_FLIGHT, self.clock() - 120, self.clock() - 120))
        handler = Mock(return_value=(ob.Outcome.SENT, "must not dial"))
        policy = ob.Policy(handler, 3, lambda n: 5, ambiguous_on_crash=True, strict_retry=True)
        self.box.run_due("call", policy)
        self.box.run_due("call", policy)
        self.assertEqual(self.box.legs("a1")[0]["state"], ob.AMBIGUOUS)
        handler.assert_not_called()

    def test_failed_dispatch_marker_is_retried_before_one_provider_attempt(self):
        self.enqueue()
        handler = Mock(return_value=(ob.Outcome.SENT, "accepted"))
        policy = ob.Policy(handler, 3, lambda n: 5, ambiguous_on_crash=True, strict_retry=True)
        original = self.box._mark_dispatched
        first = [True]
        def mark(*args):
            if first:
                first.pop()
                with patch.object(self.box, "connect", side_effect=sqlite3.OperationalError("locked")):
                    return original(*args)
            return original(*args)
        with patch.object(self.box, "_mark_dispatched", side_effect=mark):
            with self.assertRaises(sqlite3.OperationalError):
                self.box.process("a1", "x", policy)
            handler.assert_not_called()
            self.clock.advance(120)
            self.box.run_due("x", policy)
        self.assertEqual(self.state(), ob.SENT)
        self.assertIsNotNone(self.box.legs("a1")[0]["dispatched_at"])
        self.assertEqual(self.box.legs("a1")[0]["attempts"], 1)
        handler.assert_called_once()

    def test_live_slow_handler_is_not_stolen_by_stale_recovery(self):
        self.enqueue()
        entered, release = threading.Event(), threading.Event()
        errors = []
        calls = []
        def handler(*args):
            calls.append("effect")
            entered.set()
            if not release.wait(3):
                raise RuntimeError("test handler was not released")
            return ob.Outcome.SENT, "accepted"
        policy = ob.Policy(handler, 3, lambda n: 5)
        def process():
            try:
                self.box.process("a1", "x", policy)
            except BaseException as exc:
                errors.append(exc)
        thread = threading.Thread(target=process)
        thread.start()
        try:
            self.assertTrue(entered.wait(3))
            self.clock.advance(120)
            self.box.run_due("x", policy)
            self.assertEqual(self.state(), ob.IN_FLIGHT)
            self.assertEqual(calls, ["effect"])
        finally:
            release.set()
            thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(self.state(), ob.SENT)

    def test_dispatch_write_recovery_does_not_start_a_call_after_its_deadline(self):
        self.enqueue(deadline=60)
        handler = Mock(return_value=(ob.Outcome.SENT, "must not dial late"))
        policy = ob.Policy(handler, 3, lambda n: 5, ambiguous_on_crash=True, strict_retry=True)
        with patch.object(self.box, "_mark_dispatched", side_effect=sqlite3.OperationalError("locked")):
            with self.assertRaises(sqlite3.OperationalError):
                self.box.process("a1", "x", policy)
        self.clock.advance(120)
        self.box.run_due("x", policy)
        self.assertEqual(self.state(), ob.EXPIRED)
        handler.assert_not_called()


# --------------------------------------------------------------------------- #
# Admission: durable receipt, request_id identity, atomic dedupe
# --------------------------------------------------------------------------- #

class Admission(_Base):
    def test_receipt_is_durable_with_contract_fields(self):
        with patch.object(b, "publish_ntfy", return_value=True):
            r = self.post(4, "disk", request_id="req-1")
        self.assertIs(r["durable"], True)
        self.assertIs(r["replayed"], False)
        self.assertEqual((r["request_id"], r["suppressed"], r["delivered"]),
                         ("req-1", False, ["discord-skipped", "ntfy"]))
        self.assertEqual(r["legs"]["ntfy"], {"state": "sent", "attempts": 1})
        self.assertEqual(len(r["id"]), 12)

    def test_lost_response_retry_returns_the_original_receipt_and_sends_nothing(self):
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            first = self.post(5, "fire", request_id="lost-1", ack_required=True)
            again = self.post(5, "fire", request_id="lost-1", ack_required=True)
        self.assertEqual(ntfy.call_count, 1)
        self.assertEqual(again["id"], first["id"])
        self.assertIs(again["replayed"], True)
        self.assertFalse(again["suppressed"], "a retry is not noise: no new suppressed id")
        self.assertEqual({k: v for k, v in again.items() if k != "replayed"},
                         {k: v for k, v in first.items() if k != "replayed"})
        self.assertEqual(len(self.q("SELECT id FROM alerts")), 1)

    def test_request_id_is_unique_per_source_not_globally(self):
        with patch.object(b, "publish_ntfy", return_value=True):
            a = self.post(3, "a", request_id="same")
            other = self.post(3, "b", src=OTHER, request_id="same")
        self.assertNotEqual(a["id"], other["id"])
        self.assertFalse(other["replayed"])

    def test_retry_of_a_suppressed_alert_returns_the_same_suppressed_receipt(self):
        with patch.object(b, "publish_ntfy", return_value=True):
            self.post(4, "noisy")
            dup = self.post(4, "noisy", request_id="r-dup")
            again = self.post(4, "noisy", request_id="r-dup")
        self.assertTrue(dup["suppressed"])
        self.assertEqual((again["id"], again["suppressed"], again["replayed"]), (dup["id"], True, True))

    def test_request_id_shape_is_validated(self):
        for bad in ("", "x" * 129):
            with self.subTest(length=len(bad)), self.assertRaises(ValidationError):
                b.AlertIn(severity=2, title="t", request_id=bad)
        self.assertIsNone(b.AlertIn(severity=2, title="t").request_id)

    def _race(self, n, fn):
        barrier = threading.Barrier(n)
        results, errors = [], []

        def run(i):
            try:
                barrier.wait()
                results.append(fn(i))
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])
        return results

    def test_simultaneous_submissions_with_one_request_id_admit_one_alert(self):
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            results = self._race(12, lambda i: self.post(4, "race", request_id="same-req"))
        self.assertEqual(len({r["id"] for r in results}), 1)
        self.assertEqual(sum(not r["replayed"] for r in results), 1)
        self.assertEqual(len(self.q("SELECT id FROM alerts")), 1)
        self.assertEqual(ntfy.call_count, 1)

    def test_simultaneous_repeats_are_deduped_atomically(self):
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            results = self._race(12, lambda i: self.post(4, "same noise"))
        self.assertEqual(sum(not r["suppressed"] for r in results), 1)
        self.assertEqual(ntfy.call_count, 1)
        self.assertEqual(len(self.q("SELECT id FROM alerts")), 12, "suppressed repeats stay on record")

    def test_unopenable_db_gives_explicit_non_durable_receipt_and_withholds_the_call(self):
        b.cfg.call_enabled = True
        with patch.object(b, "_connect", side_effect=sqlite3.OperationalError("unable to open")), \
                patch.object(b, "publish_ntfy", return_value=True) as ntfy, \
                patch.object(b, "place_call", return_value=None) as call:
            r = self.post(5, "db gone", request_id="r1")
        # Without the database the broker cannot tell a first attempt from a
        # retry of an alert that already dialed, so it must not dial. The push
        # still goes out (review finding w3-3).
        self.assertIs(r["durable"], False)
        self.assertIs(r["call_withheld"], True)
        self.assertEqual(r["delivered"], ["db-FAILED", "discord-skipped", "ntfy", "call-WITHHELD"])
        ntfy.assert_called_once()
        call.assert_not_called()


# --------------------------------------------------------------------------- #
# Each channel on its own
# --------------------------------------------------------------------------- #

class IndependentLegs(_Base):
    def test_discord_failure_neither_blocks_nor_fails_the_push(self):
        b.cfg.discord_webhook = "https://discord.test/hook"
        with patch.object(b, "publish_discord", return_value=False), \
                patch.object(b, "publish_ntfy", return_value=True):
            r = self.post(4, "x")
        self.assertEqual(r["delivered"], ["discord-FAILED", "ntfy"])
        self.assertEqual((self.leg(r["id"], "discord")["state"], self.leg(r["id"], "ntfy")["state"]),
                         ("retry", "sent"))

    def test_retry_spacing_grows_and_is_capped(self):
        self.assertEqual([b._backoff(n, 60) for n in range(1, 7)], [5, 10, 20, 40, 60, 60])

    def test_each_leg_keeps_its_own_attempt_count(self):
        b.cfg.discord_webhook = "https://discord.test/hook"
        with patch.object(b, "publish_discord", return_value=False), \
                patch.object(b, "publish_ntfy", return_value=False):
            alert_id = self.post(4, "both down")["id"]
        with patch.object(b, "publish_discord", return_value=False), \
                patch.object(b, "publish_ntfy", return_value=True):
            self.clock.advance(5)
            b.redeliver_failed()
        self.assertEqual((self.leg(alert_id, "ntfy")["attempts"], self.leg(alert_id, "ntfy")["state"]),
                         (2, "sent"))
        self.assertEqual((self.leg(alert_id, "discord")["attempts"], self.leg(alert_id, "discord")["state"]),
                         (2, "retry"))
        self.assertEqual(self.delivered(alert_id), "discord-FAILED,ntfy")

    def test_redelivery_disabled_means_one_attempt_per_ordinary_leg(self):
        b.cfg.redelivery_enabled = False
        with patch.object(b, "publish_ntfy", return_value=False):
            alert_id = self.post(4, "once")["id"]
        self.assertEqual(self.leg(alert_id, "ntfy")["state"], "failed")


# --------------------------------------------------------------------------- #
# Tier-5 escalation: its own schedule, budget and deadline
# --------------------------------------------------------------------------- #

class CriticalEscalation(_Base):
    def t5(self, title="Server room on fire", **kw):
        with patch.object(b, "publish_ntfy", return_value=True):
            return self.post(5, title, **kw)["id"]

    def escalations(self, mock):
        return [c for c in mock.call_args_list if c.kwargs.get("extra_tags") == [b.ESCALATION_TAG]]

    def test_transient_failure_then_recovery_sends_exactly_one_fallback(self):
        alert_id = self.t5()
        self.clock.advance(180)
        with patch.object(b, "publish_ntfy", return_value=False):
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
        self.assertEqual(self.delivered(alert_id), "discord-skipped,ntfy,escalated-FAILED")
        with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            self.assertEqual(b.escalate_unacked_t5(), [], "backoff before the next try")
            self.clock.advance(5)
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
            for _ in range(5):
                self.clock.advance(60)
                self.assertEqual(b.escalate_unacked_t5(), [])
        self.assertEqual(len(self.escalations(ntfy)), 1)
        self.assertEqual(self.delivered(alert_id), "discord-skipped,ntfy,escalated")

    def test_acknowledgement_cancels_pending_escalation_and_retries(self):
        b.cfg.call_enabled = True
        with patch.object(b, "publish_ntfy", return_value=False), \
                patch.object(b, "place_call", return_value=False):
            alert_id = self.post(5, "acked in time")["id"]
        self.assertEqual(self.leg(alert_id, "escalation")["next_attempt_at"], self.clock(),
                         "failed call makes the escalation due now")
        b.ack_alert(alert_id, {"source": "renderer"})
        states = {leg: self.leg(alert_id, leg)["state"] for leg in ("ntfy", "call", "escalation")}
        self.assertEqual(states, {"ntfy": "cancelled", "call": "cancelled", "escalation": "cancelled"})
        self.clock.advance(600)
        with patch.object(b, "publish_ntfy") as ntfy, patch.object(b, "place_call") as call:
            b.redeliver_failed()
            self.assertEqual(b.escalate_unacked_t5(), [])
        ntfy.assert_not_called()
        call.assert_not_called()
        self.assertIsNone(b.health()["oldest_outstanding_critical_s"])

    def test_runs_with_redelivery_off_and_after_ordinary_legs_are_exhausted(self):
        b.cfg.redelivery_enabled = False
        with patch.object(b, "publish_ntfy", return_value=False):
            alert_id = self.post(5, "ntfy flapping")["id"]
        self.assertEqual(self.leg(alert_id, "ntfy")["state"], "failed")
        self.clock.advance(180)
        with patch.object(b, "publish_ntfy", return_value=False):
            for _ in range(3):  # its own budget, unaffected by the exhausted ntfy leg
                b.escalate_unacked_t5()
                self.clock.advance(30)
        with patch.object(b, "publish_ntfy", return_value=True):
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
        self.assertEqual(self.leg(alert_id, "escalation")["state"], "sent")

    def test_missed_deadline_expires_and_is_counted_as_critical(self):
        alert_id = self.t5()
        self.clock.advance(180)
        with patch.object(b, "publish_ntfy", return_value=False):
            b.escalate_unacked_t5()
            self.clock.advance(10)
            self.assertEqual(b.health()["oldest_outstanding_critical_s"], 10.0)
            self.clock.advance(3600)
            self.assertEqual(b.escalate_unacked_t5(), [alert_id])
        self.assertEqual(self.leg(alert_id, "escalation")["state"], "expired")
        self.assertEqual(b.health()["expired_critical_legs_24h"], 1)

    def test_t5_without_ack_or_with_escalation_off_has_no_escalation_leg(self):
        no_ack = self.t5("no ack", ack_required=False)
        b.cfg.escalation_enabled = False
        off = self.t5("off")
        self.assertIsNone(self.leg(no_ack, "escalation"))
        self.assertIsNone(self.leg(off, "escalation"))

    def test_switching_escalation_off_cancels_waiting_escalations(self):
        alert_id = self.t5()
        b.cfg.escalation_enabled = False
        self.clock.advance(180)
        with patch.object(b, "publish_ntfy") as ntfy:
            self.assertEqual(b.escalate_unacked_t5(), [])
        ntfy.assert_not_called()
        self.assertEqual(self.leg(alert_id, "escalation")["state"], "cancelled")


class EscalationIndependentOfBacklog(_Base):
    """Real worker threads: a stuck ordinary push worker cannot hold back the escalation."""
    fake_clock = False

    def test_blocked_push_worker_does_not_delay_the_escalation(self):
        b.cfg.call_enabled = True
        b.cfg.response_wait_s = 0.05
        release, escalated = threading.Event(), threading.Event()

        def ntfy(alert_id, sev, title, *a, **kw):
            if kw.get("extra_tags") == [b.ESCALATION_TAG]:
                escalated.set()
                return True
            release.wait(10)  # every ordinary push hangs
            return True

        from fastapi.testclient import TestClient
        headers = {"Authorization": "Bearer test"}
        with patch.object(b, "publish_ntfy", side_effect=ntfy), \
                patch.object(b, "place_call", return_value=False), \
                patch.object(b, "publish_discord", return_value=None):
            try:
                with TestClient(b.app) as client:
                    for i in range(5):
                        client.post("/v1/alert", json={"severity": 4, "title": f"backlog {i}"}, headers=headers)
                    r = client.post("/v1/alert", json={"severity": 5, "title": "critical"}, headers=headers)
                    self.assertEqual(r.status_code, 200)
                    self.assertTrue(r.json()["durable"])
                    self.assertTrue(escalated.wait(5), "escalation must not wait behind the push backlog")
                    self.assertFalse(release.is_set())
                    release.set()  # let the stuck worker finish before shutdown
            finally:
                release.set()


# --------------------------------------------------------------------------- #
# The call: ambiguous outcomes, reconciliation, crashes around carrier acceptance
# --------------------------------------------------------------------------- #

class CallReconciliation(_Base):
    def setUp(self):
        super().setUp()
        b.cfg.call_enabled = True

    def post_t5(self, title="call me", call=False, **kw):
        call_patch = (
            patch.object(b, "place_call", side_effect=call)
            if callable(call) or isinstance(call, BaseException)
            else patch.object(b, "place_call", return_value=call)
        )
        with patch.object(b, "publish_ntfy", return_value=True), call_patch:
            return self.post(5, title, **kw)

    def test_read_timeout_is_unconfirmed_never_redialed_and_escalates_at_once(self):
        with patch.object(b.httpx, "post", side_effect=lambda url, **kw:
                          (_ for _ in ()).throw(httpx.ReadTimeout("slow")) if url == b.cfg.call_url
                          else _Resp(200)):
            r = self.post(5, "slow bridge")
        self.assertEqual(r["delivered"], ["discord-skipped", "ntfy", "call-UNCONFIRMED"])
        self.assertEqual(self.leg(r["id"], "call")["state"], "ambiguous")
        self.assertEqual(b.health()["ambiguous_calls"], 1)
        with patch.object(b, "place_call") as call, patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            for _ in range(3):
                self.clock.advance(120)
                b.redeliver_failed()
            self.assertEqual(b.escalate_unacked_t5(), [r["id"]], "the fallback goes at once")
            self.clock.advance(600)
            self.assertEqual(b.escalate_unacked_t5(), [])
        call.assert_not_called()
        self.assertEqual(sum(c.kwargs.get("extra_tags") == [b.ESCALATION_TAG] for c in ntfy.call_args_list), 1)
        b.ack_alert(r["id"], {"source": "renderer"})
        self.assertEqual(b.health()["ambiguous_calls"], 0)

    def test_connection_refused_was_never_sent_and_is_redialed(self):
        with patch.object(b.httpx, "post", side_effect=lambda url, **kw:
                          (_ for _ in ()).throw(httpx.ConnectError("refused")) if url == b.cfg.call_url
                          else _Resp(200)):
            alert_id = self.post(5, "bridge down")["id"]
        self.assertEqual(self.leg(alert_id, "call")["state"], "retry")
        self.clock.advance(5)
        with patch.object(b, "place_call", return_value=True) as call:
            b.redeliver_failed()
        call.assert_called_once()
        self.assertEqual(self.leg(alert_id, "call")["state"], "sent")

    def test_call_carries_an_idempotency_key(self):
        with patch.object(b.httpx, "post", return_value=_Resp(200, {"ok": True})) as post:
            self.assertIs(b.place_call("abc", "pc", "t", "b"), True)
        self.assertEqual(post.call_args.kwargs["headers"]["Idempotency-Key"], "klaxon-call-abc")

    def test_bridge_reply_classification(self):
        cases = [(_Resp(500, text="boom"), None), (_Resp(200, {"ok": False}), None),
                 (_Resp(200, {"ok": True}), True), (httpx.ConnectTimeout("t"), False),
                 (httpx.ReadTimeout("t"), None), (httpx.RemoteProtocolError("dropped"), None)]
        for reply, expected in cases:
            with self.subTest(reply=reply), patch.object(
                    b.httpx, "post", **({"side_effect": reply} if isinstance(reply, Exception)
                                        else {"return_value": reply})):
                self.assertIs(b.place_call("abc", "pc", "t", "b"), expected)

    def test_reconciliation_resolves_ambiguous_calls_without_blind_redial(self):
        placed = self.post_t5("placed", call=None)["id"]
        not_placed = self.post_t5("not placed", call=None)["id"]
        verdict = {placed: True, not_placed: False}
        with patch.object(b, "reconcile_call", side_effect=verdict.get), \
                patch.object(b, "place_call", return_value=True) as call, \
                patch.object(b, "publish_ntfy", return_value=True):
            b.redeliver_failed()
        self.assertEqual([c.args[0] for c in call.call_args_list], [not_placed])
        self.assertEqual((self.leg(placed, "call")["state"], self.leg(not_placed, "call")["state"]),
                         ("sent", "sent"))

    def test_crash_before_dispatch_is_redialed_once_after_restart(self):
        with patch.object(b.outbox, "_mark_dispatched", side_effect=_Crash), \
                patch.object(b, "publish_ntfy", return_value=True), self.assertRaises(_Crash):
            self.post(5, "died before dialing")
        alert_id = self.q("SELECT id FROM alerts")[0][0]
        self.assertEqual(self.leg(alert_id, "call")["state"], "in_flight")
        self.assertIsNone(self.leg(alert_id, "call")["dispatched_at"])
        b.outbox.recover(ambiguous_legs={"call"})
        with patch.object(b, "place_call", return_value=True) as call, \
                patch.object(b, "publish_ntfy", return_value=True):
            b.redeliver_failed()
            b.redeliver_failed()
        call.assert_called_once()
        self.assertEqual(self.leg(alert_id, "call")["state"], "sent")

    def test_crash_after_carrier_acceptance_is_not_redialed_and_escalates(self):
        carrier = []

        def accepted_then_crash(alert_id, *a):
            carrier.append(alert_id)
            raise _Crash()

        with patch.object(b, "place_call", side_effect=accepted_then_crash), \
                patch.object(b, "publish_ntfy", return_value=True), self.assertRaises(_Crash):
            self.post(5, "died after dialing")
        alert_id = carrier[0]
        self.assertIsNotNone(self.leg(alert_id, "call")["dispatched_at"])
        b.outbox.recover(ambiguous_legs={"call"})
        self.assertEqual(self.leg(alert_id, "call")["state"], "ambiguous")
        with patch.object(b, "place_call") as call, \
                patch.object(b, "publish_ntfy", return_value=True) as ntfy:
            b.redeliver_failed()
            self.assertEqual(b.escalate_unacked_t5(), [alert_id], "escalation is due at once")
        call.assert_not_called()
        self.assertEqual(ntfy.call_args.args[2], "UNACKNOWLEDGED: died after dialing")
        self.assertEqual(carrier, [alert_id])

    def test_real_process_killed_after_carrier_acceptance(self):
        work = Path(self.tmp.name) / "child"
        work.mkdir()
        db, marker = work / "child.db", work / "accepted"
        child = (
            "import os, sys\n"
            "from unittest.mock import patch\n"
            "from broker import klaxon_broker as b\n"
            "b.cfg.call_enabled, b.cfg.call_provider, b.cfg.call_key, b.cfg.call_to_number = True, 'webhook', 'k', '+1'\n"
            "def accepted_then_die(*a, **kw):\n"
            "    open(sys.argv[1], 'w').write('carrier accepted')\n"
            "    os._exit(9)\n"
            "with patch.object(b, 'publish_ntfy', return_value=True), \\\n"
            "        patch.object(b, 'publish_discord', return_value=None), \\\n"
            "        patch.object(b, 'place_call', side_effect=accepted_then_die):\n"
            "    b.post_alert(b.AlertIn(severity=5, title='real crash'), {'source': 'pc', 'max_tier': 5})\n"
            "os._exit(0)\n"
        )
        env = {**os.environ, "KLAXON_CONFIG_DIR": str(work), "KLAXON_DB_PATH": str(db)}
        proc = subprocess.run([sys.executable, "-c", child, str(marker)], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 9, proc.stderr[-2000:])
        self.assertTrue(marker.exists())
        self.clock.t = time.time()  # the restart happens after the child's real-time writes
        with patch.object(b.cfg, "db_path", db):
            b.init_db()
            alert_id = self.q("SELECT id FROM alerts WHERE title='real crash'")[0][0]
            self.assertEqual(self.leg(alert_id, "call")["state"], "in_flight")
            b.outbox.recover(ambiguous_legs={"call"})
            with patch.object(b, "place_call") as call, \
                    patch.object(b, "publish_ntfy", return_value=True) as ntfy:
                b.redeliver_failed()
                b.escalate_unacked_t5()
            call.assert_not_called()
            self.assertEqual(self.leg(alert_id, "call")["state"], "ambiguous")
            self.assertEqual(self.leg(alert_id, "escalation")["state"], "sent")
            self.assertEqual(self.leg(alert_id, "discord")["state"], "skipped",
                             "the leg the dead process never reached was still worked")
            self.assertTrue(any(c.kwargs.get("extra_tags") == [b.ESCALATION_TAG] for c in ntfy.call_args_list))


# --------------------------------------------------------------------------- #
# Migration of pre-outbox rows, and health
# --------------------------------------------------------------------------- #

class LegacyMigration(_Base):
    def test_open_legacy_rows_get_legs_reconstructed_once(self):
        b.cfg.call_enabled = True
        legacy = Path(self.tmp.name) / "legacy.db"
        with closing(sqlite3.connect(legacy)) as conn, conn:
            conn.execute(
                "CREATE TABLE alerts (id TEXT PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL,"
                " sev_declared INTEGER NOT NULL, sev_effective INTEGER NOT NULL, title TEXT NOT NULL,"
                " body TEXT, click_url TEXT, ack_required INTEGER NOT NULL DEFAULT 0, acked_at TEXT,"
                " suppressed INTEGER NOT NULL DEFAULT 0, rules_applied TEXT, delivered TEXT, dedupe_key TEXT,"
                " presentation TEXT NOT NULL DEFAULT 'default', action_label TEXT NOT NULL DEFAULT 'Open',"
                " group_key TEXT, retry_count INTEGER NOT NULL DEFAULT 0, last_retry_ts TEXT)")
            rows = [
                ("t5cut", "-2 minutes", 5, 1, None, ""),                        # died mid fan-out
                ("t4fail", "-5 minutes", 4, 0, None, "discord,ntfy-FAILED"),
                ("t5ok", "-1 minutes", 5, 1, None, "discord,ntfy,call"),
                ("acked", "-5 minutes", 5, 1, "2026-11-18 00:00:00", ""),
                ("old", "-600 minutes", 4, 0, None, "ntfy-FAILED"),
            ]
            for alert_id, age, sev, ack, acked, delivered in rows:
                conn.execute("INSERT INTO alerts (id, ts, source, sev_declared, sev_effective, title,"
                             " ack_required, acked_at, delivered) VALUES (?, datetime('now', ?), 'pc', ?, ?, ?,"
                             " ?, ?, ?)", (alert_id, age, sev, sev, alert_id, ack, acked, delivered))
        with patch.object(b.cfg, "db_path", legacy):
            b.init_db()
            b.init_db()  # idempotent
            legs = {(r["alert_id"], r["leg"]): r["state"] for r in self.q("SELECT * FROM deliveries")}
            self.assertEqual(legs[("t5cut", "call")], "ambiguous", "unknown call outcome: never redial")
            self.assertEqual(legs[("t5cut", "ntfy")], "retry")
            self.assertEqual(legs[("t4fail", "ntfy")], "retry")
            self.assertEqual(legs[("t4fail", "discord")], "sent")
            self.assertEqual((legs[("t5ok", "call")], legs[("t5ok", "escalation")]), ("sent", "pending"))
            self.assertFalse({a for a, _ in legs} & {"acked", "old"})
            self.assertEqual(self.q("PRAGMA user_version")[0][0], b.SCHEMA_VERSION)
            with patch.object(b, "publish_ntfy", return_value=True) as ntfy:
                self.assertIn("t5cut", b.escalate_unacked_t5(), "escalation due at once for the cut-off T5")
            self.assertEqual(ntfy.call_args.args[0], "t5cut")


class HealthMetrics(_Base):
    def test_oldest_outstanding_critical_leg_age_and_clear_on_ack(self):
        self.assertIsNone(b.health()["oldest_outstanding_critical_s"])
        with patch.object(b, "publish_ntfy", return_value=False):
            alert_id = self.post(5, "push down")["id"]
        self.clock.advance(90)
        h = b.health()
        self.assertEqual(h["oldest_outstanding_critical_s"], 90.0)
        self.assertGreaterEqual(h["outbox_active"], 1)
        b.ack_alert(alert_id, {"source": "renderer"})
        self.assertIsNone(b.health()["oldest_outstanding_critical_s"])

    def test_lower_tier_failures_are_not_critical(self):
        with patch.object(b, "publish_ntfy", return_value=False):
            self.post(4, "t4 push down")
        self.clock.advance(90)
        self.assertIsNone(b.health()["oldest_outstanding_critical_s"])


# --------------------------------------------------------------------------- #
# Admission latency with Discord stalled (target: p95 under one second)
# --------------------------------------------------------------------------- #

class AdmissionLatency(_Base):
    fake_clock = False

    def measure(self, client, severity, n):
        headers = {"Authorization": "Bearer test"}
        times, receipts = [], []
        for i in range(n):
            started = time.perf_counter()
            r = client.post("/v1/alert", headers=headers,
                            json={"severity": severity, "title": f"stalled discord {severity}/{i}",
                                  "request_id": f"lat-{severity}-{i}"})
            times.append(time.perf_counter() - started)
            self.assertEqual(r.status_code, 200)
            receipts.append(r.json())
        times.sort()
        return statistics.quantiles(times, n=20, method="inclusive")[18], times[-1], receipts

    def test_p95_admission_under_one_second_with_discord_stalled(self):
        from fastapi.testclient import TestClient
        stall = threading.Event()
        b.cfg.discord_webhook = "https://discord.test/hook"
        report = []
        with patch.object(b, "publish_discord", side_effect=lambda *a: stall.wait(30) and ""), \
                patch.object(b, "publish_ntfy", return_value=True):
            try:
                with TestClient(b.app) as client:
                    for label, wait_s, severity in (("durable receipt only", 0.0, 4),
                                                    ("default response (T4)", 0.5, 4),
                                                    ("default response (T1, Discord only)", 0.5, 1)):
                        b.cfg.response_wait_s = wait_s
                        p95, worst, receipts = self.measure(client, severity, 12 if severity == 1 else 30)
                        report.append(f"{label}: p95={p95 * 1000:.0f} ms max={worst * 1000:.0f} ms")
                        self.assertLess(p95, 1.0, label)
                        self.assertTrue(all(r["durable"] for r in receipts))
                        if severity == 4 and wait_s:
                            self.assertTrue(all("ntfy" in r["delivered"] for r in receipts),
                                            "push delivered while Discord hangs")
                            self.assertTrue(all("discord-pending" in r["delivered"] for r in receipts))
                    stall.set()  # release the stuck Discord worker before shutdown
            finally:
                stall.set()
        sys.stderr.write("\n[admission latency, Discord stalled, mocked ntfy, local disk]\n  "
                         + "\n  ".join(report) + "\n")


if __name__ == "__main__":
    unittest.main()
