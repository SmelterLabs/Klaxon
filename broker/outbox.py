"""Durable per-channel delivery queue (the outbox) for the Klaxon broker.

Admission writes the alert row and one ``deliveries`` row per channel ("leg") in
the same SQLite transaction. After that commit the alert cannot be lost: each
leg is worked independently, retried with bounded backoff, and settled into an
explicit terminal state. A slow channel (Discord) never delays another (ntfy,
the call, the tier-5 escalation), because each leg kind has its own worker.

Leg states::

    pending ─claim─▶ in_flight ─▶ sent | skipped | cancelled
       ▲                 │
       └──── retry ◀─────┤ (transient failure, below the attempt cap)
                         ├─▶ failed     (attempt cap reached)
                         └─▶ ambiguous  (the side effect may have happened;
                                         never retried blindly)
    pending/retry past their deadline ─▶ expired
    pending/retry/ambiguous on acknowledgement ─▶ cancelled (caller decides legs)

Crash safety: ``attempts`` is incremented when a leg is claimed. A leg whose
policy is ``ambiguous_on_crash`` (the phone call) also records ``dispatched_at``
in its own committed write immediately before the side effect starts, so after
a crash :meth:`Outbox.recover` can tell "never sent" (safe to retry) from
"maybe accepted by the carrier" (ambiguous: reconcile, do not redial). A leg
with ``strict_retry`` goes back to ``retry`` only on ``Outcome.NOT_SENT`` (proof
the provider never accepted it) or a reconciler's "not placed"; every other
failure after dispatch is ``ambiguous``. Adapter contract: docs/call-uncertainty.md.

This module knows nothing about ntfy, Discord or calls; the broker supplies the
handlers and policies. Times are epoch seconds from ``Outbox.clock`` so tests
can drive them.

While the process is alive, owned claims retain their provider result across
SQLite settlement failures. Each worker pass retries the write, never the
already completed side effect. Dispatch-marker failures retain ownership too,
and do not enter the provider until the marker commits. Unowned in-flight rows
older than 60 seconds are recovered by workers using the same conservative
dispatch rule as startup; live local handlers and retained results are excluded.
"""

from __future__ import annotations

import enum
import logging
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional

log = logging.getLogger("klaxon.outbox")

PENDING = "pending"
IN_FLIGHT = "in_flight"
RETRY = "retry"
SENT = "sent"
FAILED = "failed"
EXPIRED = "expired"
CANCELLED = "cancelled"
SKIPPED = "skipped"
AMBIGUOUS = "ambiguous"

ACTIVE = (PENDING, RETRY)                         # waiting for a worker
UNSETTLED = (PENDING, RETRY, IN_FLIGHT, AMBIGUOUS)  # nobody can say it arrived
TERMINAL = (SENT, FAILED, EXPIRED, CANCELLED, SKIPPED)


class Outcome(enum.Enum):
    SENT = SENT
    RETRY = RETRY            # transient failure; for strict legs this is NOT proof of "not sent"
    NOT_SENT = "not_sent"    # proven never accepted (refused before processing): safe to retry
    FAILED = FAILED
    AMBIGUOUS = AMBIGUOUS
    CANCELLED = CANCELLED
    SKIPPED = SKIPPED


@dataclass(frozen=True)
class Leg:
    """One channel to deliver for one alert, as planned at admission."""
    name: str
    not_before: float      # first moment the leg may run (escalation: after the grace period)
    deadline: float        # after this an unsent leg is expired, never sent late
    critical: bool = False


@dataclass(frozen=True)
class Policy:
    """How a leg kind is delivered and retried. Built fresh per pass from live config."""
    handler: Callable[[str, sqlite3.Row], tuple[Outcome, str]]
    max_attempts: int
    backoff: Callable[[int], float]   # attempts made so far -> seconds until the next one
    # The side effect must not repeat (a phone call): record dispatched_at
    # before the handler runs, so a crash after it is ambiguous, not retried.
    ambiguous_on_crash: bool = False
    # Retry only on proof. Once dispatched, a strict leg is attempted again
    # only if the handler returns Outcome.NOT_SENT; a plain RETRY (a guess
    # that it failed, e.g. an HTTP 5xx that may follow a placed call) settles
    # as ambiguous. See docs/call-uncertainty.md.
    strict_retry: bool = False


SCHEMA = (
    """CREATE TABLE IF NOT EXISTS deliveries (
        alert_id TEXT NOT NULL,
        leg TEXT NOT NULL,
        state TEXT NOT NULL,
        critical INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        not_before REAL NOT NULL,
        next_attempt_at REAL NOT NULL,
        deadline REAL NOT NULL,
        claim TEXT,
        dispatched_at REAL,
        sent_at REAL,
        updated_at REAL NOT NULL,
        detail TEXT,
        PRIMARY KEY (alert_id, leg)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_deliveries_due ON deliveries(leg, state, next_attempt_at)",
    "CREATE INDEX IF NOT EXISTS idx_deliveries_state ON deliveries(state, critical)",
)


@dataclass
class _OwnedAttempt:
    alert_id: str
    leg: str
    token: str
    row: sqlite3.Row
    policy: Policy
    outcome: Outcome | None = None
    detail: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)


_write_lock = threading.Lock()


@contextmanager
def transaction(connect: Callable[[], sqlite3.Connection]) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE ... COMMIT on a fresh autocommit connection.

    IMMEDIATE takes the write lock up front, so read-then-write sequences
    (dedupe, request-id lookup, claim) cannot interleave between threads or
    processes. ``connect`` must return a connection with isolation_level=None.
    Writers in this process also queue on a Python lock first: SQLite's own
    busy wait backs off in coarse sleeps, which showed up as 0.5-1.6 s
    admission spikes under a burst. Do not nest transactions in one thread.
    """
    with _write_lock:
        yield from _transaction(connect)


def _transaction(connect):
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
    finally:
        conn.close()


class Outbox:
    def __init__(self, connect: Callable[[], sqlite3.Connection], clock: Callable[[], float] = time.time,
                 on_change: Optional[Callable[[sqlite3.Connection, str, str, str], None]] = None,
                 stale_after_s: float = 60.0) -> None:
        self.connect = connect
        self.clock = clock
        # Called inside the transaction that changed a leg's state:
        # on_change(conn, alert_id, leg, new_state). The broker keeps its
        # summary column and the escalation trigger in step with it.
        self.on_change = on_change
        self._cond = threading.Condition()
        self._kicks: dict[str, threading.Event] = {}
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        # Retain the exact outcome while storage is unavailable: retrying a
        # settlement must never invoke its provider a second time.
        self._owned: dict[str, _OwnedAttempt] = {}
        self._owned_lock = threading.Lock()
        self.stale_after_s = max(0.001, float(stale_after_s))

    # ------------------------------------------------------------ schema / admission

    @staticmethod
    def init_schema(conn: sqlite3.Connection) -> None:
        for statement in SCHEMA:
            conn.execute(statement)

    def tx(self):
        return transaction(self.connect)

    def enqueue(self, conn: sqlite3.Connection, alert_id: str, legs: Iterable[Leg]) -> None:
        """Insert the planned legs inside the caller's admission transaction."""
        now = self.clock()
        conn.executemany(
            "INSERT INTO deliveries (alert_id, leg, state, critical, attempts, created_at,"
            " not_before, next_attempt_at, deadline, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
            [(alert_id, leg.name, PENDING, int(leg.critical), now, leg.not_before, leg.not_before,
              leg.deadline, now) for leg in legs],
        )

    # ------------------------------------------------------------ reading

    def legs(self, alert_id: str, conn: sqlite3.Connection | None = None) -> list[sqlite3.Row]:
        if conn is not None:
            return conn.execute("SELECT * FROM deliveries WHERE alert_id=?", (alert_id,)).fetchall()
        c = self.connect()
        try:
            return c.execute("SELECT * FROM deliveries WHERE alert_id=?", (alert_id,)).fetchall()
        finally:
            c.close()

    def due(self, leg: str, limit: int = 20) -> list[str]:
        """Alert ids whose ``leg`` may be attempted now, critical first, oldest first."""
        c = self.connect()
        try:
            rows = c.execute(
                "SELECT alert_id FROM deliveries WHERE leg=? AND state IN (?, ?) AND next_attempt_at <= ?"
                " ORDER BY critical DESC, next_attempt_at LIMIT ?",
                (leg, *ACTIVE, self.clock(), limit),
            ).fetchall()
        finally:
            c.close()
        return [r[0] for r in rows]

    def metrics(self, conn: sqlite3.Connection) -> dict:
        now = self.clock()
        oldest = conn.execute(
            "SELECT MIN(not_before) FROM deliveries WHERE critical=1 AND state IN (?, ?, ?, ?)"
            " AND not_before <= ?", (*UNSETTLED, now)).fetchone()[0]
        day = now - 86400

        def count(where: str, *args) -> int:
            return conn.execute(f"SELECT COUNT(*) FROM deliveries WHERE {where}", args).fetchone()[0]

        return {
            "oldest_outstanding_critical_s": None if oldest is None else round(max(0.0, now - oldest), 1),
            "expired_critical_legs_24h": count("critical=1 AND state IN (?, ?) AND updated_at > ?",
                                               EXPIRED, FAILED, day),
            "expired_legs_24h": count("state IN (?, ?) AND updated_at > ?", EXPIRED, FAILED, day),
            "ambiguous_calls": count("leg='call' AND state=?", AMBIGUOUS),
            "outbox_active": count("state IN (?, ?, ?)", PENDING, RETRY, IN_FLIGHT),
        }

    # ------------------------------------------------------------ state changes

    def _set(self, conn: sqlite3.Connection, alert_id: str, leg: str, state: str, detail: str | None,
             now: float, **extra) -> None:
        cols = ", ".join(f"{k}=?" for k in extra)
        conn.execute(
            f"UPDATE deliveries SET state=?, detail=?, updated_at=?, claim=NULL{', ' + cols if cols else ''}"
            " WHERE alert_id=? AND leg=?",
            (state, detail, now, *extra.values(), alert_id, leg),
        )
        if self.on_change:
            self.on_change(conn, alert_id, leg, state)

    def reschedule(self, conn: sqlite3.Connection, alert_id: str, leg: str, at: float) -> bool:
        """Pull a waiting leg forward (never later). True if a row moved."""
        cur = conn.execute(
            "UPDATE deliveries SET next_attempt_at=MIN(next_attempt_at, ?), not_before=MIN(not_before, ?),"
            " updated_at=? WHERE alert_id=? AND leg=? AND state IN (?, ?) AND next_attempt_at > ?",
            (at, at, self.clock(), alert_id, leg, *ACTIVE, at),
        )
        return cur.rowcount > 0

    def cancel(self, conn: sqlite3.Connection, alert_id: str, legs: Iterable[str], reason: str) -> list[str]:
        """Cancel waiting/ambiguous legs of one alert (acknowledgement). In-flight legs finish."""
        legs = list(legs)
        if not legs:
            return []
        marks = ",".join("?" * len(legs))
        rows = conn.execute(
            f"SELECT leg FROM deliveries WHERE alert_id=? AND leg IN ({marks}) AND state IN (?, ?, ?)",
            (alert_id, *legs, PENDING, RETRY, AMBIGUOUS),
        ).fetchall()
        now = self.clock()
        for (leg,) in rows:
            self._set(conn, alert_id, leg, CANCELLED, reason, now)
        return [r[0] for r in rows]

    def cancel_all(self, leg: str, reason: str) -> list[str]:
        """Cancel every waiting leg of one kind (the channel was switched off)."""
        c = self.connect()
        try:
            ids = [r[0] for r in c.execute(
                "SELECT alert_id FROM deliveries WHERE leg=? AND state IN (?, ?)", (leg, *ACTIVE))]
        finally:
            c.close()
        if not ids:
            return []
        changed = []
        with self.tx() as conn:
            for alert_id in ids:
                changed += [alert_id for _ in self.cancel(conn, alert_id, [leg], reason)]
        return changed

    def expire_overdue(self, leg: str) -> list[str]:
        now = self.clock()
        c = self.connect()
        try:
            ids = [r[0] for r in c.execute(
                "SELECT alert_id FROM deliveries WHERE leg=? AND state IN (?, ?) AND deadline <= ?",
                (leg, *ACTIVE, now))]
        finally:
            c.close()
        if not ids:  # stay read-only when idle: no write transaction every poll
            return []
        changed = []
        with self.tx() as conn:
            for alert_id in ids:
                row = conn.execute("SELECT state, deadline FROM deliveries WHERE alert_id=? AND leg=?",
                                   (alert_id, leg)).fetchone()
                if row and row["state"] in ACTIVE and row["deadline"] <= now:
                    self._set(conn, alert_id, leg, EXPIRED, "deadline passed before delivery", now)
                    changed.append(alert_id)
        for alert_id in changed:
            log.error("delivery %s/%s EXPIRED undelivered", alert_id, leg)
        return changed

    # ------------------------------------------------------------ processing

    def process(self, alert_id: str, leg: str, policy: Policy) -> Optional[str]:
        """Attempt one leg once if it is due. Returns the new state, or None if not attempted."""
        now = self.clock()
        token = secrets.token_hex(6)
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM deliveries WHERE alert_id=? AND leg=?",
                               (alert_id, leg)).fetchone()
            if row is None or row["state"] not in ACTIVE or row["next_attempt_at"] > now:
                return None
            if row["deadline"] <= now:
                self._set(conn, alert_id, leg, EXPIRED, "deadline passed before delivery", now)
                return EXPIRED
            if row["attempts"] >= policy.max_attempts:
                self._set(conn, alert_id, leg, FAILED, row["detail"] or "attempt cap reached", now)
                return FAILED
            # dispatched_at is only ever set by _mark_dispatched, for legs whose
            # side effect cannot be safely repeated.
            conn.execute(
                "UPDATE deliveries SET state=?, claim=?, attempts=attempts+1, updated_at=?, dispatched_at=NULL"
                " WHERE alert_id=? AND leg=?",
                (IN_FLIGHT, token, now, alert_id, leg),
            )
        attempt = _OwnedAttempt(alert_id, leg, token, row, policy)
        with self._owned_lock:
            self._owned[token] = attempt
        return self._resume_owned(attempt)

    def _forget_owned(self, attempt: _OwnedAttempt) -> None:
        with self._owned_lock:
            self._owned.pop(attempt.token, None)

    def _resume_owned(self, attempt: _OwnedAttempt) -> Optional[str]:
        # A request thread may still be inside the handler while its worker
        # polls. Neither recovery nor another poll may steal that live claim.
        if not attempt.lock.acquire(blocking=False):
            return None
        try:
            if attempt.outcome is None:
                if attempt.row["deadline"] <= self.clock():
                    # A marker write may have waited through the delivery
                    # deadline. A known provider result still settles below,
                    # but an unsent side effect must not start after expiry.
                    state = None
                    with self.tx() as conn:
                        row = conn.execute("SELECT state, claim FROM deliveries WHERE alert_id=? AND leg=?",
                                           (attempt.alert_id, attempt.leg)).fetchone()
                        if row and row["state"] == IN_FLIGHT and row["claim"] == attempt.token:
                            self._set(conn, attempt.alert_id, attempt.leg, EXPIRED,
                                      "deadline passed before dispatch write recovered", self.clock())
                            state = EXPIRED
                    self._forget_owned(attempt)
                    return state
                if attempt.policy.ambiguous_on_crash:
                    # If this write fails, the handler has NOT run. Keep the
                    # owned claim and retry the marker on the next worker pass.
                    if not self._mark_dispatched(attempt.alert_id, attempt.leg, attempt.token):
                        self._forget_owned(attempt)
                        return None
                try:
                    attempt.outcome, attempt.detail = attempt.policy.handler(attempt.alert_id, attempt.row)
                except Exception as e:  # one bad handler must not strand the claim
                    log.exception("delivery handler %s/%s raised", attempt.alert_id, attempt.leg)
                    attempt.outcome = Outcome.AMBIGUOUS if attempt.policy.ambiguous_on_crash else Outcome.RETRY
                    attempt.detail = f"handler error: {e!r}"[:300]
            state = self._finish(attempt.alert_id, attempt.leg, attempt.token,
                                 attempt.outcome, attempt.detail, attempt.policy)
            self._forget_owned(attempt)
            return state
        except sqlite3.Error:
            # The provider outcome (if any) is already retained. Let the caller
            # log the failure; run_due retries this write after SQLite recovers.
            raise
        except BaseException:
            # A process/thread crash has no live owner. Worker stale recovery
            # (or startup recovery) applies the durable dispatch-marker rule.
            self._forget_owned(attempt)
            raise
        finally:
            attempt.lock.release()

    def _mark_dispatched(self, alert_id: str, leg: str, token: str) -> bool:
        """Durably record "about to cause the side effect" before causing it."""
        with self.tx() as conn:
            cur = conn.execute("UPDATE deliveries SET dispatched_at=COALESCE(dispatched_at, ?), updated_at=?"
                               " WHERE alert_id=? AND leg=? AND claim=? AND state=?",
                               (self.clock(), self.clock(), alert_id, leg, token, IN_FLIGHT))
            return cur.rowcount == 1

    def _finish(self, alert_id: str, leg: str, token: str, outcome: Outcome, detail: str,
                policy: Policy) -> Optional[str]:
        now = self.clock()
        state: Optional[str] = None
        if outcome is Outcome.RETRY and policy.strict_retry:
            # Unproven failure of a non-repeatable side effect: never redial on a guess.
            outcome, detail = Outcome.AMBIGUOUS, f"{detail or 'failed'}; not proven unsent, not retried"
        elif outcome is Outcome.NOT_SENT:
            outcome = Outcome.RETRY
        with self.tx() as conn:
            row = conn.execute("SELECT state, claim, attempts FROM deliveries WHERE alert_id=? AND leg=?",
                               (alert_id, leg)).fetchone()
            if row is None or row["state"] != IN_FLIGHT or row["claim"] != token:
                log.warning("delivery %s/%s outcome %s arrived after the leg was reassigned; ignored",
                            alert_id, leg, outcome.value)
            elif outcome is Outcome.RETRY and row["attempts"] >= policy.max_attempts:
                state = FAILED
                self._set(conn, alert_id, leg, FAILED, detail or "attempt cap reached", now)
            elif outcome is Outcome.RETRY:
                state = RETRY
                self._set(conn, alert_id, leg, RETRY, detail, now,
                          next_attempt_at=now + max(0.0, policy.backoff(row["attempts"])))
            else:
                state = outcome.value
                extra = {"sent_at": now} if outcome is Outcome.SENT else {}
                self._set(conn, alert_id, leg, state, detail, now, **extra)
        with self._cond:
            self._cond.notify_all()
        return state

    def run_due(self, leg: str, policy: Policy, limit: int = 20) -> list[str]:
        """Resume owned writes, recover orphaned claims, then work due legs.

        Orphans older than stale_after_s (60 seconds by default) return to
        retry, except dispatched non-repeatable legs, which become ambiguous.
        Locally owned handlers/settlements are excluded even beyond that age.
        """
        changed = []
        in_worker = threading.current_thread() in self._threads
        with self._owned_lock:
            attempts = [a for a in self._owned.values() if a.leg == leg]
        for attempt in attempts:
            if in_worker and self._stop.is_set():
                break
            try:
                if self._resume_owned(attempt) is not None:
                    changed.append(attempt.alert_id)
            except sqlite3.Error:
                log.exception("delivery %s/%s write deferred; retaining claim", attempt.alert_id, leg)
        changed.extend(self._recover_stale(leg, policy))
        changed.extend(self.expire_overdue(leg))
        for alert_id in self.due(leg, limit):
            if in_worker and self._stop.is_set():
                break  # shutting down: leave the rest pending for the next start
            if self.process(alert_id, leg, policy) is not None:
                changed.append(alert_id)
        return list(dict.fromkeys(changed))

    def _recover_stale(self, leg: str, policy: Policy) -> list[str]:
        cutoff = self.clock() - self.stale_after_s
        c = self.connect()
        try:
            candidates = c.execute("SELECT alert_id FROM deliveries WHERE leg=? AND state=? AND updated_at<=?",
                                   (leg, IN_FLIGHT, cutoff)).fetchall()
        finally:
            c.close()
        if not candidates:
            return []
        changed = []
        with self.tx() as conn:
            for (alert_id,) in candidates:
                row = conn.execute("SELECT * FROM deliveries WHERE alert_id=? AND leg=?",
                                   (alert_id, leg)).fetchone()
                if row is None or row["state"] != IN_FLIGHT or row["updated_at"] > cutoff:
                    continue
                with self._owned_lock:
                    owned = row["claim"] in self._owned
                if owned:
                    continue
                ambiguous = policy.ambiguous_on_crash and row["dispatched_at"] is not None
                state = AMBIGUOUS if ambiguous else RETRY
                self._set(conn, alert_id, leg, state, "stale claim has no live local owner",
                          self.clock(), next_attempt_at=self.clock())
                changed.append(alert_id)
        return changed

    def recover(self, ambiguous_legs: Iterable[str] = ()) -> dict[str, list[str]]:
        """Startup: settle legs left in_flight by a dead process.

        Legs in ``ambiguous_legs`` that had recorded ``dispatched_at`` may have
        taken effect, so they become ``ambiguous`` (reconcile, never redial).
        Everything else returns to ``retry``, due now.
        """
        ambiguous_legs = set(ambiguous_legs)
        now = self.clock()
        result: dict[str, list[str]] = {RETRY: [], AMBIGUOUS: []}
        with self.tx() as conn:
            rows = conn.execute("SELECT alert_id, leg, dispatched_at FROM deliveries WHERE state=?",
                                (IN_FLIGHT,)).fetchall()
            for row in rows:
                if row["leg"] in ambiguous_legs and row["dispatched_at"] is not None:
                    self._set(conn, row["alert_id"], row["leg"], AMBIGUOUS,
                              "broker stopped after dispatch; outcome unknown", now)
                    result[AMBIGUOUS].append(row["alert_id"])
                else:
                    self._set(conn, row["alert_id"], row["leg"], RETRY,
                              "broker stopped before the outcome was recorded", now, next_attempt_at=now)
                    result[RETRY].append(row["alert_id"])
        for state, ids in result.items():
            if ids:
                log.warning("recovery: %d in-flight legs -> %s: %s", len(ids), state, ids)
        return result

    def resolve_ambiguous(self, leg: str, resolver: Callable[[str], Optional[bool]]) -> list[str]:
        """Ask ``resolver(alert_id)`` about each ambiguous leg.

        True  -> the side effect happened: ``sent`` (no repeat).
        False -> confirmed it did not happen: ``retry`` now.
        None  -> still unknown: left ``ambiguous``.
        """
        c = self.connect()
        try:
            ids = [r[0] for r in c.execute("SELECT alert_id FROM deliveries WHERE leg=? AND state=?",
                                           (leg, AMBIGUOUS))]
        finally:
            c.close()
        changed = []
        for alert_id in ids:
            try:
                verdict = resolver(alert_id)
            except Exception:  # noqa: BLE001
                log.exception("reconciliation of %s/%s failed", alert_id, leg)
                continue
            if verdict is None:
                continue
            now = self.clock()
            with self.tx() as conn:
                row = conn.execute("SELECT state FROM deliveries WHERE alert_id=? AND leg=?",
                                   (alert_id, leg)).fetchone()
                if row is None or row["state"] != AMBIGUOUS:
                    continue
                if verdict:
                    self._set(conn, alert_id, leg, SENT, "reconciled: accepted", now, sent_at=now)
                else:
                    self._set(conn, alert_id, leg, RETRY, "reconciled: not placed", now, next_attempt_at=now)
            changed.append(alert_id)
        return changed

    def wait_attempted(self, alert_id: str, legs: Iterable[str], timeout: float) -> bool:
        """Block until each named leg has been attempted at least once or settled."""
        legs = set(legs)
        end = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                rows = [r for r in self.legs(alert_id) if r["leg"] in legs]
                if all(r["state"] in TERMINAL or r["state"] in (RETRY, AMBIGUOUS) for r in rows):
                    return True
                remaining = end - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(min(remaining, 0.05))

    # ------------------------------------------------------------ workers

    @property
    def running(self) -> bool:
        return any(t.is_alive() for t in self._threads) and not self._stop.is_set()

    def kick(self, leg: str) -> None:
        ev = self._kicks.get(leg)
        if ev is not None:
            ev.set()

    def start(self, legs: Iterable[str], policy_for: Callable[[str], Policy], poll_s: float = 1.0,
              before_pass: Optional[Callable[[str], None]] = None) -> None:
        """One thread per leg kind, so a stalled channel only stalls itself."""
        self.stop()
        self._stop.clear()
        self._kicks = {leg: threading.Event() for leg in legs}
        self._threads = [
            threading.Thread(target=self._loop, args=(leg, policy_for, poll_s, before_pass),
                             name=f"klaxon-outbox-{leg}", daemon=True)
            for leg in self._kicks
        ]
        for t in self._threads:
            t.start()

    def _loop(self, leg: str, policy_for, poll_s: float, before_pass) -> None:
        kick = self._kicks[leg]
        while not self._stop.is_set():
            kick.clear()  # before the pass, so a kick that lands mid-pass is kept
            try:
                if before_pass is not None:
                    before_pass(leg)
                self.run_due(leg, policy_for(leg))
            except Exception:  # noqa: BLE001 - the worker must outlive any single failure
                log.exception("outbox worker %s pass failed; will retry", leg)
            kick.wait(poll_s)

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        for ev in self._kicks.values():
            ev.set()
        for t in self._threads:
            t.join(timeout)
        self._threads = [t for t in self._threads if t.is_alive()]
