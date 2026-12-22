"""Klaxon broker — tiered alert routing service.

Owns the API contract (deploy/CONTRACT.md), per-source keys, routing rules,
ack state, and the audit trail. Fans out to ntfy (tiers 2-5), an optional
Tier-5 phone call (Twilio or webhook), and an optional Discord webhook.
"""

from __future__ import annotations

import asyncio
import collections
import hmac
import hashlib
import html
import json
import os
import logging
import re
import secrets
import sqlite3
import threading
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, time as dtime, timezone
from email.header import Header
from pathlib import Path
from typing import Any, Optional
from typing import Literal
from urllib.parse import quote

import httpx
import yaml
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field, model_validator

try:  # Package import in tests/tools; production loads this file from --app-dir.
    from .click_targets import action_target, normalize_schemes, valid_target
    from . import access_policy as ap
    from . import outbox as ob
except ImportError:  # pragma: no cover - exercised by the deployed top-level module
    from click_targets import action_target, normalize_schemes, valid_target
    import access_policy as ap
    import outbox as ob


def _default_config_dir() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Klaxon"
    return Path("/etc/klaxon")


def _default_db_path() -> str:
    if os.name == "nt":
        return str(Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Klaxon" / "klaxon.db")
    return "/var/lib/klaxon/klaxon.db"


CONFIG_DIR = Path(os.environ.get("KLAXON_CONFIG_DIR") or _default_config_dir())
log = logging.getLogger("klaxon")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# ---------------------------------------------------------------- config

def _read_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text()) or {}


def _read_secret(path_str: str | None) -> str | None:
    if not path_str:
        return None
    p = Path(path_str)
    return p.read_text().strip() if p.exists() else None


LEGACY_ESCALATION_PRIORITY = 4  # the only default before schema 3; still the default with calls on


class Cfg:
    def __init__(self) -> None:
        c = _read_yaml(CONFIG_DIR / "broker.yml")
        raw_ntfy = c.get("ntfy_url", "http://127.0.0.1:2586")
        raw_ntfy_str = str(raw_ntfy).strip().rstrip("/") if raw_ntfy is not None else ""
        if raw_ntfy_str.lower() in ("", "none", "disabled", "false"):
            self.ntfy_enabled: bool = False
            self.ntfy_url: str = ""
        else:
            self.ntfy_enabled = bool(c.get("ntfy_enabled", True))
            self.ntfy_url = raw_ntfy_str
        self.ntfy_topic: str = c.get("ntfy_topic", "klaxon")
        self.ntfy_token: str | None = _read_secret(c.get("ntfy_token_file"))
        self.discord_webhook: str | None = _read_secret(c.get("discord_webhook_file"))
        self.db_path: Path = Path(os.environ.get("KLAXON_DB_PATH") or c.get("db_path", _default_db_path()))
        # public HTTPS base (funnel path) for the phone notification's STOP/ack button
        self.public_ack_base: str | None = (c.get("public_ack_base") or "").rstrip("/") or None
        # keys.yml: keys: [{key, source, max_tier, roles?, permissions?}]
        self.keys: dict[str, dict] = {}
        for entry in _read_yaml(CONFIG_DIR / "keys.yml").get("keys", []):
            self.keys[entry["key"]] = {
                "source": entry["source"],
                "max_tier": int(entry.get("max_tier", 3)),
                "roles": entry.get("roles"),
                "permissions": entry.get("permissions"),
            }
        # Server-only secret for scoped phone/detail tokens (never a publish key).
        # An unusable secret must not break admission or delivery: it is logged,
        # dropped (legacy links/keys stay as before) and reported by /v1/health.
        self.token_secret: str | None = (
            _read_secret(c.get("token_secret_file")) or os.environ.get("KLAXON_TOKEN_SECRET") or None)
        self.token_secret_error: str | None = None
        if self.token_secret is not None:
            self.token_secret_error = ap.server_secret_problem(self.token_secret)
            if self.token_secret_error:
                log.error("token secret ignored (%s); scoped phone/detail tokens are OFF",
                          self.token_secret_error)
                self.token_secret = None
        # Keys with no roles/permissions field keep their historic rights
        # (publish, read, ack) while this is on; false = such keys get nothing.
        legacy = c.get("allow_legacy_keys", True)
        if not isinstance(legacy, bool):
            log.error("broker.yml allow_legacy_keys must be true or false, got %r; using true", legacy)
            legacy = True
        self.allow_legacy_keys: bool = legacy
        # Optional Tier-5 phone call leg (direct Twilio Voice API or custom webhook).
        call = c.get("call") or {}
        self.call_enabled: bool = bool(call.get("enabled"))
        raw_provider = str(call.get("provider") or "").strip().lower()
        if raw_provider in ("twilio", "webhook"):
            self.call_provider: str = raw_provider
        elif call.get("account_sid") or call.get("account_sid_file") or os.environ.get("KLAXON_TWILIO_ACCOUNT_SID"):
            self.call_provider = "twilio"
        else:
            self.call_provider = "webhook"
        self.call_to_number: str | None = (
            str(call.get("to_number") or _read_secret(call.get("to_number_file")) or os.environ.get("KLAXON_CALL_TO_NUMBER") or "").strip() or None
        )
        # Webhook provider settings
        self.call_url: str = str(call.get("url") or "").strip()
        self.call_key: str | None = (
            str(call.get("key") or _read_secret(call.get("key_file")) or os.environ.get("KLAXON_CALL_KEY") or "").strip() or None
        )
        self.call_recipient: str = str(call.get("recipient") or "Operator").strip() or "Operator"
        self.call_greeting: str = str(call.get("greeting") or "Urgent Klaxon alert: {title}.").strip()
        # Twilio Voice provider settings
        self.twilio_account_sid: str | None = (
            str(call.get("account_sid") or _read_secret(call.get("account_sid_file")) or os.environ.get("KLAXON_TWILIO_ACCOUNT_SID") or "").strip() or None
        )
        self.twilio_auth_token: str | None = (
            str(_read_secret(call.get("auth_token_file")) or call.get("auth_token") or os.environ.get("KLAXON_TWILIO_AUTH_TOKEN") or "").strip() or None
        )
        self.twilio_from_number: str | None = (
            str(call.get("from_number") or _read_secret(call.get("from_number_file")) or os.environ.get("KLAXON_TWILIO_FROM_NUMBER") or "").strip() or None
        )
        self.twilio_api_base: str = str(call.get("twilio_api_base") or "https://api.twilio.com").rstrip("/")
        self.twilio_voice: str = str(call.get("voice") or "alice").strip() or "alice"
        # Low-privilege fallback key embedded in phone STOP button when token_secret is unset.
        self.ack_key: str | None = next(
            (k for k, m in self.keys.items() if m["source"] == "renderer"), None
        )
        r = _read_yaml(CONFIG_DIR / "rules.yml")
        self.dedupe_window_min: int = int(r.get("dedupe_window_minutes", 30))
        self.quiet_hours: dict | None = r.get("quiet_hours")  # {start, end, demote_4_to}
        self.rules: list[dict] = r.get("rules", [])
        self.action_routes: list[dict] = c.get("action_routes") or []
        self.allowed_schemes: set[str] = normalize_schemes(c.get("allowed_schemes"))
        # Retry of ordinary legs (Discord, ntfy, call) that failed (ntfy down,
        # call provider unreachable, broker killed mid fan-out). Bounded by a window
        # and an attempt cap so a dead backend is never hammered forever.
        # enabled: false = one attempt per leg; the tier-5 escalation is separate.
        # min_spacing_seconds caps the exponential backoff (5 s, 10 s, 20 s ...).
        rd = c.get("redelivery") or {}
        self.redelivery_enabled: bool = bool(rd.get("enabled", True))
        # Accepted for old configs, no longer used: per-leg workers poll every
        # admission.worker_poll_seconds and are woken at once by new alerts.
        self.redelivery_interval_s: int = max(5, int(rd.get("interval_seconds", 30)))
        self.redelivery_window_min: int = max(1, int(rd.get("window_minutes", 60)))
        self.redelivery_max_attempts: int = max(1, int(rd.get("max_attempts", 20)))
        self.redelivery_spacing_s: int = max(0, int(rd.get("min_spacing_seconds", 60)))
        # Tier-5 escalation: an unacknowledged tier 5 is re-published to the phone
        # once, marked UNACKNOWLEDGED, as soon as the call leg fails or after
        # `after_minutes`. With phone calls off it defaults to ntfy priority 5, as
        # loud as the first push. With calls on it defaults to 4, so a phone that
        # mutes priority 5 in favor of the call still gets an audible fallback.
        # An install that predates this default keeps 4 (_apply_saved_defaults).
        esc = c.get("escalation") or {}
        self.escalation_enabled: bool = bool(esc.get("enabled", True))
        self.escalation_after_min: int = max(1, int(esc.get("after_minutes", 3)))
        priority = esc.get("priority")
        self.escalation_priority_set: bool = priority is not None
        if priority is None:
            priority = LEGACY_ESCALATION_PRIORITY if self.call_enabled else 5
        self.escalation_priority: int = min(5, max(1, int(priority)))
        # The escalation leg has its own retry budget and deadline, independent
        # of ordinary re-delivery: a transient ntfy outage delays the fallback,
        # it does not cancel it, and lower-tier retries cannot use it up.
        self.escalation_retry_s: int = max(1, int(esc.get("retry_seconds", 30)))
        self.escalation_max_attempts: int = max(1, int(esc.get("max_attempts", 30)))
        self.escalation_deadline_min: int = max(1, int(esc.get("deadline_minutes", 60)))
        # Admission returns a durable receipt as soon as the alert is committed.
        # It then waits at most this long for the ntfy/call legs' first attempt
        # so a healthy path still reports "ntfy" rather than "ntfy-pending".
        # Discord is never waited on except for tier 1 (its only channel).
        adm = c.get("admission") or {}
        self.response_wait_s: float = min(5.0, max(0.0, float(adm.get("response_wait_seconds", 0.5))))
        self.outbox_poll_s: float = min(30.0, max(0.2, float(adm.get("worker_poll_seconds", 1.0))))


cfg = Cfg()

# ---------------------------------------------------------------- storage

_db_lock = threading.Lock()  # retained for compatibility; transactions use BEGIN IMMEDIATE


@contextmanager
def _db():
    conn = sqlite3.connect(cfg.db_path)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _connect() -> sqlite3.Connection:
    """Autocommit connection for explicit transactions (admission, outbox)."""
    conn = sqlite3.connect(cfg.db_path, timeout=10, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=FULL")  # a durable receipt means the commit reached disk
    return conn


def _tx():
    return ob.transaction(_connect)


SCHEMA_VERSION = 3  # 2 = deliveries outbox + per-source request_id; 3 = saved escalation priority


def init_db() -> None:
    cfg.db_path.parent.mkdir(parents=True, exist_ok=True)
    with _db() as conn:
        existing = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alerts'").fetchone() is not None
        conn.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                ts TEXT NOT NULL,
                source TEXT NOT NULL,
                sev_declared INTEGER NOT NULL,
                sev_effective INTEGER NOT NULL,
                title TEXT NOT NULL,
                body TEXT,
                click_url TEXT,
                ack_required INTEGER NOT NULL DEFAULT 0,
                acked_at TEXT,
                suppressed INTEGER NOT NULL DEFAULT 0,
                rules_applied TEXT,
                delivered TEXT,
                dedupe_key TEXT
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts)")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
        for name, definition in {
            "presentation": "TEXT NOT NULL DEFAULT 'default'",
            "action_label": "TEXT NOT NULL DEFAULT 'Open'",
            "group_key": "TEXT",
            # re-delivery bookkeeping, derived from the deliveries table
            "retry_count": "INTEGER NOT NULL DEFAULT 0",
            "last_retry_ts": "TEXT",
            # producer retry identity (unique per source), distinct from dedupe_key
            "request_id": "TEXT",
            "items_json": "TEXT",
            "actions_json": "TEXT",
        }.items():
            if name not in columns:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {name} {definition}")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_request"
                     " ON alerts(source, request_id) WHERE request_id IS NOT NULL")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(source, dedupe_key, ts)")
        ob.Outbox.init_schema(conn)
        conn.execute("CREATE TABLE IF NOT EXISTS renderer_heartbeats ("
                     "renderer_id TEXT PRIMARY KEY, source TEXT, received_at REAL NOT NULL, version INTEGER)")
        conn.execute("CREATE TABLE IF NOT EXISTS broker_state (key TEXT PRIMARY KEY, value REAL)")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version < 2:
        _backfill_legacy_legs()
    if version < SCHEMA_VERSION:
        with _db() as conn:
            if existing:
                conn.execute("INSERT OR IGNORE INTO broker_state(key, value) VALUES('escalation_priority', ?)",
                             (LEGACY_ESCALATION_PRIORITY,))
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


def _apply_saved_defaults(config: Cfg) -> None:
    """Keep the follow-up priority an install had before the default changed.

    init_db saves it once, for a database that already existed. It lives in the
    database because the service may not be able to write its config directory
    and setup rewrites broker.yml. An explicit escalation.priority always wins.
    """
    if config.escalation_priority_set:
        return
    with _db() as conn:
        saved = conn.execute("SELECT value FROM broker_state WHERE key='escalation_priority'").fetchone()
    if saved is None:
        return
    config.escalation_priority = int(saved["value"])
    if not config.call_enabled:
        log.info("tier-5 follow-up push stays at priority %d, as before the upgrade;"
                 " set escalation.priority in broker.yml to change it", config.escalation_priority)


def _backfill_legacy_legs() -> None:
    """One-time migration: give recent, open pre-outbox alerts their delivery legs.

    Before the outbox, an alert's only delivery record was the ``delivered``
    string, and the deploy restart that installs this code is exactly when a
    fan-out may have been cut short. Recent, unacknowledged, unsuppressed rows
    without legs get them, reconstructed from that string. A tier 5 whose
    string is empty may or may not have placed its call: it is marked
    ambiguous (never redialed) and its escalation becomes due at once.

    A legacy call is ``sent`` only when the string says ``call``. The old
    adapter wrote ``call-FAILED`` for every non-200 reply, including a 500
    after the carrier accepted, and old crash recovery could rewrite an empty
    string to ``ntfy,redelivered`` without learning what the call did. So any
    other tier-5 call record (``call-FAILED``, ``call-UNCONFIRMED`` or no call
    token) is ambiguous: never redialed, and the audible fallback is due now.
    """
    now = outbox.clock()
    window = cfg.redelivery_window_min * 60
    with _tx() as conn:
        rows = conn.execute(
            "SELECT id, sev_effective, ack_required, delivered, retry_count,"
            " CAST(strftime('%s', ts) AS REAL) AS ts_epoch FROM alerts"
            " WHERE suppressed=0 AND acked_at IS NULL AND ts > datetime('now', ?)"
            " AND id NOT IN (SELECT alert_id FROM deliveries)",
            (f"-{cfg.redelivery_window_min} minutes",),
        ).fetchall()
        for row in rows:
            tokens = [t for t in (row["delivered"] or "").split(",") if t]
            unknown = not tokens
            sev, born = row["sev_effective"], row["ts_epoch"] or now
            tries = 1 + (row["retry_count"] or 0)
            plan: list[tuple[str, str, int, float, float, bool]] = []  # leg, state, attempts, due, deadline, critical

            def ordinary(leg: str, critical: bool) -> None:
                if leg in tokens:
                    plan.append((leg, ob.SENT, 1, now, born + window, critical))
                elif f"{leg}-skipped" in tokens:
                    plan.append((leg, ob.SKIPPED, 1, now, born + window, critical))
                elif f"{leg}-FAILED" in tokens or unknown:
                    plan.append((leg, ob.RETRY, tries if not unknown else 1, now, born + window, critical))

            ordinary("discord", False)
            if sev >= 2:
                ordinary("ntfy", sev == 5)
            call_unknown = False
            if sev == 5 and cfg.call_enabled:
                if "call" in tokens:
                    plan.append(("call", ob.SENT, 1, now, born + window, True))
                else:
                    plan.append(("call", ob.AMBIGUOUS, 1, now, born + window, True))
                    call_unknown = True
            if sev == 5 and row["ack_required"] and cfg.escalation_enabled:
                esc_deadline = born + cfg.escalation_deadline_min * 60
                if "escalated" in tokens:
                    plan.append(("escalation", ob.SENT, 1, now, esc_deadline, True))
                else:
                    due = now if (call_unknown or "call-FAILED" in tokens) else born + cfg.escalation_after_min * 60
                    plan.append(("escalation", ob.RETRY if "escalated-FAILED" in tokens else ob.PENDING,
                                 1 if "escalated-FAILED" in tokens else 0, due, esc_deadline, True))
            for leg, state, attempts, due, deadline, critical in plan:
                conn.execute(
                    "INSERT OR IGNORE INTO deliveries (alert_id, leg, state, critical, attempts, created_at,"
                    " not_before, next_attempt_at, deadline, updated_at, detail)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'migrated from legacy delivered record')",
                    (row["id"], leg, state, int(critical), attempts, born, due, due, deadline, now),
                )
        if rows:
            log.warning("outbox migration: %d recent open alerts given delivery legs", len(rows))


# ---------------------------------------------------------------- rules

def _now_local() -> datetime:
    return datetime.now()  # host local clock for quiet_hours evaluation


def _in_quiet_hours(now: datetime) -> bool:
    qh = cfg.quiet_hours
    if not qh:
        return False
    try:
        start = dtime.fromisoformat(str(qh["start"]))
        end = dtime.fromisoformat(str(qh["end"]))
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        # A typo in rules.yml must demote nothing rather than 500 every tier-4.
        log.error("quiet_hours config invalid (%s); treating as not quiet: %r", e, qh)
        return False
    t = now.time()
    if start <= end:
        return start <= t < end
    return t >= start or t < end  # window crosses midnight


def _quiet_hours_demote_target() -> int:
    try:
        demote = int((cfg.quiet_hours or {}).get("demote_4_to", 3))
    except (TypeError, ValueError) as e:
        log.error("quiet_hours.demote_4_to invalid (%s); using 3", e)
        return 3
    return min(max(demote, 1), 4)


def _rule_matches(match: dict, source: str, title: str) -> bool:
    if match.get("source") and match["source"] != source:
        return False
    if match.get("title_prefix") and not title.startswith(str(match["title_prefix"])):
        return False
    if match.get("title_contains") and str(match["title_contains"]).lower() not in title.lower():
        return False
    return True


def apply_rules(source: str, max_tier: int, severity: int, title: str) -> tuple[int, bool, list[str]]:
    """Returns (effective_severity, muted, applied_rule_notes)."""
    applied: list[str] = []
    eff = severity
    muted = False

    if eff > max_tier:
        eff = max_tier
        applied.append(f"source-cap:{max_tier}")

    for index, rule in enumerate(cfg.rules):
        # A malformed rule (wrong type, bad int) is skipped and logged. Rules
        # fail open: the alert keeps its current tier instead of the request
        # failing with HTTP 500 and the alert never reaching anyone.
        try:
            m = rule.get("match") or {}
            if not _rule_matches(m, source, title):
                continue
            a = rule.get("action") or {}
            rule_mute = bool(a.get("mute"))
            rule_cap = int(a["max_tier"]) if "max_tier" in a else None
            rule_raise = int(a["min_tier"]) if "min_tier" in a else None
        except (AttributeError, TypeError, ValueError) as e:
            log.error("rules.yml rule #%d ignored (%s): %r", index, e, rule)
            applied.append(f"rule-invalid:{index}")
            continue
        if rule_mute:
            muted = True
            applied.append("mute")
        if rule_cap is not None and eff > rule_cap:
            eff = rule_cap
            applied.append(f"rule-cap:{eff}")
        if rule_raise is not None and eff < rule_raise:
            eff = rule_raise
            applied.append(f"rule-raise:{eff}")

    if eff == 4 and _in_quiet_hours(_now_local()):
        demote = _quiet_hours_demote_target()
        eff = demote
        applied.append(f"quiet-hours:{demote}")

    return eff, muted, applied


def rule_presentation_overrides(source: str, title: str) -> tuple[str | None, str | None]:
    """Return optional (presentation, group_key) configured by matching rules."""
    presentation: str | None = None
    group_key: str | None = None
    for rule in cfg.rules:
        try:
            m = rule.get("match") or {}
            if not _rule_matches(m, source, title):
                continue
            a = rule.get("action") or {}
            pres = a.get("presentation")
            if pres in ("default", "quiet-persistent"):
                presentation = pres
            if a.get("group_key"):
                group_key = str(a["group_key"])[:120]
            elif a.get("group_key_prefix") and m.get("title_prefix"):
                suffix = title.removeprefix(str(m["title_prefix"]))
                slug = re.sub(r"[^a-z0-9]+", "_", suffix.lower()).strip("_") or "item"
                group_key = (str(a["group_key_prefix"]) + slug)[:120]
        except (AttributeError, TypeError, ValueError):
            continue
    return presentation, group_key


def is_duplicate(source: str, dedupe_key: str, severity: int = 1,
                 conn: sqlite3.Connection | None = None) -> bool:
    """True when an equal-or-louder, unsuppressed alert with the same key was
    admitted inside the dedupe window.

    Severity matters: a tier-3 "disk filling" followed by a tier-5 "disk full"
    under the same title is an escalation, not a repeat, and must get through.
    Admission passes its own IMMEDIATE transaction, so the lookup and the
    insert are atomic and two simultaneous repeats cannot both be delivered.
    This is operator noise policy; producer retries are matched by request_id.
    """
    sql = ("SELECT 1 FROM alerts WHERE source=? AND dedupe_key=? AND suppressed=0 "
           "AND sev_effective >= ? AND ts > datetime('now', ?) LIMIT 1")
    args = (source, dedupe_key, severity, f"-{cfg.dedupe_window_min} minutes")
    if conn is not None:
        return conn.execute(sql, args).fetchone() is not None
    with _db() as c:
        return c.execute(sql, args).fetchone() is not None


# ---------------------------------------------------------------- fan-out

# ntfy is normally local or on a low-latency link; short timeouts keep the
# worst case (ntfy down) inside the senders' 15 s request timeout.
NTFY_TIMEOUT_S = 5
NTFY_ATTEMPTS = 2
RETRY_PAUSE_S = 1.0
_CONTROL_CHARS = re.compile(r"[\r\n\t\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")


def header_safe_title(title: str) -> str:
    """Collapse control characters so the title fits a single HTTP header.

    A title with an embedded newline (a shell variable with a trailing "\\n",
    or a two-line title) made the RFC 2047 encoder fold the header, HTTPX
    rejected it, and the alert reached neither phone nor PC. The stored title
    is untouched; only the header copy is flattened.
    """
    return _CONTROL_CHARS.sub(" ", title).strip() or "(untitled)"


def _parse_json_list(raw: str | None) -> list[dict[str, Any]]:
    return json.loads(raw) if raw else []


def _full_body(body: str, items: list[dict[str, Any]]) -> str:
    if not items:
        return body
    lines = [
        f"{i}. {it['text']}" + (f" ({it['meta']})" if it.get("meta") else "")
        for i, it in enumerate(items, 1)
    ]
    return (body.rstrip() + "\n" if body and body.strip() else "") + "\n".join(lines)


def _ntfy_quote(val: str) -> str:
    clean = _CONTROL_CHARS.sub(" ", val).strip()
    return f'"{clean.replace(chr(34), "")}"' if any(c in clean for c in ',;"') else clean


def _ntfy_action_entry(act: dict[str, Any]) -> str:
    label = _ntfy_quote(str(act["label"]))
    target = _ntfy_quote(str(act["url"]))
    method = str(act.get("method") or "POST").upper()
    if method == "OPEN":
        return f"view, {label}, {target}"
    return f"http, {label}, {target}, method={method}, clear=true"


def publish_ntfy(alert_id: str, sev: int, title: str, body: str, click: str | None, ack: bool,
                 presentation: str = "default", action_label: str = "Open",
                 group_key: str | None = None, extra_tags: list[str] | None = None,
                 priority: int | None = None, items: list[dict[str, Any]] | None = None,
                 actions: list[dict[str, Any]] | None = None) -> bool:
    tags = [f"kx-{alert_id}"] + list(extra_tags or [])
    if items or actions:
        tags.append("kx-rich")
    if ack:
        tags.append("ack")
    if presentation == "quiet-persistent":
        tags.append("kx-quiet-persistent")
    tags.append("action-label-" + quote(action_label, safe=""))
    if group_key:
        tags.append("group-key-" + quote(group_key, safe=""))
    headers = {
        # HTTPX requires header values to be ASCII. ntfy explicitly supports
        # RFC 2047 encoded headers, which preserves the original Unicode title.
        "Title": Header(header_safe_title(title), "utf-8", maxlinelen=0).encode(),
        # Keep the phone quiet too; the presentation tag restores T3 in the PC renderer.
        "Priority": str(priority) if priority else ("2" if presentation == "quiet-persistent" else str(sev)),
        "Tags": ",".join(tags),
    }
    if click:
        headers["Click"] = click
    ack_action: str | None = None
    if ack and cfg.public_ack_base:
        # One-tap STOP: a scoped, expiring, per-alert ack token when a usable
        # server secret is configured; otherwise the legacy renderer key.
        tok = _mint(alert_id, ap.PURPOSE_ACK, ap.DEFAULT_ACK_TTL_SECONDS) if _token_secret() else None
        if tok:
            ack_action = (
                f"http, {'STOP ALARM' if sev == 5 else 'Dismiss'}, "
                f"{cfg.public_ack_base}/v1/ack/{alert_id}?action_token={tok}, method=POST, clear=true"
            )
        elif cfg.ack_key and not _token_secret():
            ack_action = (
                f"http, {'STOP ALARM' if sev == 5 else 'Dismiss'}, {cfg.public_ack_base}/v1/ack/{alert_id}, "
                f"method=POST, headers.Authorization=Bearer {cfg.ack_key}, clear=true"
            )
    custom_entries: list[str] = []
    if sev < 5 and (items or actions):
        if items and len(items) == 1 and items[0].get("action"):
            custom_entries.append(_ntfy_action_entry(items[0]["action"]))
        for act in actions or []:
            custom_entries.append(_ntfy_action_entry(act))
        if click and (items or actions) and not any(a.get("url") == click for a in (actions or [])):
            custom_entries.append(f"view, {_ntfy_quote(action_label)}, {_ntfy_quote(click)}")
    if custom_entries:
        cap = 3 - (1 if ack_action else 0)
        combined = custom_entries[:cap] + ([ack_action] if ack_action else [])
        headers["Actions"] = "; ".join(combined)
    elif ack_action:
        headers["Actions"] = ack_action
    if cfg.ntfy_token:
        headers["Authorization"] = f"Bearer {cfg.ntfy_token}"
    url = f"{cfg.ntfy_url}/{cfg.ntfy_topic}"
    text_payload = _full_body(body, items or [])
    for attempt in range(1, NTFY_ATTEMPTS + 1):
        if attempt > 1:
            # ntfy restarts (systemd, apt) take about a second; back-to-back
            # attempts both landed inside the gap and both failed.
            time.sleep(RETRY_PAUSE_S)
        try:
            r = httpx.post(url, content=text_payload.encode("utf-8"), headers=headers, timeout=NTFY_TIMEOUT_S)
            if r.status_code == 200:
                return True
            log.error("ntfy publish %s attempt %d: HTTP %s %s", alert_id, attempt, r.status_code, r.text[:200])
        except (httpx.HTTPError, UnicodeError) as e:
            log.error("ntfy publish %s attempt %d: %s", alert_id, attempt, e)
    log.error("ntfy publish %s FAILED after %d attempts (sev=%d title=%r)", alert_id, NTFY_ATTEMPTS, sev, title)
    return False


# Transport errors raised before the request left this host: the bridge never
# saw it, so a retry cannot double-dial. Anything later (read timeout, dropped
# connection) may have reached the carrier and is reported as unknown.
_NOT_SENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout,
                    httpx.UnsupportedProtocol, httpx.LocalProtocolError)


def _place_twilio_call(alert_id: str, source: str, title: str, body: str) -> bool | None:
    """Place an emergency Tier-5 voice call directly via the Twilio Voice REST API."""
    if not (cfg.twilio_account_sid and cfg.twilio_auth_token and cfg.twilio_from_number and cfg.call_to_number):
        log.error("twilio call %s not sent: missing account_sid, auth_token, from_number, or to_number", alert_id)
        return False
    clean_title = _CONTROL_CHARS.sub(" ", title).strip() or "Urgent alert"
    clean_body = _CONTROL_CHARS.sub(" ", body).strip()[:500]
    spoken = f"Urgent Klaxon alert from {source}. {clean_title}."
    if clean_body:
        spoken += f" {clean_body}"
    voice_attr = html.escape(cfg.twilio_voice, quote=True)
    twiml = (
        "<Response>"
        '<Pause length="1"/>'
        f'<Say voice="{voice_attr}">{html.escape(spoken, quote=True)}</Say>'
        '<Pause length="1"/>'
        f'<Say voice="{voice_attr}">Repeating: {html.escape(clean_title, quote=True)}.</Say>'
        "</Response>"
    )
    url = f"{cfg.twilio_api_base}/2010-04-01/Accounts/{quote(cfg.twilio_account_sid, safe='')}/Calls.json"
    try:
        r = httpx.post(
            url,
            data={"To": cfg.call_to_number, "From": cfg.twilio_from_number, "Twiml": twiml},
            auth=(cfg.twilio_account_sid, cfg.twilio_auth_token),
            headers={"Idempotency-Key": f"klaxon-call-{alert_id}"},
            timeout=20,
        )
    except _NOT_SENT_ERRORS as e:
        log.error("twilio call %s not sent: %s", alert_id, e)
        return False
    except httpx.HTTPError as e:
        log.error("twilio call %s outcome UNKNOWN (request may have reached Twilio): %s", alert_id, e)
        return None
    if r.status_code in (408, 425, 429) or r.status_code in (400, 401, 403, 404, 405, 413, 415, 422):
        log.error("twilio call %s refused before processing: HTTP %s %s", alert_id, r.status_code, r.text[:300])
        return False
    if r.status_code not in (200, 201):
        log.error("twilio call %s: HTTP %s, outcome UNKNOWN: %s", alert_id, r.status_code, r.text[:300])
        return None
    try:
        data = r.json()
    except ValueError:
        data = None
    if isinstance(data, dict) and data.get("sid") and data.get("status") not in ("failed", "canceled"):
        return True
    log.error("twilio call %s: %s without valid call sid, outcome UNKNOWN: %s", alert_id, r.status_code, r.text[:300])
    return None


def _format_call_greeting(source: str, title: str) -> str:
    try:
        return cfg.call_greeting.format(recipient=cfg.call_recipient, title=title, source=source)
    except (KeyError, ValueError, IndexError):
        return f"Urgent Klaxon alert: {title}."


def _place_webhook_call(alert_id: str, source: str, title: str, body: str) -> bool | None:
    """Place an emergency Tier-5 voice call via a configured JSON webhook endpoint."""
    if not (cfg.call_url and cfg.call_key and cfg.call_to_number):
        return False
    payload = {
        "to_number": cfg.call_to_number,
        "recipient": cfg.call_recipient,
        "purpose": "urgent Klaxon alert",
        "greeting": _format_call_greeting(source, title),
        "authority_boundary": (
            "Deliver this alert and answer questions about it from the context pack only. "
            "Take no actions, make no commitments, and share nothing beyond this alert. "
            "If asked for anything else, say it will be handled outside this call."
        ),
        "context_pack": {
            "alert_id": alert_id,
            "severity": 5,
            "source": source,
            "title": title,
            "body": body or "(no further detail)",
            "note": "This is a Klaxon tier-5 alert. The desktop popup and phone push carry the same content.",
        },
    }
    try:
        r = httpx.post(
            cfg.call_url,
            json=payload,
            headers={"Authorization": f"Bearer {cfg.call_key}",
                     "Idempotency-Key": f"klaxon-call-{alert_id}"},
            timeout=20,
        )
    except _NOT_SENT_ERRORS as e:
        log.error("call webhook %s not sent: %s", alert_id, e)
        return False
    except httpx.HTTPError as e:
        log.error("call webhook %s outcome UNKNOWN (request may have reached the bridge): %s", alert_id, e)
        return None
    if r.status_code in (408, 425, 429) or r.status_code in (400, 401, 403, 404, 405, 413, 415, 422):
        log.error("call webhook %s refused before processing: HTTP %s %s",
                  alert_id, r.status_code, r.text[:300])
        return False  # NOT_SENT: provably not accepted, safe to retry
    if r.status_code != 200:
        log.error("call webhook %s: HTTP %s, outcome UNKNOWN (may follow a placed call): %s",
                  alert_id, r.status_code, r.text[:300])
        return None
    try:
        resp_body = r.json()
        accepted = resp_body.get("ok") if isinstance(resp_body, dict) else None
    except ValueError:
        accepted = None
    if accepted is True:
        return True
    log.error("call webhook %s: 200 without ok=true, outcome UNKNOWN: %s", alert_id, r.text[:300])
    return None


def place_call(alert_id: str, source: str, title: str, body: str) -> bool | None:
    """Tier-5 leg: place an outbound voice call (Twilio or webhook) and read the alert.

    Returns True when the provider accepted the call, False only when it
    provably did not (not-sent transport errors, or a refusal before
    processing: 408/425/429 and 400/401/403/404/405/413/415/422), and None
    when the outcome is unknown (any 5xx, 409, other status, or a 200
    without a confirmed acceptance payload). The outbox never redials on None.
    """
    if not cfg.call_enabled:
        return False
    if getattr(cfg, "call_provider", "webhook") == "twilio":
        return _place_twilio_call(alert_id, source, title, body)
    return _place_webhook_call(alert_id, source, title, body)


def reconcile_call(alert_id: str) -> bool | None:
    """Was an ambiguous call actually placed? True / False / None (unknown).

    Hook for the call adapter's status lookup by ``Idempotency-Key``. The
    current bridge exposes none, so every ambiguous call stays ambiguous: it is
    never redialed, its tier-5 escalation fires at once, and /v1/health counts
    it under ``ambiguous_calls`` until the alert is acknowledged.
    """
    return None


# Cached {guild_id, channel_id} for the configured webhook, fetched lazily so a
# Discord outage at boot cannot leave the broker permanently link-less.
_discord_ids: dict | None = None


def _discord_ids_lookup():
    """GET the webhook object once for its guild/channel ids. None if unavailable."""
    global _discord_ids
    if _discord_ids is not None:
        return _discord_ids or None
    if not cfg.discord_webhook:
        return None
    try:
        r = httpx.get(cfg.discord_webhook, timeout=10)
        d = r.json() if r.status_code == 200 else {}
        guild, chan = d.get("guild_id"), d.get("channel_id")
        _discord_ids = {"guild": guild, "channel": chan} if guild and chan else {}
    except (httpx.HTTPError, ValueError) as e:
        log.warning("discord webhook id lookup failed: %s", e)
        _discord_ids = {}
    return _discord_ids or None


def publish_discord(title: str, body: str, tier: int):
    """Post the FULL alert to Discord - the durable log for every tier.

    Returns the message permalink on success ("" if the link could not be
    built), None when no webhook is configured, and False when the webhook is
    configured but the post failed. The audit row distinguishes "skipped"
    from "FAILED" so a broken webhook is visible rather than looking like a
    deliberate opt-out.
    """
    if not cfg.discord_webhook:
        return None
    marks = {5: "🔴", 4: "🟠", 3: "🟡",
             2: "🔵", 1: "⚪"}
    content = "%s **[T%d] %s**" % (marks.get(tier, ""), tier, title)
    if body:
        content += "\n" + body
    for attempt in (1, 2):
        try:
            r = httpx.post(cfg.discord_webhook, params={"wait": "true"},
                           json={"content": content[:1900]}, timeout=10)
            if r.status_code in (200, 204):
                msg_id = (r.json() or {}).get("id") if r.status_code == 200 else None
                ids = _discord_ids_lookup()
                if msg_id and ids:
                    return "https://discord.com/channels/%s/%s/%s" % (
                        ids["guild"], ids["channel"], msg_id)
                return ""
            log.error("discord publish attempt %d: HTTP %s %s", attempt, r.status_code, r.text[:200])
            # Only a fast transient rejection (rate limit / 5xx) is worth one
            # more try; a timeout already cost 10 s and Discord is secondary.
            if attempt == 1 and (r.status_code == 429 or r.status_code >= 500):
                time.sleep(RETRY_PAUSE_S)
                continue
            return False
        except (httpx.HTTPError, ValueError) as e:
            log.error("discord publish attempt %d failed: %s", attempt, e)
            return False
    return False


# ---------------------------------------------------------------- delivery legs

ESCALATION_TAG = "kx-escalated"
ESCALATION_PREFIX = "UNACKNOWLEDGED: "
LEG_ORDER = ("discord", "ntfy", "call", "escalation")   # order of tokens in `delivered`
ORDINARY_LEGS = ("ntfy", "call", "discord")              # processing order: interrupts first
ACK_CANCELS = ("ntfy", "call", "escalation")             # Discord is the log; an ack does not cancel it
RETRY_BASE_S = 5.0


def _backoff(attempts: int, cap: float) -> float:
    """5 s, 10 s, 20 s ... capped: a blip clears fast, a dead backend is not hammered."""
    return min(float(cap), RETRY_BASE_S * 2 ** max(0, attempts - 1))


def _alert_row(alert_id: str) -> sqlite3.Row | None:
    with _db() as conn:
        return conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()


def _open_row(alert_id: str) -> tuple[sqlite3.Row | None, str]:
    row = _alert_row(alert_id)
    if row is None:
        return None, "alert record missing"
    if row["acked_at"]:
        return None, "acknowledged"
    return row, ""


def _deliver_discord(alert_id: str, leg: sqlite3.Row) -> tuple[ob.Outcome, str]:
    row = _alert_row(alert_id)
    if row is None:
        return ob.Outcome.CANCELLED, "alert record missing"
    items = _parse_json_list(row["items_json"]) if "items_json" in row.keys() else []
    link = publish_discord(row["title"], _full_body(row["body"] or "", items), row["sev_effective"])
    if link is None:
        return ob.Outcome.SKIPPED, "no webhook configured"
    if link is False:
        return ob.Outcome.RETRY, "discord post failed"
    return ob.Outcome.SENT, link


def _deliver_ntfy(alert_id: str, leg: sqlite3.Row) -> tuple[ob.Outcome, str]:
    row, why = _open_row(alert_id)
    if row is None:
        return ob.Outcome.CANCELLED, why
    if not getattr(cfg, "ntfy_enabled", True) or not cfg.ntfy_url:
        return ob.Outcome.SKIPPED, "ntfy disabled"
    extra: dict[str, Any] = {}
    items = _parse_json_list(row["items_json"]) if "items_json" in row.keys() else []
    actions = _parse_json_list(row["actions_json"]) if "actions_json" in row.keys() else []
    if items:
        extra["items"] = items
    if actions:
        extra["actions"] = actions
    ok = publish_ntfy(row["id"], row["sev_effective"], row["title"], row["body"] or "",
                      row["click_url"], bool(row["ack_required"]), row["presentation"] or "default",
                      row["action_label"] or "Open", row["group_key"], **extra)
    return (ob.Outcome.SENT, "") if ok else (ob.Outcome.RETRY, "ntfy publish failed")


def _deliver_call(alert_id: str, leg: sqlite3.Row) -> tuple[ob.Outcome, str]:
    row, why = _open_row(alert_id)
    if row is None:
        return ob.Outcome.CANCELLED, why
    if not cfg.call_enabled:
        return ob.Outcome.CANCELLED, "calls disabled"
    result = place_call(row["id"], row["source"], row["title"], row["body"] or "")
    if result is None:
        return ob.Outcome.AMBIGUOUS, "call outcome unknown; not redialed"
    return (ob.Outcome.SENT, "") if result else (ob.Outcome.NOT_SENT, "call not placed")


def _deliver_escalation(alert_id: str, leg: sqlite3.Row) -> tuple[ob.Outcome, str]:
    """Re-publish an unacknowledged tier 5 to the phone's audible channel.

    Keeps the original kx-<id> tag (the desktop renderer dedupes on it), adds
    ``kx-escalated`` and prefixes the title, at ``escalation.priority``.
    """
    row, why = _open_row(alert_id)
    if row is None:
        return ob.Outcome.CANCELLED, why
    if not cfg.escalation_enabled:
        return ob.Outcome.CANCELLED, "escalation disabled"
    if not getattr(cfg, "ntfy_enabled", True) or not cfg.ntfy_url:
        return ob.Outcome.SKIPPED, "ntfy disabled"
    ok = publish_ntfy(row["id"], 5, ESCALATION_PREFIX + row["title"], row["body"] or "",
                      row["click_url"], True, "default", row["action_label"] or "Open",
                      row["group_key"], extra_tags=[ESCALATION_TAG], priority=cfg.escalation_priority)
    (log.warning if ok else log.error)("escalation %s tier-5 unacked title=%r ntfy p%d=%s", alert_id,
                                       row["title"], cfg.escalation_priority, "ok" if ok else "FAILED")
    return (ob.Outcome.SENT, "") if ok else (ob.Outcome.RETRY, "escalation publish failed")


def _policy(leg: str) -> ob.Policy:
    if leg == "escalation":
        return ob.Policy(_deliver_escalation, cfg.escalation_max_attempts,
                         lambda n: _backoff(n, cfg.escalation_retry_s))
    handler = {"discord": _deliver_discord, "ntfy": _deliver_ntfy, "call": _deliver_call}[leg]
    attempts = cfg.redelivery_max_attempts if cfg.redelivery_enabled else 1
    return ob.Policy(handler, attempts, lambda n: _backoff(n, cfg.redelivery_spacing_s),
                     ambiguous_on_crash=(leg == "call"), strict_retry=(leg == "call"))


def _plan_legs(eff: int, ack: bool) -> list[ob.Leg]:
    now = outbox.clock()
    window = now + cfg.redelivery_window_min * 60
    legs = [ob.Leg("discord", now, window)]
    if eff >= 2:
        legs.append(ob.Leg("ntfy", now, window, critical=eff == 5))
    if eff == 5 and cfg.call_enabled:
        legs.append(ob.Leg("call", now, window, critical=True))
    if eff == 5 and ack and cfg.escalation_enabled:
        legs.append(ob.Leg("escalation", now + cfg.escalation_after_min * 60,
                           now + cfg.escalation_deadline_min * 60, critical=True))
    return legs


def _leg_token(leg: str, state: str, attempts: int) -> str | None:
    """The legacy `delivered` spelling of one leg's state."""
    name = "escalated" if leg == "escalation" else leg
    if state == ob.SENT:
        return name
    if state in (ob.RETRY, ob.FAILED, ob.EXPIRED):
        return f"{name}-FAILED"
    if state == ob.AMBIGUOUS:
        return f"{name}-UNCONFIRMED"
    if leg == "escalation":
        return None  # a scheduled or cancelled escalation is not a delivery
    if state == ob.SKIPPED:
        return f"{name}-skipped"
    if state == ob.CANCELLED:
        return f"{name}-cancelled" if attempts else None
    return f"{name}-pending"


def _summarize(rows) -> tuple[list[str], int]:
    by_leg = {r["leg"]: r for r in rows}
    tokens: list[str] = []
    retries, redelivered = 0, False
    for leg in LEG_ORDER:
        r = by_leg.get(leg)
        if r is None:
            continue
        token = _leg_token(leg, r["state"], r["attempts"])
        if token:
            tokens.append(token)
        if leg != "escalation":
            retries += max(0, r["attempts"] - 1)
            redelivered |= r["state"] == ob.SENT and r["attempts"] > 1
    if redelivered and not any(t.endswith(("-FAILED", "-UNCONFIRMED")) for t in tokens):
        tokens.append("redelivered")
    return tokens, retries


def _on_leg_change(conn: sqlite3.Connection, alert_id: str, leg: str, state: str) -> None:
    """Keep alerts.delivered in step, and fire the escalation early when the call fails."""
    tokens, retries = _summarize(outbox.legs(alert_id, conn))
    conn.execute(
        "UPDATE alerts SET delivered=?, last_retry_ts=CASE WHEN ? > retry_count THEN datetime('now')"
        " ELSE last_retry_ts END, retry_count=? WHERE id=?",
        (",".join(tokens), retries, retries, alert_id),
    )
    if leg == "call" and state in (ob.RETRY, ob.FAILED, ob.EXPIRED, ob.AMBIGUOUS):
        # Nothing is going to ring (or we cannot know): the audible push goes now.
        if outbox.reschedule(conn, alert_id, "escalation", outbox.clock()):
            outbox.kick("escalation")


outbox = ob.Outbox(_connect, on_change=_on_leg_change)


def _before_pass(leg: str) -> None:
    """Config switched off at runtime cancels waiting work; ambiguous calls get reconciled."""
    if leg == "call":
        if not cfg.call_enabled:
            outbox.cancel_all("call", "calls disabled")
        else:
            outbox.resolve_ambiguous("call", reconcile_call)
    elif leg == "escalation" and not cfg.escalation_enabled:
        outbox.cancel_all("escalation", "escalation disabled")


def redeliver_failed() -> list[str]:
    """One pass over the ordinary legs (ntfy, call, Discord): first attempts that
    were never made and due retries. Returns the alert ids whose legs changed.

    The workers run this continuously; it stays callable for tools and tests.
    """
    changed: list[str] = []
    for leg in ORDINARY_LEGS:
        _before_pass(leg)
        changed += outbox.run_due(leg, _policy(leg))
    return list(dict.fromkeys(changed))


def escalate_unacked_t5() -> list[str]:
    """One pass of the tier-5 escalation leg. Independent of ordinary re-delivery."""
    _before_pass("escalation")
    if not cfg.escalation_enabled:
        return []
    return outbox.run_due("escalation", _policy("escalation"))


class _EventHub:
    """In-process SSE fan-out for desktop renderers subscribed to GET /v1/events."""

    def __init__(self, maxlen: int = 256) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._history: collections.deque[dict[str, Any]] = collections.deque(maxlen=maxlen)
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[Optional[dict[str, Any]]]]] = []
        self._stopping = False

    def start(self) -> None:
        with self._lock:
            self._stopping = False

    def stop(self) -> None:
        with self._lock:
            self._stopping = True
            subs = list(self._subscribers)
        for loop, q in subs:
            if not loop.is_closed():
                loop.call_soon_threadsafe(q.put_nowait, None)

    def publish(self, event_type: str, **payload: Any) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            record: dict[str, Any] = {"id": str(self._seq), "seq": self._seq, "event": event_type, **payload}
            self._history.append(record)
            subs = list(self._subscribers)
        for loop, q in subs:
            if not loop.is_closed():
                loop.call_soon_threadsafe(q.put_nowait, record)
        return record

    def subscribe(
        self,
        loop: asyncio.AbstractEventLoop,
        since: Optional[int] = None,
    ) -> tuple[int, list[dict[str, Any]], asyncio.Queue[Optional[dict[str, Any]]]]:
        q: asyncio.Queue[Optional[dict[str, Any]]] = asyncio.Queue()
        with self._lock:
            seq = self._seq
            replay = [
                ev for ev in self._history if since is not None and since >= 0 and int(ev["seq"]) > since
            ]
            if self._stopping:
                q.put_nowait(None)
            else:
                self._subscribers.append((loop, q))
        return seq, replay, q

    def unsubscribe(
        self,
        loop: asyncio.AbstractEventLoop,
        q: asyncio.Queue[Optional[dict[str, Any]]],
    ) -> None:
        with self._lock:
            if (loop, q) in self._subscribers:
                self._subscribers.remove((loop, q))


event_hub = _EventHub()


def _publish_alert_event(
    alert_id: str,
    source: str,
    eff: int,
    title: str,
    body: str,
    click: Optional[str],
    ack: bool,
    presentation: str,
    action_label: str,
    group_key: Optional[str],
    items: list[dict[str, Any]],
    actions: list[dict[str, Any]],
) -> None:
    event_hub.publish(
        "alert",
        alert={
            "id": alert_id,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "source": source,
            "severity_effective": eff,
            "title": title,
            "body": body,
            "click_url": click,
            "ack_required": bool(ack),
            "acked_at": None,
            "presentation": presentation,
            "action_label": action_label,
            "group_key": group_key,
            "items": items,
            "actions": actions,
        },
    )


@asynccontextmanager
async def _lifespan(_: FastAPI):
    event_hub.start()
    outbox.recover(ambiguous_legs={"call"})
    outbox.start(LEG_ORDER, _policy, cfg.outbox_poll_s, _before_pass)
    log.info("outbox workers %s (poll %.1fs); re-delivery %s (window %dm, max %d attempts);"
             " tier-5 escalation %s", ",".join(LEG_ORDER), cfg.outbox_poll_s,
             "on" if cfg.redelivery_enabled else "off (first attempt only)",
             cfg.redelivery_window_min, cfg.redelivery_max_attempts,
             f"after {cfg.escalation_after_min}m" if cfg.escalation_enabled else "off")
    try:
        yield
    finally:
        event_hub.stop()
        outbox.stop()


# ---------------------------------------------------------------- api

app = FastAPI(title="Klaxon", version="1.0", description="Tiered alert broker. See deploy/CONTRACT.md.",
              lifespan=_lifespan)


class AlertActionIn(BaseModel):
    label: str = Field(min_length=1, max_length=32)
    url: str = Field(min_length=1, max_length=2000)
    method: Literal["POST", "GET", "OPEN"] = "POST"
    open_result_url: bool = False
    close_on_success: bool = False

    @model_validator(mode="after")
    def _check_url(self) -> "AlertActionIn":
        schemes = getattr(cfg, "allowed_schemes", None) or normalize_schemes()
        ok = valid_target(self.url, schemes) if self.method == "OPEN" else valid_target(self.url, {"http", "https"})
        if not ok:
            raise ValueError(f"invalid action url for method {self.method}")
        return self


class AlertItemIn(BaseModel):
    id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=600)
    meta: Optional[str] = Field(default=None, max_length=200)
    action: Optional[AlertActionIn] = None


class AlertIn(BaseModel):
    severity: int = Field(ge=1, le=5)
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=4000)
    click_url: Optional[str] = None
    ack_required: Optional[bool] = None
    dedupe_key: Optional[str] = None
    presentation: Literal["default", "quiet-persistent"] = "default"
    action_label: Optional[str] = Field(default=None, max_length=32)
    group_key: Optional[str] = Field(default=None, max_length=120)
    # Producer retry identity: a resend with the same request_id (per source)
    # returns the original receipt instead of creating or suppressing a new alert.
    request_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    items: list[AlertItemIn] = Field(default_factory=list, max_length=20)
    actions: list[AlertActionIn] = Field(default_factory=list, max_length=4)

    @model_validator(mode="after")
    def _check_items(self) -> "AlertIn":
        seen: set[str] = set()
        for idx, item in enumerate(self.items):
            iid = (item.id or str(idx + 1)).strip()
            if not iid or iid in seen:
                raise ValueError(f"duplicate or empty item id: {iid!r}")
            if not item.text.strip():
                raise ValueError("item text must not be blank")
            seen.add(iid)
        return self


def _token_secret() -> str | None:
    """The token secret if it can sign tokens; an unusable one counts as none."""
    secret = getattr(cfg, "token_secret", None)
    return secret if secret and not ap.server_secret_problem(secret) else None


def _token_secret_problem() -> str | None:
    secret = getattr(cfg, "token_secret", None)
    return getattr(cfg, "token_secret_error", None) or (
        ap.server_secret_problem(secret) if secret else None)


def _mint(alert_id: str, purpose: str, ttl_seconds: int) -> str | None:
    """A scoped token, or None. Never raises: admission and delivery must not
    fail because a link could not be signed."""
    secret = _token_secret()
    if not secret:
        return None
    try:
        return ap.create_scoped_token(secret, alert_id, purpose, ttl_seconds=ttl_seconds)
    except ValueError as e:
        log.error("cannot sign %s token for %s: %s", purpose, alert_id, e)
        return None


def _legacy_detail_token(alert_id: str) -> str:
    return hmac.new(cfg.ack_key.encode(), ("detail:" + alert_id).encode(),
                    hashlib.sha256).hexdigest()


def detail_token(alert_id: str) -> str | None:
    """Scoped expiring link token when a usable secret exists; the legacy
    non-expiring HMAC only when no secret is configured at all."""
    if _token_secret():
        return _mint(alert_id, ap.PURPOSE_DETAIL, ap.DEFAULT_DETAIL_TTL_SECONDS)
    if not cfg.ack_key:
        return None
    return _legacy_detail_token(alert_id)


def _detail_token_valid(alert_id: str, token: str) -> bool:
    if not token:
        return False
    secret = _token_secret()
    if secret:
        # Scoped tokens only: old non-expiring links stop working once the
        # secret is on (rotate the renderer key to also kill already-leaked ones).
        return ap.verify_scoped_token(secret, token, alert_id, ap.PURPOSE_DETAIL).valid
    if cfg.ack_key:  # no token secret: the legacy link is the only kind there is
        return hmac.compare_digest(token.encode(), _legacy_detail_token(alert_id).encode())
    return False


def resolved_action(alert_id: str, source: str, title: str, body: str,
                    publisher_url: str | None, label: str | None) -> tuple[str | None, str]:
    if publisher_url and cfg.public_ack_base and publisher_url.startswith(
            cfg.public_ack_base + "/v1/detail/"):
        publisher_url = None  # Re-evaluate a newly configured action route.
    schemes = getattr(cfg, "allowed_schemes", None) or normalize_schemes()
    target, action = action_target(source, title, body, publisher_url, label, cfg.action_routes, schemes)
    if target:
        return target, action
    # A scoped read-only link hosted directly by the broker.
    tok = detail_token(alert_id) if cfg.public_ack_base else None
    if tok:
        return f"{cfg.public_ack_base}/v1/detail/{alert_id}?token={tok}", "View details"
    log.error("no action or signed detail destination configured for %s", alert_id)
    return None, "View details"


def _access_policy() -> ap.AccessPolicy:
    entries = []
    for key, meta in cfg.keys.items():
        entry = {"key": key, "source": meta.get("source", "unknown"),
                 "max_tier": int(meta.get("max_tier", 3))}
        # Pass an explicit (even empty) list through: [] means no permissions.
        if meta.get("roles") is not None:
            entry["roles"] = meta["roles"]
        if meta.get("permissions") is not None:
            entry["permissions"] = meta["permissions"]
        entries.append(entry)
    return ap.AccessPolicy(keys_config=entries,
                           server_secret=_token_secret() or "",
                           allow_legacy_keys=getattr(cfg, "allow_legacy_keys", True),
                           legacy_ack_key=cfg.ack_key,
                           legacy_permissions=ap.HISTORIC_KEY_PERMISSIONS)


def _caller_dict(caller: ap.CallerContext) -> dict:
    return {"source": caller.source, "max_tier": caller.max_tier,
            "permissions": set(caller.permissions), "roles": set(caller.roles),
            "is_scoped_token": caller.is_scoped_token,
            "scoped_alert_id": caller.scoped_alert_id}


def _authenticate(request: Request, permission: str,
                  target_alert_id: str | None = None) -> dict:
    """Role-aware auth, decided entirely by AccessPolicy. Keys with roles or
    permissions get exactly those; keys with neither keep their historic
    publish/read/ack only while broker.yml allow_legacy_keys is true. Scoped
    tokens are always bound to one alert and one purpose."""
    token = ap.extract_bearer_token(request)
    if not token:
        raise HTTPException(401, "missing bearer key")
    policy = _access_policy()
    caller = policy.authenticate_token(token)
    policy.authorize(caller, permission, target_alert_id)
    return _caller_dict(caller)


def _require(permission: str, alert_param: str | None = None):
    def dep(request: Request) -> dict:
        target = request.path_params.get(alert_param) if alert_param else None
        return _authenticate(request, permission, target)
    return dep


def auth(request: Request) -> dict:  # kept for compatibility; publish-level check
    return _authenticate(request, ap.PERM_PUBLISH)


@app.post("/v1/alert")
def post_alert(alert: AlertIn, src: dict = Depends(_require(ap.PERM_PUBLISH))) -> dict[str, Any]:
    """Durable admission, then independent per-channel delivery.

    One IMMEDIATE transaction looks up the producer's request_id, applies
    time-window dedupe, inserts the alert and its delivery legs. Once it
    commits the receipt is ``durable: true`` and the alert cannot be lost;
    channels are delivered by the outbox. If the transaction fails the alert
    is fanned out directly and the receipt says ``durable: false``.
    """
    source = src["source"]
    alert_id = secrets.token_hex(6)
    eff, muted, applied = apply_rules(source, src["max_tier"], alert.severity, alert.title)
    # Final tier policy: a rule may not raise past the source hard cap.
    eff, applied = ap.enforce_tier_hard_cap(source, int(src["max_tier"]), eff, applied)
    rule_pres, rule_group = rule_presentation_overrides(source, alert.title)
    requested_pres = rule_pres if (rule_pres and alert.presentation == "default") else alert.presentation
    presentation = requested_pres if eff == 3 else "default"
    group_key = alert.group_key or (rule_group if presentation == "quiet-persistent" else None)
    if _token_secret():
        # Scoped-token (strict) deployment: mandatory T5/quiet ack, no opt-out.
        policy_result = ap.enforce_admission_policy(
            source, int(src["max_tier"]), alert.severity, eff,
            alert.ack_required, presentation, applied)
        eff, ack, applied = (policy_result.effective_severity,
                             policy_result.ack_required, policy_result.notes)
        if eff != 3 and presentation == "quiet-persistent":
            presentation = "default"
    else:
        ack = alert.ack_required if alert.ack_required is not None else (eff == 5)
        if presentation == "quiet-persistent":
            ack = True
    dedupe_key = alert.dedupe_key or alert.title
    click, action_label = resolved_action(alert_id, source, alert.title, alert.body,
                                         alert.click_url, alert.action_label)
    items = [
        {
            "id": (it.id or str(idx + 1)).strip(),
            "text": it.text.strip(),
            "meta": (it.meta or "").strip() or None,
            "action": it.action.model_dump() if it.action else None,
            "completed": False,
            "result_url": None,
        }
        for idx, it in enumerate(alert.items)
    ]
    actions = [act.model_dump() for act in alert.actions]
    items_json = json.dumps(items, ensure_ascii=False) if items else None
    actions_json = json.dumps(actions, ensure_ascii=False) if actions else None

    started = time.monotonic()
    try:
        with _tx() as conn:
            if alert.request_id is not None:
                prior = conn.execute("SELECT id FROM alerts WHERE source=? AND request_id=?",
                                     (source, alert.request_id)).fetchone()
                if prior is not None:
                    return _replayed_receipt(prior["id"], alert.request_id, source)
            try:
                duplicate = (not muted) and is_duplicate(source, dedupe_key, eff, conn=conn)
            except sqlite3.Error:
                # If the dedupe lookup itself fails, deliver rather than guess.
                log.exception("dedupe lookup failed for %s; delivering", alert_id)
                duplicate = False
            suppressed = muted or duplicate
            if muted:
                applied.append("suppressed:mute")
            elif suppressed:
                applied.append(f"suppressed:dedupe-{cfg.dedupe_window_min}m")
            # Save before notification: a fast Open/Dismiss must find the record.
            conn.execute(
                "INSERT INTO alerts (id, ts, source, sev_declared, sev_effective, title, body, click_url,"
                " ack_required, suppressed, rules_applied, delivered, dedupe_key,"
                " presentation, action_label, group_key, request_id, items_json, actions_json)"
                " VALUES (?, datetime('now'), ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)",
                (alert_id, source, alert.severity, eff, alert.title, alert.body, click,
                 int(ack), int(suppressed), ",".join(applied), dedupe_key,
                 presentation, action_label, group_key, alert.request_id, items_json, actions_json),
            )
            legs = [] if suppressed else _plan_legs(eff, ack)
            outbox.enqueue(conn, alert_id, legs)
    except sqlite3.IntegrityError:
        # Same request_id committed by another process between our lookup and
        # insert (IMMEDIATE makes this unreachable within one DB, kept as a guard).
        with _db() as conn:
            prior = conn.execute("SELECT id FROM alerts WHERE source=? AND request_id=?",
                                 (source, alert.request_id)).fetchone()
        if prior is None:
            raise
        return _replayed_receipt(prior["id"], alert.request_id, source)
    except ValueError as e:
        raise HTTPException(422, str(e))
    except sqlite3.Error:
        # Disk full / locked / read-only. Nothing was saved: never claim it was.
        log.exception("admission FAILED for %s (sev=%d title=%r); delivering without a record",
                      alert_id, eff, alert.title)
        return _degraded_fanout(alert_id, source, alert, eff, ack, applied, muted,
                                presentation, click, action_label, group_key)
    admitted_ms = (time.monotonic() - started) * 1000

    if not suppressed and eff >= 2:
        _publish_alert_event(
            alert_id, source, eff, alert.title, alert.body, click, ack,
            presentation, action_label, group_key, items, actions,
        )
    if legs:
        _first_attempts(alert_id, [leg.name for leg in legs if leg.name != "escalation"], eff)
    receipt = _receipt(alert_id, replayed=False)
    failed = [leg for leg in receipt["delivered"] if leg.endswith(("-FAILED", "-UNCONFIRMED"))]
    if suppressed:
        log.warning("alert %s SUPPRESSED src=%s sev=%d->%d title=%r applied=%s",
                    alert_id, source, alert.severity, eff, alert.title, applied)
    elif failed:
        log.error("alert %s PARTIAL src=%s sev=%d->%d title=%r delivered=%s failed=%s applied=%s",
                  alert_id, source, alert.severity, eff, alert.title, receipt["delivered"], failed, applied)
    else:
        log.info("alert %s src=%s sev=%d->%d title=%r delivered=%s applied=%s admitted_ms=%.1f",
                 alert_id, source, alert.severity, eff, alert.title, receipt["delivered"], applied,
                 admitted_ms)
    return receipt


def _first_attempts(alert_id: str, legs: list[str], eff: int) -> None:
    """Hand the new legs to their workers, or run them here if no workers are up.

    With workers, the response waits at most ``admission.response_wait_seconds``
    for ntfy/call (Discord only for tier 1, where it is the only channel); the
    receipt is already durable, so a stalled channel shows as ``-pending``.
    """
    if outbox.running:
        for leg in legs:
            outbox.kick(leg)
        waited = [leg for leg in legs if leg != "discord"] or legs
        outbox.wait_attempted(alert_id, waited, cfg.response_wait_s)
        return
    for leg in ORDINARY_LEGS:  # interrupts before the log
        if leg in legs:
            outbox.process(alert_id, leg, _policy(leg))


def _receipt(alert_id: str, replayed: bool) -> dict[str, Any]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        legs = outbox.legs(alert_id, conn)
    tokens, _ = _summarize(legs)
    items = _parse_json_list(row["items_json"]) if "items_json" in row.keys() else []
    actions = _parse_json_list(row["actions_json"]) if "actions_json" in row.keys() else []
    return {"id": row["id"], "durable": True, "replayed": replayed, "request_id": row["request_id"],
            "severity_effective": row["sev_effective"], "delivered": tokens,
            "legs": {r["leg"]: {"state": r["state"], "attempts": r["attempts"]} for r in legs},
            "suppressed": bool(row["suppressed"]),
            "rules_applied": [r for r in (row["rules_applied"] or "").split(",") if r],
            "presentation": row["presentation"], "click_url": row["click_url"],
            "action_label": row["action_label"], "group_key": row["group_key"],
            "items": items, "actions": actions}


def _replayed_receipt(alert_id: str, request_id: str, source: str) -> dict[str, Any]:
    """A producer retry (lost response): the original receipt, nothing re-sent."""
    log.info("alert %s request_id=%r from %s replayed; original receipt returned",
             alert_id, request_id, source)
    return _receipt(alert_id, replayed=True)


def _degraded_fanout(alert_id: str, source: str, alert: AlertIn, eff: int, ack: bool,
                     applied: list[str], muted: bool, presentation: str, click: str | None,
                     action_label: str, group_key: str | None) -> dict[str, Any]:
    """The DB is unusable: deliver directly, once, and say the receipt is not durable.

    No record means no retry, no escalation and no dedupe; the response and the
    log are the only trace. Interrupting channels go first, the log last.

    The phone call is never placed here. Without the database the broker cannot
    tell whether this is a producer retry of an alert that already rang (the
    request_id and dedupe lookups are what failed), and a fresh alert id gives
    the bridge a fresh idempotency key. A tier 5 instead goes to the phone at
    the escalation priority (the audible channel), and the receipt says
    ``call_withheld``.
    """
    items = [
        {
            "id": (it.id or str(idx + 1)).strip(),
            "text": it.text.strip(),
            "meta": (it.meta or "").strip() or None,
            "action": it.action.model_dump() if it.action else None,
            "completed": False,
            "result_url": None,
        }
        for idx, it in enumerate(alert.items)
    ]
    actions = [act.model_dump() for act in alert.actions]
    call_withheld = eff == 5 and cfg.call_enabled and not muted
    if muted:
        applied.append("suppressed:mute")
        tokens = ["db-FAILED"]
    else:
        results: dict[str, str] = {}
        if eff >= 2:
            _publish_alert_event(
                alert_id, source, eff, alert.title, alert.body, click, ack,
                presentation, action_label, group_key, items, actions,
            )
            if not getattr(cfg, "ntfy_enabled", True) or not cfg.ntfy_url:
                results["ntfy"] = "ntfy-skipped"
            else:
                priority = cfg.escalation_priority if eff == 5 else None
                extra: dict[str, Any] = {"priority": priority}
                if items:
                    extra["items"] = items
                if actions:
                    extra["actions"] = actions
                results["ntfy"] = "ntfy" if publish_ntfy(alert_id, eff, alert.title, alert.body, click, ack,
                                                         presentation, action_label, group_key,
                                                         **extra) else "ntfy-FAILED"
        if call_withheld:
            log.error("alert %s: call WITHHELD (database unavailable, cannot rule out a duplicate);"
                      " sent to the audible channel instead", alert_id)
            results["call"] = "call-WITHHELD"
        link = publish_discord(alert.title, _full_body(alert.body, items), eff)
        results["discord"] = ("discord-skipped" if link is None else
                              "discord-FAILED" if link is False else "discord")
        tokens = ["db-FAILED"] + [results[leg] for leg in LEG_ORDER if leg in results]
    log.error("alert %s NOT DURABLE src=%s sev=%d->%d title=%r delivered=%s",
              alert_id, source, alert.severity, eff, alert.title, tokens)
    receipt = {"id": alert_id, "durable": False, "replayed": False, "request_id": alert.request_id,
               "severity_effective": eff, "delivered": tokens, "legs": {},
               "suppressed": muted, "rules_applied": applied, "presentation": presentation,
               "click_url": click, "action_label": action_label, "group_key": group_key,
               "items": items,
               "actions": actions, "call_withheld": call_withheld}
    if call_withheld:
        receipt["note"] = ("database unavailable: the phone call was withheld (it could duplicate an"
                           " earlier call); the push went to the audible channel")
    return receipt


@app.post("/v1/ack/{alert_id}")
def ack_alert(alert_id: str, src: dict = Depends(_require(ap.PERM_ACK, "alert_id"))) -> dict[str, Any]:
    """Acknowledge, and in the same transaction cancel pending pushes, calls and escalation."""
    with _tx() as conn:
        cur = conn.execute(
            "UPDATE alerts SET acked_at=datetime('now') WHERE id=? AND acked_at IS NULL", (alert_id,)
        )
        if cur.rowcount == 0:
            exists = conn.execute("SELECT 1 FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if not exists:
                raise HTTPException(404, "unknown alert id")
        cancelled = outbox.cancel(conn, alert_id, ACK_CANCELS, "acknowledged")
    event_hub.publish("ack", alert_id=alert_id)
    log.info("ack %s by %s%s", alert_id, src["source"],
             f"; cancelled {','.join(cancelled)}" if cancelled else "")
    return {"id": alert_id, "acked": True}


@app.get("/v1/alerts")
def list_alerts(state: str = "open", limit: int = 50, cursor: str | None = None,
                src: dict = Depends(_require(ap.PERM_READ))) -> dict[str, Any]:
    where = {"open": "acked_at IS NULL AND suppressed=0",
             "pending": "acked_at IS NULL AND suppressed=0 AND (sev_effective>=4 OR presentation='quiet-persistent')",
             "acked": "acked_at IS NOT NULL", "all": "1=1"}.get(state)
    if where is None:
        raise HTTPException(422, "state must be open|pending|acked|all")
    args: list = []
    if cursor:
        ts, sep, last_id = cursor.partition("|")
        if not sep:
            raise HTTPException(422, "invalid cursor")
        where += " AND (ts < ? OR (ts = ? AND id < ?))"
        args.extend([ts, ts, last_id])
    page_size = max(1, min(limit, 500))
    with _db() as conn:
        rows = conn.execute(
            f"SELECT id, ts, source, sev_effective AS severity_effective,"
            f" title, body, click_url, ack_required, acked_at, presentation, action_label, group_key,"
            f" items_json, actions_json"
            f" FROM alerts WHERE {where} ORDER BY ts DESC, id DESC LIMIT ?", (*args, page_size + 1)
        ).fetchall()
    more = len(rows) > page_size
    rows = rows[:page_size]
    alerts = []
    for r in rows:
        entry = dict(r)
        entry["items"] = _parse_json_list(entry.pop("items_json", None))
        entry["actions"] = _parse_json_list(entry.pop("actions_json", None))
        alerts.append(entry)
    return {"alerts": alerts,
            "next_cursor": f"{rows[-1]['ts']}|{rows[-1]['id']}" if more else None}


@app.get("/v1/alerts/{alert_id}")
def get_alert(alert_id: str, src: dict = Depends(_require(ap.PERM_READ, "alert_id"))) -> dict:
    with _db() as conn:
        row = conn.execute("SELECT *, sev_effective AS severity_effective FROM alerts WHERE id=?",
                           (alert_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "unknown alert id")
    result = dict(row)
    result["items"] = _parse_json_list(result.pop("items_json", None))
    result["actions"] = _parse_json_list(result.pop("actions_json", None))
    result["click_url"], result["action_label"] = resolved_action(
        alert_id, row["source"], row["title"], row["body"] or "", row["click_url"], row["action_label"])
    return result


class ItemCompleteIn(BaseModel):
    completed: bool = True
    result_url: Optional[str] = Field(default=None, max_length=2000)


@app.post("/v1/alerts/{alert_id}/items/{item_id}")
def complete_alert_item(
    alert_id: str,
    item_id: str,
    update: ItemCompleteIn,
    src: dict = Depends(_require(ap.PERM_ACK, "alert_id")),
) -> dict[str, Any]:
    clean_url = update.result_url if valid_target(update.result_url, {"http", "https"}) else None
    with _tx() as conn:
        row = conn.execute("SELECT items_json FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "unknown alert id")
        items = _parse_json_list(row["items_json"])
        matched = next((it for it in items if str(it.get("id")) == item_id), None)
        if matched is None:
            raise HTTPException(404, "unknown item id")
        matched["completed"] = bool(update.completed)
        if clean_url is not None or not update.completed:
            matched["result_url"] = clean_url
        conn.execute(
            "UPDATE alerts SET items_json=? WHERE id=?",
            (json.dumps(items, ensure_ascii=False), alert_id),
        )
    event_hub.publish(
        "item",
        alert_id=alert_id,
        item_id=item_id,
        completed=matched["completed"],
        result_url=matched.get("result_url"),
    )
    return {
        "id": alert_id,
        "item_id": item_id,
        "completed": matched["completed"],
        "result_url": matched.get("result_url"),
    }


@app.get("/v1/detail/{alert_id}", response_class=HTMLResponse)
def alert_detail(alert_id: str, token: str = "") -> HTMLResponse:
    if not _detail_token_valid(alert_id, token):
        raise HTTPException(403, "invalid detail link")
    alert = get_alert(alert_id, src={})
    title = html.escape(alert["title"])
    body = html.escape(_full_body(alert["body"] or "", alert.get("items") or []))
    schemes = getattr(cfg, "allowed_schemes", None) or normalize_schemes()
    target, label = action_target(alert["source"], alert["title"], alert["body"] or "",
                                  alert["click_url"], alert["action_label"], cfg.action_routes, schemes)
    # Never show a self-link as the next action.
    action = ""
    if target and "/v1/detail/" not in target:
        action = f'<p><a href="{html.escape(target, quote=True)}">{html.escape(label)}</a></p>'
    return HTMLResponse(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f"<title>{title} — Klaxon</title>"
        '<style>body{font:18px/1.6 system-ui;background:#f7f8fa;color:#18212d;'
        'max-width:760px;margin:40px auto;padding:24px;overflow-wrap:anywhere}'
        'pre{font:inherit;white-space:pre-wrap}a{color:#135b94}</style>'
        f'<p>Klaxon · {html.escape(alert["source"])} · {html.escape(alert["ts"])} UTC</p>'
        f"<h1>{title}</h1>{action}<pre>{body}</pre>"
        '<p>Opening this report does not resolve or acknowledge the alert.</p>',
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                 "X-Content-Type-Options": "nosniff",
                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"},
    )


class HeartbeatIn(BaseModel):
    renderer_id: str = Field(min_length=1, max_length=64)
    version: int = Field(default=1, ge=1, le=100)


class RouteCheckIn(BaseModel):
    mode: Literal["silent"]


@app.post("/v1/renderer/heartbeat")
def renderer_heartbeat(payload: HeartbeatIn,
                       src: dict = Depends(_require(ap.PERM_READ))) -> dict[str, Any]:
    if src.get("is_scoped_token"):
        raise HTTPException(403, "scoped tokens cannot heartbeat")
    now = time.time()
    with _tx() as conn:
        conn.execute("INSERT INTO renderer_heartbeats(renderer_id, source, received_at, version)"
                     " VALUES(?,?,?,?) ON CONFLICT(renderer_id) DO UPDATE SET"
                     " source=excluded.source, received_at=excluded.received_at, version=excluded.version",
                     (payload.renderer_id, src["source"], now, payload.version))
    return {"ok": True, "renderer_id": payload.renderer_id, "received_at": now}


@app.post("/v1/route-check")
def route_check(payload: RouteCheckIn, request: Request) -> dict[str, Any]:
    # Silent check: no alert row, no outbox leg, no fan-out. Auth is optional
    # (probe may have no key); a supplied credential must be valid.
    if request.headers.get("authorization") or request.query_params.get("token"):
        _authenticate(request, ap.PERM_READ)
    try:
        with _tx() as conn:
            conn.execute("SELECT 1")
            conn.execute("INSERT INTO broker_state(key, value) VALUES('last_route_check_at', ?)"
                         " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (time.time(),))
        db_ok = True
    except sqlite3.Error:
        db_ok = False
    return {"ok": db_ok, "mode": payload.mode, "sent_alert": False, "fanout": False, "db": db_ok}


@app.get("/v1/events")
async def stream_events(
    request: Request,
    since: Optional[int] = None,
    once: bool = False,
    src: dict = Depends(_require(ap.PERM_READ)),
) -> StreamingResponse:
    if src.get("is_scoped_token"):
        raise HTTPException(403, "scoped tokens cannot stream events")
    loop = asyncio.get_running_loop()
    seq, replay, q = event_hub.subscribe(loop, since=since)

    async def _gen():
        try:
            yield f"data: {json.dumps({'event': 'open', 'seq': seq})}\n\n"
            for ev in replay:
                yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
            if once:
                return
            while True:
                if await request.is_disconnected():
                    return
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                if ev is None:
                    return
                yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
        finally:
            event_hub.unsubscribe(loop, q)

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/v1/health")
def health() -> dict[str, Any]:
    ntfy_enabled = bool(getattr(cfg, "ntfy_enabled", True) and cfg.ntfy_url)
    ntfy_ok = False
    if ntfy_enabled:
        try:
            ntfy_ok = httpx.get(f"{cfg.ntfy_url}/v1/health", timeout=5).status_code == 200
        except httpx.HTTPError:
            pass
    db_ok, unacked, failed_1h, awaiting, legs = False, None, None, None, {}
    heartbeat_age, route_age_s, extra = None, None, {}
    try:
        with _db() as conn:
            try:
                hb = conn.execute("SELECT MAX(received_at) FROM renderer_heartbeats").fetchone()[0]
                heartbeat_age = round(max(0.0, time.time() - hb), 1) if hb else None
                rc = conn.execute("SELECT value FROM broker_state WHERE key='last_route_check_at'").fetchone()
                route_age_s = round(max(0.0, time.time() - rc[0]), 1) if rc else None
                extra = {
                    "admitted_1h": conn.execute("SELECT COUNT(*) FROM alerts WHERE ts > datetime('now','-60 minutes')").fetchone()[0],
                    "suppressed_1h": conn.execute("SELECT COUNT(*) FROM alerts WHERE suppressed=1 AND ts > datetime('now','-60 minutes')").fetchone()[0],
                    "acked_1h": conn.execute("SELECT COUNT(*) FROM alerts WHERE acked_at IS NOT NULL AND ts > datetime('now','-60 minutes')").fetchone()[0],
                    "admitted_by_tier": {str(r[0]): r[1] for r in conn.execute(
                        "SELECT sev_effective, COUNT(*) FROM alerts WHERE ts > datetime('now','-60 minutes') GROUP BY sev_effective")},
                    "counts_by_source": {r[0]: r[1] for r in conn.execute(
                        "SELECT source, COUNT(*) FROM alerts WHERE ts > datetime('now','-60 minutes') GROUP BY source")},
                }
            except sqlite3.Error:
                pass
            unacked = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE sev_effective=5 AND ack_required=1"
                " AND acked_at IS NULL AND suppressed=0"
            ).fetchone()[0]
            # Delivery legs that failed in the last hour: the monitor's view of
            # "alerts that may not have reached the recipient", including db-less ones.
            failed_1h = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE (delivered LIKE '%-FAILED%'"
                " OR delivered LIKE '%-UNCONFIRMED%')"
                " AND suppressed=0 AND ts > datetime('now', '-60 minutes')"
            ).fetchone()[0]
            # Alerts with an ordinary leg that failed at least once and is still
            # queued for another attempt.
            awaiting = conn.execute(
                "SELECT COUNT(DISTINCT alert_id) FROM deliveries WHERE leg IN ('discord','ntfy','call')"
                " AND state IN (?, ?) AND attempts >= 1", ob.ACTIVE,
            ).fetchone()[0]
            legs = outbox.metrics(conn)
        db_ok = True
    except sqlite3.Error:
        log.exception("health: audit db unreadable")
    # A configured but unusable token secret: alerts still flow (legacy links),
    # but the deployment is not what the operator set up, so not healthy.
    secret_problem = _token_secret_problem()
    return {"healthy": (ntfy_ok or not ntfy_enabled) and db_ok and not secret_problem,
            "ntfy": ntfy_ok, "ntfy_enabled": ntfy_enabled, "db": db_ok,
            "token_secret_invalid": bool(secret_problem),
            "open_unacked_t5": unacked, "failed_deliveries_1h": failed_1h,
            "awaiting_redelivery": awaiting,
            # oldest_outstanding_critical_s: age of the oldest due-but-unconfirmed
            # tier-5 push/call/escalation; expired_*_24h: legs that ran out of
            # attempts or time; ambiguous_calls: calls that may or may not have rung.
            "oldest_outstanding_critical_s": legs.get("oldest_outstanding_critical_s"),
            "expired_critical_legs_24h": legs.get("expired_critical_legs_24h"),
            "expired_legs_24h": legs.get("expired_legs_24h"),
            "ambiguous_calls": legs.get("ambiguous_calls"),
            "outbox_active": legs.get("outbox_active"),
            "workers_running": outbox.running,
            "redelivery_enabled": cfg.redelivery_enabled,
            "escalation_enabled": cfg.escalation_enabled,
            "expired_critical_retries": legs.get("expired_critical_legs_24h"),
            "renderer_heartbeat_age_s": heartbeat_age,
            "last_renderer_heartbeat_age_s": heartbeat_age,
            "seconds_since_route_check": route_age_s,
            **extra}

init_db()
_apply_saved_defaults(cfg)
