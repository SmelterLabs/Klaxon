"""Shared shapes for the silent route probe and the independent monitor.

Metrics are an allowlist. Alert titles, bodies, links, phone numbers, tokens
and keys are never copied, even if a health payload includes them.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MONITOR_CONTRACT = "klaxon.independent_monitor.v1"
PROBE_CONTRACT = "klaxon.silent_route_check.v1"
DRILL_CONTRACT = "klaxon.phone_presentation_drill.v1"

# Canonical metric name -> accepted health-document aliases, first match wins.
_BOOL_FIELDS = {
    "healthy": ("healthy",),
    "db_ok": ("db_ok", "db"),
    "ntfy_accepting": ("ntfy_accepting", "ntfy"),
    "redelivery_enabled": ("redelivery_enabled",),
    "escalation_enabled": ("escalation_enabled",),
}
_COUNT_FIELDS = {
    "open_unacked_t5": ("open_unacked_t5",),
    "failed_deliveries_1h": ("failed_deliveries_1h",),
    "awaiting_redelivery": ("awaiting_redelivery",),
    "expired_critical_retries": ("expired_critical_retries", "expired_retries"),
    "suppressed_1h": ("suppressed_1h",),
    "acked_1h": ("acked_1h",),
    "admitted_1h": ("admitted_1h",),
}
_AGE_FIELDS = {
    "oldest_outstanding_critical_s": ("oldest_outstanding_critical_s",),
    "renderer_heartbeat_age_s": ("renderer_heartbeat_age_s", "last_renderer_heartbeat_age_s"),
    "seconds_since_route_check": ("seconds_since_route_check",),
}

_SOURCE_KEY = re.compile(r"^[a-z0-9_.:-]{1,32}$")
_TIER_KEYS = {"1", "2", "3", "4", "5"}
_MAX_HEALTH_BYTES = 65536


def is_enabled(name: str) -> bool:
    return os.environ.get(name) == "1"


def url_problem(url: str, allow_remote: bool) -> str | None:
    """Return a refusal code, or None when the URL may be used.

    Credentials in the URL are always refused. Non-loopback hosts are refused
    unless the caller has set the explicit remote override.
    """
    if not url or not url.strip():
        return "missing_url"
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "bad_url"
    if parts.username or parts.password:
        return "credentials_in_url"
    host = parts.hostname.lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    loopback = host in {"localhost", "127.0.0.1", "::1"}
    if not loopback:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
    if not loopback and not allow_remote:
        return "remote_blocked"
    return None


def _whole(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float):
        if not value.is_integer():
            return None
        value = int(value)
    if value < 0:
        return None
    return int(value)


def _age(value) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value < 0:
        return None
    return value


def _bool(value) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _first(doc: dict, names: tuple[str, ...], cast):
    for name in names:
        if name in doc:
            got = cast(doc[name])
            if got is not None:
                return got
    return None


def _count_map(value, allowed: set[str] | None) -> dict[str, int] | None:
    if not isinstance(value, dict):
        return None
    out: dict[str, int] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            continue
        if allowed is not None:
            if key not in allowed:
                continue
        elif _SOURCE_KEY.fullmatch(key) is None:
            continue
        count = _whole(item)
        if count is None:
            continue
        out[key] = count
    return out


def sanitize_health(doc) -> dict:
    """Build the metrics object from a health JSON value. Unknown input yields nulls."""
    metrics: dict = {name: None for name in (
        *_BOOL_FIELDS, *_COUNT_FIELDS, *_AGE_FIELDS,
        "admitted_by_tier", "counts_by_source",
    )}
    if not isinstance(doc, dict):
        return metrics
    for name, aliases in _BOOL_FIELDS.items():
        metrics[name] = _first(doc, aliases, _bool)
    for name, aliases in _COUNT_FIELDS.items():
        metrics[name] = _first(doc, aliases, _whole)
    for name, aliases in _AGE_FIELDS.items():
        metrics[name] = _first(doc, aliases, _age)
    metrics["admitted_by_tier"] = _count_map(doc.get("admitted_by_tier"), _TIER_KEYS)
    metrics["counts_by_source"] = _count_map(doc.get("counts_by_source"), None)
    return metrics


def load_state(path: str | None) -> dict:
    if not path:
        return {}
    file = Path(path)
    try:
        raw = file.read_text(encoding="utf-8")
        doc = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(doc, dict):
        return {}
    out: dict = {}
    stamp = _whole(doc.get("last_success_unix"))
    if stamp is not None:
        out["last_success_unix"] = stamp
    if isinstance(doc.get("last_ok"), bool):
        out["last_ok"] = doc["last_ok"]
    return out


def save_state(path: str, ok: bool, now: float | None = None) -> None:
    """Record the route check without alert content. Only a success moves the clock."""
    previous = load_state(path)
    doc: dict = {"last_ok": bool(ok)}
    if ok:
        doc["last_success_unix"] = int(now if now is not None else time.time())
    elif "last_success_unix" in previous:
        doc["last_success_unix"] = previous["last_success_unix"]
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=file.parent, delete=False, newline="\n")
    try:
        with handle:
            json.dump(doc, handle, separators=(",", ":"))
            handle.write("\n")
        os.replace(handle.name, file)
    except Exception:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
        raise


def route_age(state: dict, now: float | None = None) -> int | None:
    stamp = state.get("last_success_unix")
    if stamp is None:
        return None
    current = int(now if now is not None else time.time())
    return max(0, current - int(stamp))


def read_key_file(path: str | None) -> tuple[str | None, str | None]:
    """Return (key, error-code). The key is never logged by callers."""
    if not path:
        return None, None
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return None, "key_file_unreadable"
    key = text.strip()
    if not key or any(ch.isspace() for ch in key):
        return None, "key_file_unreadable"
    return key, None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is not a successful check, and must not carry the key onward."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def exchange(method: str, url: str, body: bytes | None, key: str | None, timeout: float):
    """One HTTP call. Returns (status, body). Does not follow redirects.

    Connection failures propagate as URLError, TimeoutError, or OSError.
    """
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "klaxon-probe/1")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("Authorization", "Bearer " + key)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(_MAX_HEALTH_BYTES + 1)
    except urllib.error.HTTPError as exc:
        payload = exc.read(_MAX_HEALTH_BYTES + 1) if exc.fp is not None else b""
        return exc.code, payload


def capped_json(raw: bytes):
    if len(raw) > _MAX_HEALTH_BYTES:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return None
