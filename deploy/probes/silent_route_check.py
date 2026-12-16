"""Silent route check. Inert unless KLAXON_PROBE_ENABLE=1.

Does not publish an alert and does not call anyone. A completed check is
GET /v1/health, plus POST /v1/route-check with {"mode":"silent"} only when
KLAXON_PROBE_SILENT_POST=1. A missing route-check endpoint stays a failed
check. This probe never publishes.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contract  # noqa: E402


def _emit(doc: dict, code: int) -> int:
    print(json.dumps(doc, separators=(",", ":"), sort_keys=True))
    return code


def _base(mode: str, **extra) -> dict:
    doc = {
        "contract": contract.PROBE_CONTRACT,
        "mode": mode,
        "network": False,
        "sent_alert": False,
    }
    doc.update(extra)
    return doc


def main(argv: list[str] | None = None) -> int:
    del argv
    if not contract.is_enabled("KLAXON_PROBE_ENABLE"):
        return _emit(_base("inert"), 0)

    broker = os.environ.get("KLAXON_PROBE_BROKER", "").strip().rstrip("/")
    allow_remote = contract.is_enabled("KLAXON_PROBE_ALLOW_REMOTE")
    problem = contract.url_problem(broker, allow_remote)
    if problem:
        return _emit(_base("refused" if problem == "remote_blocked" else "misconfigured",
                           error=problem), 2)

    key, key_error = contract.read_key_file(os.environ.get("KLAXON_PROBE_KEY_FILE"))
    if key_error:
        return _emit(_base("misconfigured", error=key_error), 2)

    try:
        timeout = float(os.environ.get("KLAXON_PROBE_TIMEOUT", "5"))
    except ValueError:
        return _emit(_base("misconfigured", error="bad_timeout"), 2)
    if timeout <= 0:
        return _emit(_base("misconfigured", error="bad_timeout"), 2)

    silent = contract.is_enabled("KLAXON_PROBE_SILENT_POST")
    state_path = os.environ.get("KLAXON_PROBE_STATE", "").strip()

    try:
        status, raw = contract.exchange("GET", broker + "/v1/health", None, key, timeout)
    except (urllib.error.URLError, TimeoutError, OSError):
        return _emit(_base("check", network=True, broker_up=False, error="unreachable"), 1)

    health = contract.capped_json(raw)
    metrics = contract.sanitize_health(health if status == 200 else None)
    route_performed = False
    route_supported = None
    route_ok = None
    if silent:
        route_performed = True
        payload = b'{"mode":"silent"}'
        try:
            post_status, post_raw = contract.exchange(
                "POST", broker + "/v1/route-check", payload, key, timeout)
        except (urllib.error.URLError, TimeoutError, OSError):
            return _emit(_base(
                "check", network=True, broker_up=True, http_status=status,
                route_check_performed=True, route_check_supported=None,
                route_check_ok=False, error="route_check_unreachable", metrics=metrics,
            ), 1)
        route_supported = post_status != 404
        post_doc = contract.capped_json(post_raw)
        route_ok = bool(
            post_status == 200 and isinstance(post_doc, dict) and post_doc.get("ok") is True
        )
        metrics["route_check_ok"] = route_ok

    if state_path:
        # A health read alone is not a successful silent route check.
        if silent:
            contract.save_state(state_path, bool(route_ok))
        age = contract.route_age(contract.load_state(state_path))
        if age is not None:
            metrics["seconds_since_route_check"] = age

    return _emit(_base(
        "check", network=True, broker_up=True, http_status=status,
        route_check_performed=route_performed, route_check_supported=route_supported,
        route_check_ok=route_ok, metrics=metrics,
    ), 0)


if __name__ == "__main__":
    sys.exit(main())
