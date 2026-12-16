"""Independent monitor client. Inert unless KLAXON_MONITOR_ENABLE=1.

Runs outside the broker. A dead broker is broker_up false; the broker cannot
be the only thing that reports its own death. Output is the metrics allowlist
plus the local route-check clock. No alert content and no secrets.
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


def _empty_metrics(broker_up: bool | None) -> dict:
    metrics = contract.sanitize_health(None)
    metrics["broker_up"] = broker_up
    return metrics


def main(argv: list[str] | None = None) -> int:
    del argv
    if not contract.is_enabled("KLAXON_MONITOR_ENABLE"):
        return _emit({
            "contract": contract.MONITOR_CONTRACT,
            "mode": "inert",
            "network": False,
            "broker_up": None,
            "metrics": {},
        }, 0)

    url = os.environ.get("KLAXON_MONITOR_HEALTH_URL", "").strip()
    allow_remote = contract.is_enabled("KLAXON_MONITOR_ALLOW_REMOTE")
    problem = contract.url_problem(url, allow_remote)
    if problem:
        mode = "refused" if problem == "remote_blocked" else "misconfigured"
        return _emit({
            "contract": contract.MONITOR_CONTRACT,
            "mode": mode,
            "network": False,
            "error": problem,
            "broker_up": None,
            "metrics": {},
        }, 2)

    key, key_error = contract.read_key_file(os.environ.get("KLAXON_MONITOR_KEY_FILE"))
    if key_error:
        return _emit({
            "contract": contract.MONITOR_CONTRACT,
            "mode": "misconfigured",
            "network": False,
            "error": key_error,
            "broker_up": None,
            "metrics": {},
        }, 2)

    try:
        timeout = float(os.environ.get("KLAXON_MONITOR_TIMEOUT", "5"))
    except ValueError:
        timeout = -1
    if timeout <= 0:
        return _emit({
            "contract": contract.MONITOR_CONTRACT,
            "mode": "misconfigured",
            "network": False,
            "error": "bad_timeout",
            "broker_up": None,
            "metrics": {},
        }, 2)

    state = contract.load_state(os.environ.get("KLAXON_PROBE_STATE", "").strip())
    age = contract.route_age(state)
    broker_up = False
    status = 0
    health = None
    try:
        status, raw = contract.exchange("GET", url, None, key, timeout)
        broker_up = True
        if status == 200:
            health = contract.capped_json(raw)
    except (urllib.error.URLError, TimeoutError, OSError):
        broker_up = False
        health = None

    metrics = contract.sanitize_health(health)
    metrics["broker_up"] = broker_up
    # The monitor's own clock wins. A dead broker must not erase the last route check.
    if age is not None:
        metrics["seconds_since_route_check"] = age
    healthy = metrics.get("healthy")
    code = 0 if broker_up and status == 200 and healthy is not False else 1
    return _emit({
        "contract": contract.MONITOR_CONTRACT,
        "mode": "check",
        "network": True,
        "broker_up": broker_up,
        "metrics": metrics,
    }, code)


if __name__ == "__main__":
    sys.exit(main())
