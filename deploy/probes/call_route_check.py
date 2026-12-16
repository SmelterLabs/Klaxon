"""Check that the tier-5 phone call route still accepts calls, without dialing.

Supports both built-in Twilio Voice (`provider: twilio`) and custom call
webhooks (`provider: webhook`):
  * `twilio`: verifies the Account SID and Auth Token against Twilio's REST
    Account resource (`GET /2010-04-01/Accounts/{AccountSid}.json`) and checks
    that the account status is `active` without placing a call.
  * `webhook`: posts a briefing without `to_number` to `call.url`; a healthy
    webhook refuses it with HTTP 400 (`to_number` missing) without dialing.

Sends one tier-4 Klaxon alert when the route breaks and one tier-2 notice when
it recovers. Intended to run hourly from `klaxon-call-route-check.timer`.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

CONFIG = Path(os.environ.get("KLAXON_CONFIG_DIR", "/etc/klaxon")) / "broker.yml"
STATE = Path(os.environ.get("KLAXON_CALL_CHECK_STATE", "/var/lib/klaxon/call-route-check.json"))
ALERT = Path(os.environ.get("KLAXON_CALL_CHECK_ALERT", str(Path.home() / ".local/bin/alert.sh")))
# Brief network blips happen during host reboots or updates. Alert on
# unreachability only when it persists across consecutive checks.
UNREACHABLE_CHECKS = 2

WHAT_TO_DO = {
    "retired": "The call webhook answered HTTP 410 (endpoint retired). Update call.url in broker.yml.",
    "bridge-down": "The call webhook host is up, but the upstream voice bridge timed out (HTTP 408).",
    "key-rejected": "The call provider rejected Klaxon's credentials (HTTP 401/403).",
    "account-not-found": "Twilio returned HTTP 404 for the configured Account SID.",
    "account-inactive": "The configured Twilio account is suspended or closed.",
    "unreachable": "The broker host cannot reach the configured call provider.",
    "unexpected": "The call route returned an unrecognized response.",
    "not-configured": "Tier-5 calling is enabled, but required call credentials or phone numbers are missing.",
}


def _read_secret(block: dict, inline_key: str, file_key: str, env_key: str) -> str:
    env_val = os.environ.get(env_key, "").strip()
    if env_val:
        return env_val
    inline = str(block.get(inline_key) or "").strip()
    if inline:
        return inline
    file_path = block.get(file_key)
    if file_path:
        p = Path(str(file_path))
        if p.is_file():
            return p.read_text(encoding="utf-8").strip()
    return ""


def classify(status: int | None, body: str) -> str:
    """Classify a webhook reply to a no-number probe request."""
    if status is None:
        return "unreachable"
    if status == 400 and "to_number" in body:
        return "ok"
    if status == 410:
        return "retired"
    if status == 408:
        return "bridge-down"
    if status in (401, 403):
        return "key-rejected"
    return "unexpected"


def classify_twilio(status: int | None, body: str) -> str:
    """Classify a Twilio REST Account lookup response."""
    if status is None:
        return "unreachable"
    if status in (401, 403):
        return "key-rejected"
    if status == 404:
        return "account-not-found"
    if status == 200:
        try:
            doc = json.loads(body)
        except ValueError:
            return "unexpected"
        acct_status = str(doc.get("status") or "").lower() if isinstance(doc, dict) else ""
        if acct_status == "active":
            return "ok"
        if acct_status in ("suspended", "closed"):
            return "account-inactive"
    return "unexpected"


def decide(state: str, previous: dict) -> tuple[str | None, dict]:
    """Return (announcement: 'broken' | 'recovered' | None, updated saved state)."""
    streak = previous.get("streak", 0) + 1 if previous.get("state") == state else 1
    alerted = previous.get("alerted")
    announce = None
    if state == "ok":
        if alerted:
            announce = "recovered"
        alerted = None
    else:
        due = streak >= UNREACHABLE_CHECKS if state == "unreachable" else True
        if due and alerted != state:
            announce = "broken"
            alerted = state
    return announce, {"state": state, "streak": streak, "alerted": alerted}


def probe(url: str, key: str) -> tuple[int | None, str]:
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    request = urllib.request.Request(
        url,
        method="POST",
        data=json.dumps({"recipient": "probe", "purpose": "Klaxon no-dial route check"}).encode(),
        headers=headers,
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return reply.status, reply.read(2000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(2000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def probe_twilio(api_base: str, account_sid: str, auth_token: str) -> tuple[int | None, str]:
    url = f"{api_base.rstrip('/')}/2010-04-01/Accounts/{account_sid}.json"
    basic = base64.b64encode(f"{account_sid}:{auth_token}".encode("utf-8")).decode("ascii")
    request = urllib.request.Request(
        url,
        method="GET",
        headers={"Authorization": f"Basic {basic}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return reply.status, reply.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def send(severity: int, title: str, body: str) -> bool:
    result = subprocess.run(
        [str(ALERT), str(severity), title, body],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    return result.returncode == 0


def check_call_config(call: dict) -> tuple[str, int | None, str]:
    """Return (provider, http_status, classified_state) for a `call:` config block."""
    raw_provider = str(call.get("provider") or "").strip().lower()
    if not raw_provider:
        raw_provider = "webhook" if call.get("url") else "twilio"
    to_number = _read_secret(call, "to_number", "to_number_file", "KLAXON_CALL_TO_NUMBER")
    if raw_provider == "twilio":
        sid = _read_secret(call, "account_sid", "account_sid_file", "KLAXON_TWILIO_ACCOUNT_SID")
        tok = _read_secret(call, "auth_token", "auth_token_file", "KLAXON_TWILIO_AUTH_TOKEN")
        from_num = _read_secret(call, "from_number", "from_number_file", "KLAXON_TWILIO_FROM_NUMBER")
        api_base = str(call.get("twilio_api_base") or "https://api.twilio.com").strip()
        if not (sid and tok and from_num and to_number):
            return "twilio", None, "not-configured"
        status, body = probe_twilio(api_base, sid, tok)
        return "twilio", status, classify_twilio(status, body)
    if raw_provider == "webhook":
        url = str(call.get("url") or "").strip()
        key = _read_secret(call, "key", "key_file", "KLAXON_CALL_KEY")
        if not (url and key and to_number):
            return "webhook", None, "not-configured"
        status, body = probe(url, key)
        return "webhook", status, classify(status, body)
    return raw_provider, None, "not-configured"


def main() -> int:
    import yaml

    call = (yaml.safe_load(CONFIG.read_text(encoding="utf-8")) or {}).get("call") or {}
    if not call.get("enabled"):
        print(json.dumps({"state": "disabled"}))
        return 0
    provider, status, state = check_call_config(call)
    try:
        previous = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = {}
    announce, saved = decide(state, previous)
    sent = None
    if announce == "broken":
        sent = send(
            4,
            "Klaxon: a tier-5 alert cannot call your phone right now",
            WHAT_TO_DO[state]
            + " Until this is fixed, a tier-5 alert only triggers the desktop siren and "
            + "pushes an audible notification to the phone.",
        )
    elif announce == "recovered":
        sent = send(
            2,
            "Klaxon: the tier-5 phone call route is working again",
            f"The no-dial check verified the {provider} call route.",
        )
    if sent is False:
        saved["alerted"] = previous.get("alerted")
    STATE.write_text(json.dumps(saved), encoding="utf-8")
    print(json.dumps({"provider": provider, "state": state, "http": status, "announce": announce, "sent": sent}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
