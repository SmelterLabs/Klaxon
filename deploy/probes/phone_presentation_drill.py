"""Approval gate for a phone-presentation drill. It never sends traffic.

Printing the checklist is not the drill. A person confirms the phone itself
while the PC renderer is unavailable. See docs/route-verification.md.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contract  # noqa: E402

_REF = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")

STEPS = [
    "Keep this tool inert. It does not publish an alert, open a socket, or place a call.",
    "Record the approval reference outside Klaxon. Do not put a phone number, key, title, or body in the record.",
    "Choose a scheduled window. One audible drill, then stop.",
    "Make the PC path unavailable and prove it: renderer heartbeat age is past the agreed threshold, or the KlaxonRenderer logon task is stopped.",
    "Leave the current phone fallback in place. Do not remove it until this drill has passed with the PC unavailable.",
    "A person, not this probe, sends the one approved audible drill to the agreed recipient.",
    "On the phone itself, confirm the notification is visible and audible, including the STOP action. The PC popup is not evidence.",
    "Record only approval_ref, window, pc_unavailable_confirmed, and phone_observed.",
    "If the phone does not present the drill, leave production routing unchanged.",
]


def main(argv: list[str] | None = None) -> int:
    del argv
    approved = contract.is_enabled("KLAXON_DRILL_APPROVED")
    ref = os.environ.get("KLAXON_DRILL_APPROVAL_REF", "").strip()
    if not approved or _REF.fullmatch(ref) is None:
        print(json.dumps({
            "contract": contract.DRILL_CONTRACT,
            "mode": "not-approved",
            "network": False,
            "sends_alert": False,
            "error": "approval_required",
        }, separators=(",", ":"), sort_keys=True))
        return 2
    print(json.dumps({
        "contract": contract.DRILL_CONTRACT,
        "mode": "checklist",
        "network": False,
        "sends_alert": False,
        "proves_phone_presentation": False,
        "approval_ref": ref,
        "steps": STEPS,
        "evidence_fields": [
            "approval_ref", "window", "pc_unavailable_confirmed", "phone_observed",
        ],
        "forbidden_evidence": ["title", "body", "key", "token", "phone_number"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
