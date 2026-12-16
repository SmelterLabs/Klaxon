"""Contract-conformance test for the startup backlog path.

Feeds load_backlog() payloads shaped exactly like the broker's real
GET /v1/alerts responses and asserts the entries survive into Alert
objects instead of being silently skipped.  Both D1 mismatches from
2026-08-29 (severity_effective vs sev_effective; string vs epoch ts)
would have been caught by this file.

Run from the renderer venv:  python test_backlog.py
"""
from __future__ import annotations

import calendar
import logging
import time

from renderer import Alert, load_backlog, parse_broker_ts

# Verbatim shape of a live broker /v1/alerts entry (2026-08-29).
LIVE_ENTRY = {
    "id": "d5cab5c4e50e",
    "ts": "2026-08-29 19:18:33",
    "source": "pc",
    "severity_effective": 4,
    "title": "Dismiss-button fix test (long body)",
    "body": "line one\nline two",
    "click_url": None,
    "ack_required": 0,
    "acked_at": None,
}


class FakeBroker:
    def __init__(self, alerts):
        self._alerts = alerts

    def fetch_open_alerts(self):
        return self._alerts


class FakeApp:
    def __init__(self):
        self.submitted: list[Alert] = []

    def submit(self, alert: Alert) -> None:
        self.submitted.append(alert)


def run_case(name: str, entry: dict, expect_rendered: bool,
             expect_severity: int | None = None) -> None:
    app = FakeApp()
    load_backlog(FakeBroker([entry]), app, logging.getLogger("test"))
    rendered = len(app.submitted) == 1
    assert rendered == expect_rendered, (
        f"{name}: rendered={rendered}, expected {expect_rendered} ({entry!r})")
    if rendered and expect_severity is not None:
        a = app.submitted[0]
        assert a.severity == expect_severity, f"{name}: severity {a.severity}"
        assert a.broker_id == entry["id"], f"{name}: broker_id {a.broker_id}"
        assert isinstance(a.ts, float) and a.ts > 0, f"{name}: ts {a.ts!r}"
    print(f"  ok: {name}")


def main() -> None:
    # The current broker shape, verbatim.
    run_case("live tier-4 entry", dict(LIVE_ENTRY), True, 4)

    # Legacy broker spelling must also work (deploy-ordering safety).
    legacy = dict(LIVE_ENTRY)
    legacy["sev_effective"] = legacy.pop("severity_effective")
    run_case("legacy sev_effective spelling", legacy, True, 4)

    # Epoch ts must also work.
    epoch = dict(LIVE_ENTRY, ts=1756494000.0)
    run_case("epoch ts", epoch, True, 4)

    # Below-threshold and acked entries stay skipped.
    run_case("tier-3 skipped", dict(LIVE_ENTRY, severity_effective=3), False)
    run_case("acked skipped",
             dict(LIVE_ENTRY, acked_at="2026-08-29 20:00:00"), False)

    # ts parser: UTC string round-trips to the right epoch.
    got = parse_broker_ts("2026-08-29 19:18:33")
    want = calendar.timegm(time.strptime("2026-08-29 19:18:33",
                                         "%Y-%m-%d %H:%M:%S"))
    assert abs(got - want) < 1, f"ts parse off: {got} != {want}"
    print("  ok: parse_broker_ts UTC string -> epoch")

    print("ALL PASS")


if __name__ == "__main__":
    main()
