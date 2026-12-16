"""Local test harness for the Klaxon renderer.

Injects fake alert events into the real RendererApp queue/render path —
no network, no ntfy, no broker.  The rendering code is imported from
renderer.py, not duplicated.

Usage (from the renderer venv):
    python test_local.py --tier 5 --silent   # tier-5 popup, siren muted
    python test_local.py --tier 4            # tier-4 popup + chime
    python test_local.py --tier 3            # toast with sound
    python test_local.py --tier 2            # silent toast
    python test_local.py --all [--silent]    # tiers 2,3,4,5, 3 s apart

Popup windows (tiers 4 and 5) auto-close after 5 seconds in test mode so
nothing lingers on screen.  --silent suppresses all audio (siren, chime,
and toast sounds).
"""
from __future__ import annotations

import argparse
import threading
import time

from renderer import (
    Alert,
    BrokerClient,
    RendererApp,
    ensure_sounds,
    setup_logging,
)

AUTO_CLOSE_MS = 5000

_FAKES: dict[int, tuple[str, str]] = {
    2: ("Test tier 2 — FYI", "Silent toast. Nothing is on fire."),
    3: ("Test tier 3 — heads up", "Toast with sound. Mildly on fire."),
    4: ("Test tier 4 — attention", "Bottom-right popup with chime. "
        "Persists until dismissed (auto-closes in test mode)."),
    5: ("Test tier 5 — CRITICAL", "Centered red-header popup with looping "
        "siren until acknowledged (auto-closes in test mode)."),
}


def fake_alert(tier: int) -> Alert:
    title, body = _FAKES[tier]
    return Alert(
        severity=tier,
        title=title,
        body=body,
        tags=[f"kx-test-{tier}"] + (["ack"] if tier == 5 else []),
        # Popup tiers carry a click URL so the Open button renders.
        click="https://example.com" if tier >= 4 else None,
        broker_id=f"kx-test-{tier}",
        ack_required=(tier == 5),
        ts=time.time(),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Klaxon renderer test harness")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--tier", type=int, choices=(2, 3, 4, 5),
                       help="render one fake alert of this tier")
    group.add_argument("--all", action="store_true",
                       help="fire tiers 2,3,4,5 in sequence, 3 s apart")
    parser.add_argument("--silent", action="store_true",
                        help="suppress all audio (siren, chime, toast sound)")
    args = parser.parse_args()

    logger, log_path = setup_logging()
    logger.info("--- test_local run: tier=%s all=%s silent=%s ---",
                args.tier, args.all, args.silent)

    siren, chime = ensure_sounds()
    broker = BrokerClient("", "", logger)  # unconfigured: acks log-and-skip
    app = RendererApp(
        siren_path=siren,
        chime_path=chime,
        broker=broker,
        logger=logger,
        sound_enabled=not args.silent,
        test_auto_close_ms=AUTO_CLOSE_MS,
    )

    tiers = [2, 3, 4, 5] if args.all else [args.tier]

    def injector() -> None:
        for i, tier in enumerate(tiers):
            if i:
                time.sleep(3)
            app.submit(fake_alert(tier))
        # Give popups time to auto-close, then shut the mainloop down.
        grace = (AUTO_CLOSE_MS / 1000 + 2) if any(t >= 4 for t in tiers) else 3
        time.sleep(grace)
        app.request_exit()

    threading.Thread(target=injector, daemon=True).start()
    app.run()
    logger.info("--- test_local run complete ---")


if __name__ == "__main__":
    main()
