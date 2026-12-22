# Klaxon

**Desktop pop-ups are Windows only.** The broker runs on Linux or Windows, and alerts can be sent from Windows, Linux and macOS. On a Mac or Linux desktop, alerts arrive by phone push, Discord or phone call instead.

Self-hosted tiered urgency alert system for workstations, phones, and AI agents. Scripts, scheduled monitors, and agents publish alerts with a declared severity (`1`–`5`) via `alert.sh`, `alert.ps1`, or `POST /v1/alert`; the Klaxon broker persists every alert to SQLite, applies routing/quiet-hours/deduplication rules, streams live popups and cross-device acknowledgements to your desktop, pushes mobile alerts via `ntfy`, and places an outbound Tier-5 voice call via Twilio or a custom webhook.

## Severity Tiers

| Tier | Desktop Renderer (Windows) | Mobile (`ntfy`, optional) | Audit Log (SQLite + optional Discord) | Voice Call (Twilio / Webhook) |
|---|---|---|---|---|
| **5 — Critical** | Centered topmost window + looping siren until acknowledged | Urgent push with one-tap `STOP ALARM` | Recorded | Outbound call; escalates after 3 min if unacknowledged |
| **4 — Urgent** | Persistent bottom-right card + chime (`Dismiss` / `Open` + optional per-item HTTP action buttons) | High-priority push + action buttons | Recorded | — |
| **3 — Notice** | Toast with sound *(or grouped `quiet-persistent` waiting panel)* | Default push *(silent when `quiet-persistent`)* | Recorded | — |
| **2 — Low** | Silent toast | Low-priority push | Recorded | — |
| **1 — Info** | — | — | Recorded | — |

---

## Quick Start (60 Seconds)

Klaxon runs either **all on one Windows PC** (zero separate server required) or **split across a Linux server + Windows PC** (+ optional iOS/Android phone).

### Option A — Let your AI coding agent set it up

Clone this repository and paste this single prompt into **Claude Code, Codex, Cursor, or your AI coding agent**:

```text
Read INSTALL.md in this repository and set up Klaxon for me. Ask me the quick topology/channel questions in Step 1, run the non-interactive setup script, install the bundled klaxon-alert skill, and send a test alert so I can see it pop up.
```

### Option B — One-command terminal setup

#### All-in-one on a single Windows PC (no Linux server required)
```powershell
git clone https://github.com/SmelterLabs/Klaxon.git
cd Klaxon
powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1
```

#### Linux Broker + Windows Workstation (+ optional Phone)
1. **On your Linux host** (Ubuntu/Debian/systemd):
   ```bash
   git clone https://github.com/SmelterLabs/Klaxon.git
   cd Klaxon
   bash deploy/setup-broker.sh
   ```
2. **On your Windows PC**, paste the one-line pairing command printed at the end of step 1:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1 -Mode remote -BrokerUrl "http://<broker-host>:8590" -Key "<workstation-key>" -Yes
   ```
*(The desktop renderer streams alerts and cross-device acknowledgements directly from `GET /v1/events` on port `8590` using that single workstation key — no second port or separate `ntfy` daemon is required on your PC.)*

---

## Sending Alerts & Bundled AI Agent Skill

Once installed, `alert.ps1` (Windows) and `alert.sh` (Linux/macOS) discover your broker URL and key automatically:

```powershell
# Windows
alert.ps1 -Severity 3 -Title "Backup check: 2 files skipped" -Body "Review nightly snapshot" -ClickUrl "https://status.example.com"
```
```bash
# Linux / macOS
~/.local/bin/alert.sh 3 "Backup check: 2 files skipped" "Review nightly snapshot" "https://status.example.com"
```

The setup scripts also install **[`skills/klaxon-alert/SKILL.md`](skills/klaxon-alert/SKILL.md)** into `~/.claude/skills/klaxon-alert` and `~/.agents/skills/klaxon-alert` (when present, or into any custom `--skill-dir` / `-SkillDir`) so your AI agents automatically know when to alert you, which tier to pick, and how to send interactive Tier-4 approval/triage cards.

## Repository Layout

- `broker/` — FastAPI broker (`klaxon_broker.py`), durable SQLite outbox (`outbox.py`), RBAC & scoped token policy (`access_policy.py`), and configurable click-route resolver (`click_targets.py`).
- `renderer/` — Windows tray and popup renderer (`renderer.py`) with synthesized audio, variable-height multi-item Tier-4 action cards, and native broker SSE + `ntfy` SSE support.
- `helpers/` — Idempotent CLI publishers (`alert.sh` for POSIX, `alert.ps1` for Windows PowerShell).
- `deploy/` — Turnkey onboarding wizards (`setup-broker.sh`, `setup-pc.ps1`), atomic Linux deployer with automatic health-checked rollback (`install-broker.sh`), systemd units, and health probes.
- `skills/klaxon-alert/` — Drop-in agent skill teaching AI agents how to publish alerts and interactive Tier-4 action cards.

## Documentation

- [INSTALL.md](INSTALL.md) — Turnkey human & AI-agent onboarding runbook.
- [USER-GUIDE.md](USER-GUIDE.md) — Sending alerts, tier behavior, interactive Tier-4 cards, and troubleshooting.
- [TECHNICAL-GUIDE.md](TECHNICAL-GUIDE.md) — Architecture, configuration, `GET /v1/events` streaming, Twilio & webhook calling, and operational details.
- [deploy/CONTRACT.md](deploy/CONTRACT.md) — HTTP API and delivery contract.
- [docs/access-rollout.md](docs/access-rollout.md) — Least-privilege RBAC, scoped expiring tokens, and host ACL hardening.
- [docs/call-uncertainty.md](docs/call-uncertainty.md) — At-most-once call safety under network and upstream failures.
- [docs/route-verification.md](docs/route-verification.md) — Producer receipts, silent route probes, and independent health monitoring.

## License

[MIT](LICENSE)
