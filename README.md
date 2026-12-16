# Klaxon

Self-hosted tiered urgency alert system for workstations and phones. Publishers send alerts with a declared severity (`1`–`5`) via a single authenticated HTTP `POST /v1/alert`; Klaxon applies routing rules, persists an audit record, and delivers each tier to the right surface with the right level of interruption — from a Discord-only audit entry up to interactive desktop cards, mobile push notifications via [ntfy](https://ntfy.sh), and an outbound phone call at tier 5.

## Components

| Component | Runs on | Purpose |
|---|---|---|
| `broker/` | Linux host (`systemd`, `:8590`) | FastAPI + SQLite broker owning the API contract, RBAC keys, routing rules, durable outbox retries, ack state, and fan-out to ntfy, Discord, and Twilio/webhook calling. |
| `ntfy` | Self-hosted (`:2586`) | Push and SSE transport for mobile devices and the desktop renderer. |
| `renderer/` | Windows desktop (logon task) | Background tray daemon rendering toasts, quiet-persistent panels, multi-item Tier-4 action cards, and Tier-5 siren popups. |
| `helpers/` | Linux / macOS / Windows | `alert.sh` and `alert.ps1` CLI publishers with idempotent `request_id` retries. |
| `deploy/` | Linux / Windows | Installer with automatic rollback, systemd units, ACL hardening scripts, example configs, and health/route probes. |

## The 5 tiers

| Tier | Desktop (`renderer/`) | Mobile (`ntfy`) | Outbound call |
|---|---|---|---|
| **5 — Critical** | Centered topmost popup + siren, requires **Acknowledge** | High-priority push with **STOP ALARM** action (+ audible escalation if unacknowledged) | Twilio Voice call or custom voice webhook |
| **4 — Urgent** | Corner popup + chime, optional multi-item HTTP action buttons, stays until **Dismiss** / **Open** | Urgent push notification | — |
| **3 — Notice** | Desktop toast with sound (or silent **Waiting for you** panel when `presentation: quiet-persistent`) | Silent or standard push | — |
| **2 — Low** | Silent desktop toast | Silent push | — |
| **1 — Info** | — | — (Discord audit log only) | — |

## Quick start

1. **Install the broker (Linux):**
   ```bash
   sudo ./deploy/install-broker.sh --src .
   ```
   Edit `/etc/klaxon/broker.yml`, `/etc/klaxon/rules.yml`, and `/etc/klaxon/keys.yml` (templates in `deploy/*.example`), then run `./deploy/security-acl.sh --apply` and `sudo systemctl restart klaxon-broker`.
2. **Start the Windows desktop renderer:**
   Copy `renderer/renderer.yml.example` to `%ProgramData%\Klaxon\renderer.yml`, add your ntfy token and `renderer` key, install `renderer/requirements.txt` into `renderer/.venv`, and register `renderer/renderer.py` as a logon scheduled task using `.venv\Scripts\pythonw.exe`.
3. **Send an alert:**
   ```bash
   export KLAXON_BROKER="http://127.0.0.1:8590"
   ./helpers/alert.sh 3 "Backup job: completed with warnings" "2 files skipped" "https://status.example.com"
   ```

## Documentation

- [USER-GUIDE.md](USER-GUIDE.md) — sending alerts, tier behavior, interactive Tier-4 cards, and troubleshooting.
- [TECHNICAL-GUIDE.md](TECHNICAL-GUIDE.md) — architecture, configuration, Twilio & webhook calling, and operational gotchas.
- [deploy/CONTRACT.md](deploy/CONTRACT.md) — HTTP API and delivery contract.
- [docs/access-rollout.md](docs/access-rollout.md) — least-privilege RBAC, scoped expiring tokens, and host ACL hardening.
- [docs/call-uncertainty.md](docs/call-uncertainty.md) — at-most-once call safety under network and upstream failures.
- [docs/route-verification.md](docs/route-verification.md) — producer receipts, silent route probes, and independent health monitoring.

## License

[MIT](LICENSE)
