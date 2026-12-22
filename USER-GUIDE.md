# Klaxon — User Guide

## What Klaxon does

Klaxon routes alerts from scripts, monitors, and AI agents to the surfaces you will actually notice. A publisher declares an urgency level from `1` to `5`, and Klaxon applies your routing rules before delivering the alert to Discord, your desktop, your phone, or an outbound phone call.

## Urgency levels

| Level | What happens |
|---|---|
| **1** | Recorded in the SQLite audit log and Discord webhook (if configured). |
| **2** | Silent desktop toast and low-priority mobile push. |
| **3** | Standard desktop toast with sound and mobile push. |
| **3 (`quiet-persistent`)** | Silent **Waiting for you** panel in the bottom-left corner of the desktop that stays visible without stealing focus until you click **Open** or **Dismiss**. |
| **4** | Persistent bottom-right desktop card with a chime (plus mobile push). Supports interactive item rows and HTTP action buttons. |
| **5** | Centered desktop siren popup, mobile push with **STOP ALARM**, and an outbound phone call (via Twilio Voice or a configured voice webhook). If the call cannot be placed or nobody acknowledges within 3 minutes, an audible `UNACKNOWLEDGED` mobile push is sent. |

Routing rules in `/etc/klaxon/rules.yml` can cap, raise, mute, group, or deduplicate alerts, and optional `quiet_hours` can demote level-4 alerts overnight. Level 5 is never reduced by quiet hours.

### How loud the level-5 follow-up is

The `UNACKNOWLEDGED` push goes out at the highest phone priority (5) when phone calls are off. When calls are on it goes out at priority 4, so that a phone set to mute priority 5 in favor of the call still makes a sound if the call fails. To choose the priority yourself, set it in `broker.yml` and restart the broker:

```yaml
escalation:
  priority: 5
```

A value you already set is always used. If you upgrade from a version that always used priority 4 and never set a value, your install stays at 4 until you set one.

## Sending an alert

Configure your broker URL once via `KLAXON_BROKER`, `~/.klaxon-broker` (Linux/macOS), or `%ProgramData%\Klaxon\broker.url` (Windows), and store your publisher API key in `~/.klaxon-key` or `%ProgramData%\Klaxon\pc.key`.

**Windows (PowerShell):**

```powershell
./helpers/alert.ps1 -Severity 3 -Title "Disk space: /var at 88%" -Body "14 GB free" -ClickUrl "https://metrics.example.com/disks"
```

**Linux / macOS:**

```bash
./helpers/alert.sh 3 "Disk space: /var at 88%" "14 GB free" "https://metrics.example.com/disks"
```

- Start titles with a stable monitor or service name so routing rules and deduplication match reliably.
- Keep bodies concise; single-card popups display up to five lines (full details remain accessible via signed detail links).
- Supply a `click_url` whenever a direct page or deep link exists. Without one, Klaxon applies any matching `action_routes` rule or falls back to a signed **View details** page.
- Full Unicode is supported in titles and bodies.

## Interacting with persistent alerts

- **Level 4:** Click **Dismiss** to clear, or **Open** to launch the destination URL and acknowledge the alert. Multi-item level-4 cards (`items` + `actions` in `POST /v1/alert`) auto-size for short lists and scroll for longer lists; each row's action button executes its configured HTTP request or URL and updates in place (`✓ Done` / `✓ Open ↗`) while keeping the card open until you finish and click **Dismiss**.
- **Level 5:** Click **Acknowledge** on the desktop or **STOP ALARM** on the phone. Acknowledging on the phone automatically closes the desktop popup and stops the siren over the broker event stream. Unattended desktop sirens silence their audio after `siren_timeout_seconds` (default 60s) while keeping the popup on screen until acknowledged.
- **Quiet-persistent panels:** Alerts matched by a `presentation: quiet-persistent` rule appear in a non-intrusive lower-left **Waiting for you** panel grouped by `group_key`. Repeated alerts for the same group update its row in place.

## When delivery partly fails

Klaxon commits every alert to SQLite before fan-out and tracks each delivery leg (`ntfy`, `discord`, `call`, `escalation`) in a durable outbox:
- Failed `ntfy` pushes and provably unsent `call` attempts are retried automatically in the background for up to an hour (or until acknowledged).
- If a Tier-5 call request encounters an uncertain network error after dispatch (`5xx` or read timeout), Klaxon marks it `call-UNCONFIRMED`, never redials automatically, and triggers an immediate audible mobile escalation notification.
- Helper scripts (`alert.sh`, `alert.ps1`) retry transient connection errors with a stable `request_id` and exit non-zero if the alert could not be durably stored.

## Troubleshooting

1. Query `GET /v1/health` on the broker and check `systemctl status klaxon-broker ntfy`.
2. Confirm the Windows desktop renderer scheduled task (`KlaxonRenderer`) is running and inspect `%ProgramData%\Klaxon\logs\renderer.log`.
3. Inspect `GET /v1/alerts/<id>` with a `renderer` or `admin` token to see per-leg delivery status.
4. Keep API keys and webhook tokens in `0600` files outside version control.
