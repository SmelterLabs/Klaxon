---
name: klaxon-alert
description: Use when wiring a scheduled monitor, background agent, or automation to notify the operator on desktop and mobile through Klaxon. Not for routine status logs or noisy retries.
---

# Klaxon Alert

Klaxon routes urgency-tiered alerts from scripts, monitors, and AI agents to the surfaces an operator actually notices: desktop toasts, persistent desktop cards (including interactive multi-item approval/triage buttons), mobile pushes, and emergency Tier-5 voice calls.

## When to publish (and when to stay silent)

1. **Monitors only — silent unless a real condition fired.** Routine "nothing changed" checks, daily digests, or cosmetic diffs do not belong on Klaxon. Noisy sources train the operator to mute them.
2. **Never let an alert publish failure break the monitor itself.** Wrap helper calls so network blips never mask or crash the underlying job.
3. **Never test a stateful monitor by running its live state path by hand** if doing so consumes the baseline and suppresses the real alert.

## Choosing the right Tier (`1`–`5`)

| Tier | Desktop + Mobile behavior | When to use |
|---|---|---|
| `5` | Full-screen siren popup + high-priority mobile push + optional Twilio/webhook phone call (escalates if unacknowledged) | **True infrastructure emergencies only.** Never fire Tier 5 from routine monitors or tests unless the operator explicitly asked for a live call drill. |
| `4` | Persistent bottom-right desktop card with chime + mobile push (stays until dismissed; supports per-item HTTP action buttons) | **Time-sensitive or actionable items** with a real clock or 1-click decisions (approvals, triage items, expiring windows). |
| `3` | Desktop toast with sound + standard mobile push (or `quiet-persistent` grouped waiting panel via `rules.yml`) | **Default for real findings** worth seeing today. |
| `2` | Silent desktop toast + silent mobile push | Low-urgency informational notices (also use Tier 2 with title `Klaxon test: ...` for smoke tests). |
| `1` | Durable SQLite + optional Discord audit log only (no popup, no push) | Background audit breadcrumbs. |

## Publishing an alert

### Linux / macOS (`alert.sh`)
```bash
~/.local/bin/alert.sh <TIER> "<Monitor name>: <what happened>" "<concise summary>" "<https://action-url>"
```

### Windows PowerShell (`alert.ps1`)
```powershell
alert.ps1 -Severity <TIER> -Title "<Monitor name>: <what happened>" -Body "<concise summary>" -ClickUrl "<https://action-url>"
```

### Python inline wrapper (safe for cron / headless monitors)
```python
def klaxon_notify(title: str, body: str = "", severity: int = 3, click_url: str = "") -> None:
    import os, shutil, subprocess
    try:
        if os.name == "nt":
            ps1 = shutil.which("alert.ps1") or os.path.expanduser("~/.local/bin/alert.ps1")
            cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1,
                   "-Severity", str(severity), "-Title", title, "-Body", body]
            if click_url:
                cmd += ["-ClickUrl", click_url]
        else:
            sh = shutil.which("alert.sh") or os.path.expanduser("~/.local/bin/alert.sh")
            cmd = [sh, str(severity), title, body] + ([click_url] if click_url else [])
        subprocess.run(cmd, capture_output=True, timeout=20, check=False)
    except Exception:
        pass
```

## Formatting rules that keep alerts actionable

- **Title (`<= 80` chars recommended):** Start with a stable source/monitor prefix and colon (`SSL watch: cert expires in 48h`, `CI monitor: release build failed`). Stable prefixes let the operator cap, group, or mute one monitor in `rules.yml` without touching code.
- **Body:** Keep to 2–4 concise lines. Classic Tier-4 desktop cards clip body text to 5 lines / 260 characters; put full logs or diffs behind `click_url` (full body text up to 4,000 chars is stored in the broker and sent to Discord if configured).
- **Click URL:** Always pass the URL the operator can act on (PR, dashboard, document, or task card). Supports `http://`, `https://`, `mailto:`, plus any custom app URI schemes listed in `allowed_schemes` in `broker.yml` and `renderer.yml`.

## Interactive Multi-Item Tier-4 Cards (`items` & `actions`)

When a job produces 1–20 actionable items that benefit from 1-click HTTP callbacks right on the desktop popup (for example approving tasks, filing triage items, or triggering webhooks):

```powershell
$items = @(
  @{
    id = "1"
    text = "Follow up on Q4 architecture proposal"
    meta = "Owner: Platform · Due Friday"
    action = @{
      label = "Create Task"
      done_label = "✓ Created"
      url = "https://tasks.example.com/api/promote/1"
      method = "POST"
    }
  }
) | ConvertTo-Json -Depth 6 -Compress

alert.ps1 -Severity 4 -Title "Meeting triage: 1 proposed task" -Body "Approve items to file them." `
  -ClickUrl "https://tasks.example.com/triage" -ActionLabel "Open Triage" -ItemsJson $items
```

(On Linux/macOS, pass `KLAXON_ITEMS_JSON` and `KLAXON_ACTION_LABEL` in the environment when calling `alert.sh`, or `POST /v1/alert` directly.)

- Each row button sends the configured `POST`/`GET` off the UI thread, turns green (`✓ Open ↗` when the JSON response includes `result_url` / `url` / `task_url`, or `done_label`), and records completion on the broker (`POST /v1/alerts/{id}/items/{item_id}`) so completed rows stay green across restarts.

## Verifying health & reading open alerts

- **Health check (no auth required):** `GET <broker_url>/v1/health` -> verify `"healthy": true`.
- ** Broker URL discovery:** `alert.sh` reads `KLAXON_BROKER` or `~/.klaxon-broker` (key in `~/.klaxon-key`); `alert.ps1` reads `KLAXON_BROKER` or `%ProgramData%\Klaxon\broker.url` (key in `%ProgramData%\Klaxon\pc.key`).
- **Open alerts:** `GET <broker_url>/v1/alerts?state=pending` with `Authorization: Bearer <key>`.
