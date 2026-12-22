# Klaxon — Technical Guide

Klaxon is a self-hosted tiered urgency alert system. Publishers on any host send an alert with declared severity `1`–`5` via `POST /v1/alert`; the broker applies per-source caps and routing rules, commits the alert and its delivery legs to SQLite, and fans out to ntfy (mobile push + desktop SSE), Discord (audit channel), and an outbound phone call at tier 5.

## Architecture

```
publishers (alert.ps1 / alert.sh / HTTP clients)
   -> broker  (Linux systemd, klaxon-broker.service :8590; FastAPI + SQLite + outbox)
        pipeline: RBAC & source cap -> rules.yml -> quiet_hours (T4->T3) -> dedupe
   -> ntfy    (self-hosted ntfy.service :2586; topic "klaxon")
        -> mobile:  ntfy mobile app (HTTPS reverse proxy / VPN)
        -> desktop: Windows renderer (SSE subscriber, KlaxonRenderer logon task)
   -> Discord webhook (optional audit trail for tiers 1-5)
   -> Tier-5 phone call: Twilio Voice REST API or custom JSON webhook
```

The authoritative wire specification is [deploy/CONTRACT.md](deploy/CONTRACT.md).

## Core design decisions

- **Broker in front of ntfy:** separates publisher-declared severity from operator-controlled effective severity, enforces per-source RBAC and `max_tier` caps, tracks acknowledgements, runs Tier-5 unacknowledged escalation, and keeps transport backends swappable.
- **Standalone desktop renderer:** runs as an independent Windows logon scheduled task under `pythonw.exe` rather than inside an agent runtime or a Session-0 Windows service (Session 0 cannot display interactive desktop windows, and an alert renderer must not share a failure domain with the systems it monitors).
- **Fail-open severity caps:** a publisher sending above its `max_tier` is clamped to `max_tier` and delivered with `source-cap:<n>` in `rules_applied`, never dropped.
- **Durable outbox with at-most-once call safety:** SQLite WAL persists admission and delivery legs (`ntfy`, `discord`, `call`, `escalation`) before transport I/O. Provably unsent calls retry; ambiguous post-send errors never redial and immediately trigger audible mobile escalation ([docs/call-uncertainty.md](docs/call-uncertainty.md)).
- **Zero permanent screen clutter:** when idle, the desktop renderer shows only a system tray icon.

## Components & layout

| Component | Default paths | Notes |
|---|---|---|
| `broker/` | Linux: `/opt/klaxon`, `/etc/klaxon/*`, `/var/lib/klaxon/klaxon.db`<br>Windows: `%ProgramData%\Klaxon\{broker.yml,rules.yml,keys.yml,klaxon.db}` | Onboarding via `deploy/setup-broker.sh` (Linux) or `deploy/setup-pc.ps1 -Mode local` (Windows). Upgrades/rollbacks on Linux via `deploy/install-broker.sh --src <dir>`. |
| `renderer/` | Code: `renderer/renderer.py` + `.venv`<br>Config: `%ProgramData%\Klaxon\renderer.yml`<br>Logs: `%ProgramData%\Klaxon\logs\` | Paired via `deploy/setup-pc.ps1`. Streams live alerts and remote acknowledgements from `GET {broker}/v1/events` using `pc.key` (with automatic fallback to `ntfy` SSE when configured against older brokers). |
| `helpers/` | `helpers/alert.sh` (POSIX)<br>`helpers/alert.ps1` (Windows) | Read broker URL from `KLAXON_BROKER`, `~/.klaxon-broker`, or `%ProgramData%\Klaxon\broker.url` (fallback `http://127.0.0.1:8590`). Read bearer key from `KLAXON_KEY_FILE`, `~/.klaxon-key`, or `%ProgramData%\Klaxon\pc.key`. |
| `deploy/probes/` | `/opt/klaxon/probes/` | `call_route_check.py` (hourly no-dial Twilio/webhook check), `silent_route_check.py`, `independent_monitor.py`, `phone_presentation_drill.py`. |

## Configuration

### `broker.yml` (`/etc/klaxon/broker.yml`)

See [deploy/broker.yml.example](deploy/broker.yml.example) for all options:
- **Transport & storage:** `ntfy_enabled` (`true` by default; set `false` for desktop-only deployments without mobile push), `ntfy_url` (supports self-hosted `http://127.0.0.1:2586` or zero-server `https://ntfy.sh` with a private random `ntfy_topic`), `ntfy_token_file`, `discord_webhook_file`, `db_path`, `public_ack_base`.
- **Security:** `token_secret_file` (server-only >=16-char secret signing expiring `kx1.` phone `ack` and `detail` tokens) and `allow_legacy_keys` (`true` during migration, `false` once all `keys.yml` entries carry `roles`).
- **Custom URI schemes:** `allowed_schemes` adds custom desktop URI schemes (beyond `http`, `https`, `mailto`) accepted in `click_url` and Tier-4 action buttons. Mirror the same list in `renderer.yml`.
- **Tier-5 outbound calling (`call:`):**
  - `provider: "twilio"` — dials directly via Twilio's `Calls.json` REST API using inline `<Say>` TwiML (`account_sid_file`, `auth_token_file`, `from_number_file`, `to_number_file`, `voice`).
  - `provider: "webhook"` — posts a JSON call briefing with `Authorization: Bearer <key>` and `Idempotency-Key: klaxon-call-<id>` to `call.url` (`url`, `key_file`, `to_number_file`, `recipient`, `greeting`).

- **Tier-5 follow-up (`escalation:`):** `enabled`, `after_minutes`, and `priority`, the ntfy priority of the `UNACKNOWLEDGED` push. Unset, `priority` is `5` with calls off, so the follow-up is never quieter than the first alert, and `4` with calls on, so a phone that mutes priority 5 in favor of the call still sounds. The degraded no-database push uses the same value.
  - **Upgrades:** the default used to be `4` in every case. The schema 3 migration in `init_db` saves `4` in the `broker_state` table of any database that already existed, and `_apply_saved_defaults` uses it while `broker.yml` has no `escalation.priority`. It is stored in the database because the service may not be able to write to its config directory and the setup scripts rewrite `broker.yml`. A new database gets no saved value.

### `rules.yml` (`/etc/klaxon/rules.yml`)

See [deploy/rules.yml.example](deploy/rules.yml.example):
- `dedupe_window_minutes`: suppresses duplicate alerts sharing a `dedupe_key` when an equal-or-higher effective tier alert was already delivered within the window.
- `quiet_hours`: `{start: "22:00", end: "07:00", demote_4_to: 3}`.
- `rules`: ordered list of `{match: {source, title_contains, title_prefix}, action: {max_tier, min_tier, mute, presentation, group_key, group_key_prefix, operator_override}}`.
  - Setting `presentation: "quiet-persistent"` (with effective tier 3) routes matching alerts to the silent desktop **Waiting for you** panel and groups rows by `group_key` or `group_key_prefix + slug(title_suffix)`.

## Operational details & gotchas

- **Unicode titles in ntfy headers:** HTTPX requires ASCII header values. `publish_ntfy` encodes non-ASCII `Title` headers using RFC 2047 (`=?utf-8?b?...?=`), which ntfy decodes back to readable UTF-8 on clients.
- **Alert ID prefixing:** Broker API responses and database rows use bare hex IDs (e.g. `d5cab5c4e50e`), while ntfy tags carry `kx-<id>`. The renderer strips `kx-` before calling `/v1/ack/<id>`.
- **Rich Tier-4 card hydration:** When an alert carries `items` or `actions`, the broker adds tag `kx-rich` to the ntfy message. Upon receiving `kx-rich` over SSE (or during startup backlog sync), the desktop renderer fetches `GET /v1/alerts/<id>` to render interactive item rows and HTTP action buttons, and persists per-item completion via `POST /v1/alerts/<id>/items/<item_id>`.
- **Windows `winsound` concurrency:** `winsound.PlaySound` supports one active sound per process; the renderer suppresses the Tier-4 chime while a Tier-5 siren loop is active, and stops the siren loop automatically after `siren_timeout_seconds` while keeping the Tier-5 window visible until acknowledged.
- **Line endings when deploying from Windows to Linux:** `.gitattributes` pins `*.sh`, `*.service`, and `requirements.txt` to LF. When archiving from a Windows checkout, pass `git -c core.autocrlf=false -c core.eol=lf archive` so systemd unit files never receive CRLF arguments.
- **Service account override:** `deploy/install-broker.sh` defaults to `User=klaxon` and accepts `--service-user <user>` (or `KLAXON_SERVICE_USER=<user>`) to preserve an existing host service user across upgrades and rollbacks.
