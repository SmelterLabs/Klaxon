# Klaxon v1 API & Delivery Contract

## Authentication & Roles

All authenticated endpoints require `Authorization: Bearer <token>` (configured in `/etc/klaxon/keys.yml`), except scoped single-alert links (`/v1/detail/{id}?token=...` and `/v1/ack/{id}?action_token=...`) and unauthenticated local health checks (`GET /v1/health`, `POST /v1/route-check`).

| Role | Permissions | Endpoints |
|---|---|---|
| `publisher` | `publish` | `POST /v1/alert` |
| `renderer` | `read`, `ack` | `GET /v1/events`, `GET /v1/alerts`, `GET /v1/alerts/{id}`, `POST /v1/ack/{id}`, `POST /v1/alerts/{id}/items/{item_id}`, `POST /v1/renderer/heartbeat` |
| `admin` / `operator` | `publish`, `read`, `ack`, `admin` | All endpoints |

---

## Broker HTTP Endpoints

### `POST /v1/alert`

```json
{
  "severity": 4,
  "title": "Meeting triage: 3 action items",
  "body": "Review and file proposed tasks.",
  "request_id": "optional-idempotency-id",
  "click_url": "https://tasks.example.com/triage/42",
  "ack_required": false,
  "dedupe_key": "meeting-triage-42",
  "presentation": "default",
  "action_label": "Open Triage",
  "group_key": null,
  "items": [
    {
      "id": "1",
      "text": "Send Q4 architecture summary",
      "meta": "Due: Friday",
      "action": {
        "label": "Create Task",
        "done_label": "✓ Created",
        "url": "https://tasks.example.com/api/promote/1",
        "method": "POST",
        "headers": {},
        "body": {"item": 1},
        "open_result_url": false,
        "close_on_success": false
      }
    }
  ],
  "actions": []
}
```

- `severity`: integer `1`–`5` (required). Values above the caller's `max_tier` are clamped to `max_tier` (`source-cap:<n>`), never rejected.
- `title`: `1`–`200` chars (required). `body`: `<=4000` chars (optional).
- `click_url`: validated against `http`, `https`, `mailto`, plus any extra schemes in `broker.yml: allowed_schemes`.
- `presentation`: `"default"` or `"quiet-persistent"` (applied on effective Tier 3; forces `ack_required: true`). Matching rules in `rules.yml` can also assign `presentation` and `group_key` / `group_key_prefix`.
- `items`: optional list (`<=20`) of interactive rows for Tier-4 desktop cards. `actions`: optional list (`<=4`) of extra footer action buttons.

**Response `200 OK`:**

```json
{
  "id": "d5cab5c4e50e",
  "request_id": "optional-idempotency-id",
  "replayed": false,
  "durable": true,
  "severity_effective": 4,
  "delivered": ["discord-skipped", "ntfy"],
  "legs": {
    "discord": {"state": "skipped", "attempts": 0, "detail": "not configured"},
    "ntfy": {"state": "sent", "attempts": 1, "detail": ""}
  },
  "suppressed": false,
  "rules_applied": [],
  "click_url": "https://tasks.example.com/triage/42",
  "presentation": "default",
  "action_label": "Open Triage",
  "group_key": null
}
```

- **Idempotency:** Repeating `POST /v1/alert` from the same `source` with the same `request_id` returns the stored receipt with `replayed: true` without re-delivering.
- **Database outage degraded mode:** If SQLite cannot commit admission, the broker fans out `ntfy` and `discord` immediately, withholds any Tier-5 phone call (`call-WITHHELD`, `call_withheld: true`) to prevent duplicate calls on producer retries, and returns `durable: false`.
- **Leg status tokens in `delivered`:** `<leg>`, `<leg>-pending`, `<leg>-FAILED`, `<leg>-skipped` (`discord-skipped`, `ntfy-skipped` when `ntfy_enabled: false`), `call-UNCONFIRMED` (ambiguous post-dispatch call outcome), `call-WITHHELD`, `redelivered`, `escalated`.

### `GET /v1/events?since=<seq>`

Authenticated Server-Sent Events stream (`renderer` or `admin` bearer role; scoped single-alert tokens refused) delivering live hydrated `alert`, `ack`, and `item` JSON frames to desktop renderers over the broker's single port and key, with a 256-event in-memory ring buffer for seamless reconnects.

### `POST /v1/ack/{alert_id}`

Acknowledges an alert and cancels any pending/retrying/ambiguous `ntfy`, `call`, or `escalation` outbox legs. Accepts `renderer`/`admin` bearer auth or `?action_token=kx1.ack.<alert_id>...`.

### `POST /v1/alerts/{alert_id}/items/{item_id}`

Records completion of an interactive Tier-4 item row (`completed: bool`, optional `result_url`) so completed buttons survive renderer restarts.

### `GET /v1/alerts?state=open|pending|acked|all&limit=50&cursor=...`

Cursor-paginated alert listing (`limit` up to `500`). `pending` returns unacknowledged, unsuppressed Tier 4, Tier 5, and Tier-3 `quiet-persistent` alerts.

### `GET /v1/alerts/{alert_id}`

Returns the full alert record including parsed `items`, `actions`, and freshly resolved `click_url` / `action_label`.

### `GET /v1/detail/{alert_id}?token=...`

Read-only HTML detail view escaped against XSS, authorized solely for `{alert_id}` by an expiring `kx1.detail.` token (or renderer-key HMAC when no `token_secret` is configured).

### `POST /v1/renderer/heartbeat` & `POST /v1/route-check`

- `POST /v1/renderer/heartbeat` (`renderer` role): records desktop renderer liveness (`renderer_heartbeat_age_s` in `/v1/health`).
- `POST /v1/route-check` with `{"mode": "silent"}`: verifies broker admission and SQLite readability without creating an alert or fanning out.

### `GET /v1/health`

Returns operational counts and booleans only (never alert titles, bodies, keys, or phone numbers): `healthy`, `ntfy`, `db`, `open_unacked_t5`, `failed_deliveries_1h`, `awaiting_redelivery`, `oldest_outstanding_critical_s`, `expired_critical_legs_24h`, `expired_critical_retries`, `ambiguous_calls`, `outbox_active`, `workers_running`, `renderer_heartbeat_age_s`, `seconds_since_route_check`.

---

## Tier-5 Calling & Escalation

- **Twilio Voice (`call.provider: "twilio"`):** `POST {twilio_api_base}/2010-04-01/Accounts/{AccountSid}/Calls.json` with Basic Auth and inline `<Response><Say>` TwiML reading the alert title and body.
- **Custom Webhook (`call.provider: "webhook"`):** `POST {call.url}` with `Authorization: Bearer {call.key}`, `Idempotency-Key: klaxon-call-{alert_id}`, and JSON `{to_number, recipient, purpose, greeting, context_pack}` expecting `200` with `{"ok": true}`.
- **Unacknowledged Escalation:** If an unacknowledged Tier-5 alert's call fails/is ambiguous (immediate) or remains unacknowledged after `escalation.after_minutes` (default `3`), the broker publishes a one-time `UNACKNOWLEDGED: <title>` push at `escalation.priority` (default `5` when `call.enabled` is false, `4` when it is true; an install upgraded from a version that always used `4` keeps `4` until the setting is present).

---

## Producer Helpers & Exit Codes

`helpers/alert.sh` and `helpers/alert.ps1` generate or accept a stable `KLAXON_REQUEST_ID` (`-RequestId` in PowerShell) and reuse it across automatic transport retries so transient disconnects cannot duplicate an alert.

| Exit Code | Meaning |
|---|---|
| `0` | Admitted durably (`durable: true` and non-empty `id`). |
| `1` | Local configuration, key, or validation error (`4xx`). |
| `2` | Transport timeout, network failure, or `5xx` after retries. |
| `3` | Degraded admission (`durable: false`) — delivered once without a database record; callers must not blindly retry without `KLAXON_REQUEST_ID`. |
