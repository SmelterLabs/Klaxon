# Call Uncertainty & At-Most-Once Dialing

**Rule:** Once an outbound Tier-5 call request may have reached Twilio or the configured voice webhook, Klaxon never redials automatically on a guess. The broker retries only when transport or HTTP status proves the provider did not accept the call. Every other failure settles as *ambiguous*: no redial, an immediate audible mobile escalation push goes out instead, `/v1/health` reports it under `ambiguous_calls`, and acknowledging the alert retires the leg.

## Outbox Policy (`broker/outbox.py`)

| Mechanism | Behavior |
|---|---|
| `Policy(ambiguous_on_crash=True)` | Commits `dispatched_at` before invoking the call adapter. If the broker process crashes mid-request, startup recovery marks the leg `ambiguous` rather than retrying. A crash before `dispatched_at` recovers as `retry`. |
| `Policy(strict_retry=True)` | Only `Outcome.NOT_SENT` returns a dispatched call leg to `retry`. Any `Outcome.RETRY` or unhandled exception settles as `ambiguous` (`"not proven unsent, not retried"`). |
| `Outcome.NOT_SENT` | Proof that no call was accepted before failure. Retried with backoff using the stable idempotency key `klaxon-call-<alert_id>`. |
| `Outcome.AMBIGUOUS` | Never retried automatically; triggers immediate Tier-5 mobile escalation. |
| `Outbox.cancel(...)` | Acknowledging the alert cancels any pending, retrying, or ambiguous call leg. |

## Reply Classification (`place_call` in `broker/klaxon_broker.py`)

Both `_place_twilio_call` and `_place_webhook_call` classify outcomes into three return values (`True` -> `SENT`, `False` -> `NOT_SENT`, `None` -> `AMBIGUOUS`):

| Transport / HTTP result | Return | Outbox outcome |
|---|---|---|
| Twilio `200`/`201` with non-empty `sid`, or webhook `200` with `{"ok": true}` | `True` | `SENT` |
| `ConnectError`, `ConnectTimeout`, `PoolTimeout`, `UnsupportedProtocol`, `LocalProtocolError` (failed before bytes left host) | `False` | `NOT_SENT` |
| HTTP `400`, `401`, `403`, `404`, `405`, `408`, `410`, `413`, `415`, `422`, `425`, `429` (rejected before placing a call) | `False` | `NOT_SENT` |
| `ReadTimeout`, `ReadError`, `WriteTimeout`, `WriteError`, `RemoteProtocolError` (connection failed after bytes were sent) | `None` | `AMBIGUOUS` |
| Any HTTP `5xx` or `409`, malformed `200` body, or webhook `{"ok": false}` | `None` | `AMBIGUOUS` |

## Additional Non-Redial Boundaries

1. **Legacy schema migration (`_backfill_legacy_legs`):** When upgrading an older pre-outbox SQLite database, a recent unacknowledged Tier-5 alert receives a `sent` call leg only if `delivered` explicitly recorded `call`. Any `call-FAILED`, `call-UNCONFIRMED`, or empty record migrates as `ambiguous` so migration cannot trigger surprise redials.
2. **Database outage admission:** If SQLite is unavailable when a Tier-5 alert arrives, the broker cannot check `request_id` or `dedupe_key` to distinguish a new emergency from a producer retry. The broker therefore withholds the phone call (`call-WITHHELD`, `durable: false`) and immediately sends the Tier-5 push at the audible escalation priority plus Discord.
