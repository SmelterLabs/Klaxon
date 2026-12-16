# Route verification and producer receipts

The helpers and the probes in this note are the producer side of admission.
They do not decide that a phone rang, and they do not send a drill by themselves.

## Helper receipt

`helpers/alert.sh` and `helpers/alert.ps1` keep the existing command line.
The shell helper is `SEVERITY TITLE [BODY] [CLICK_URL]`. The PowerShell helper
is `-Severity`, `-Title`, and the optional `-Body`, `-ClickUrl`, `-DedupeKey`,
and `-Retries`. `-RequestId` is an added optional switch. Callers that omit it
do not change.

Each invocation chooses one `request_id` and sends that same value on every
retry. `-RequestId` wins, then `KLAXON_REQUEST_ID`, then a generated UUID.
The id is 1–128 characters from `[A-Za-z0-9._:-]`. The posted JSON is the
existing object plus `request_id`. A broker that does not know the field
ignores it.

| Exit | Meaning | Retry |
|---|---|---|
| 0 | Confirmed durable acceptance, or a legacy 2xx body that has an `id` and no `durable` field | Stop |
| 1 | Not accepted. A 4xx other than 429, or every attempt failed before a connection existed | 429 and "never connected" retry; other 4xx do not |
| 2 | Degraded receipt. The broker set `durable` to false | Do not retry |
| 3 | Ambiguous transport after the retry budget. The alert may already be stored | Same `request_id` was already reused |

Confirmed durable means a JSON object with `durable: true`, a non-empty string
`id`, a boolean `suppressed`, and a `delivered` array of strings. `delivered`
may be `["pending"]` or empty. That is admission, not proof that ntfy, the PC,
or the phone accepted anything.

`durable: false` is a degraded receipt even when an id is present. The helper
prints the broker body and exits 2. It does not infer durability from
`db-FAILED`. Old brokers do not send `durable`; a 2xx body with an id still
exits 0 so current callers keep working until admission receipts are deployed.

Ambiguous covers timeout, empty reply, connection reset, a 5xx, and a 2xx body
that is not a complete receipt. The final stdout line is only:

```json
{"outcome":"ambiguous","durable":false,"id":null,"suppressed":false,"delivered":[],"request_id":"<id>"}
```

Stdout on exit 0 or 2 is the broker body. The bearer key is not written to
either stream. Stderr still names the title, as the previous helpers did.

`KLAXON_KEY_FILE` overrides the key path (`~/.klaxon-key` or
`%ProgramData%\Klaxon\pc.key`). `KLAXON_BROKER` overrides the broker.
`KLAXON_TIMEOUT` defaults to 15 seconds. `KLAXON_RETRIES` defaults to 3 and
still means "retry while the attempt number is less than or equal to this
value". `KLAXON_RETRY_DELAY` is the initial backoff in seconds (default 2,
doubling, cap 8).

## Silent route check

`deploy/probes/silent_route_check.py` is inert unless `KLAXON_PROBE_ENABLE=1`.
Inert mode prints `mode: inert` and does not open a socket.

When enabled it requires `KLAXON_PROBE_BROKER`. Loopback is allowed. Any other
host is refused unless `KLAXON_PROBE_ALLOW_REMOTE=1`. A URL with a username or
password is always refused. There is no built-in production host.

The check is `GET /v1/health`. It adds `POST /v1/route-check` with exactly
`{"mode":"silent"}` only when `KLAXON_PROBE_SILENT_POST=1`. It never publishes
an alert. If route-check is missing, the result is `route_check_supported:
false` and the probe stops. A 404 is not turned into a real alert.

`KLAXON_PROBE_KEY_FILE` is optional. When set, the file is sent as a bearer
token and is not copied into the result. `KLAXON_PROBE_STATE` is an optional
JSON file. A successful silent post stores `last_ok` and `last_success_unix`.
A failure does not move `last_success_unix`. The file has no alert content.

`ntfy_accepting` means the broker could see ntfy. It does not mean a phone
showed a notification.

## Independent monitor

`deploy/probes/independent_monitor.py` is the client a separate scheduler runs.
It is inert unless `KLAXON_MONITOR_ENABLE=1`. It then requires
`KLAXON_MONITOR_HEALTH_URL` (the full health URL, not a host baked into the
script). The same loopback and credential rules apply, with
`KLAXON_MONITOR_ALLOW_REMOTE`.

A connection failure sets `broker_up` false and exits 1. The broker cannot be
the only reporter of its own death. A local `KLAXON_PROBE_STATE` clock is
still reported as `seconds_since_route_check` when the broker is down.

Exit 0 means the health endpoint returned 200 and `healthy` was not false.
Exit 1 means the broker is down, the status was not 200, or `healthy` is
false. Exit 2 means the monitor was pointed at a bad or forbidden URL.

The metrics object is an allowlist. Anything else in the health document,
including titles, bodies, tokens, and phone numbers, is dropped. Counts must
be non-negative numbers. `counts_by_source` keeps only lowercase source tokens
(`^[a-z0-9_.:-]{1,32}$`) mapped to counts. `admitted_by_tier` keeps tiers 1–5.
Bools are not treated as counts. Ages may be fractional. Null means the broker
did not report that fact, not that the fact is zero.

| Metric | Read from |
|---|---|
| `broker_up` | whether this monitor got an HTTP response |
| `healthy`, `db_ok`, `ntfy_accepting` | `healthy`, `db` / `db_ok`, `ntfy` / `ntfy_accepting` |
| `open_unacked_t5`, `failed_deliveries_1h`, `awaiting_redelivery` | same names |
| `expired_critical_retries` | that name, or `expired_retries` |
| `oldest_outstanding_critical_s` | same name |
| `renderer_heartbeat_age_s` | that name, or `last_renderer_heartbeat_age_s` |
| `suppressed_1h`, `acked_1h`, `admitted_1h` | same names |
| `admitted_by_tier`, `counts_by_source` | filtered maps |
| `redelivery_enabled`, `escalation_enabled` | same names |
| `seconds_since_route_check` | local probe state when present, otherwise the health field |

Redirects are not followed, so a health URL cannot send the bearer token to
another host. Contract names: `klaxon.silent_route_check.v1`,
`klaxon.independent_monitor.v1`, `klaxon.phone_presentation_drill.v1`.

## Phone presentation with the PC unavailable

Notify acceptance is not phone presentation. A call request is not an answered
call. A green health document is not either of those things.

Do this only under a separate, explicit approval. The programs in
`deploy/probes/` will not do it for you. `phone_presentation_drill.py` exits 2
until `KLAXON_DRILL_APPROVED=1` and `KLAXON_DRILL_APPROVAL_REF` is a short
token (`[A-Za-z0-9._:-]{1,64}`). With those set, it prints a checklist and
exits 0. It still does not open a socket, publish, or place a call.
`proves_phone_presentation` stays false.

The human check:

1. Record the approval reference outside Klaxon. Do not record a title, body,
   key, token, or phone number.
2. Pick one scheduled window.
3. Make the PC path unavailable and show that it is unavailable. Either the
   renderer heartbeat age is past the threshold you agreed, or the
   `KlaxonRenderer` logon task is stopped. Write down
   `pc_unavailable_confirmed`.
4. Leave the current phone fallback in place. Do not remove it until this
   drill has passed while the PC path is unavailable.
5. A person sends one approved audible drill to the agreed recipient. That
   send is not this probe and not an unattended agent.
6. On the phone itself, confirm the notification is visible and audible and
   that the STOP action is present. A PC popup is not evidence. Write down
   `phone_observed`.
7. Keep the record to `approval_ref`, `window`, `pc_unavailable_confirmed`,
   and `phone_observed`.
8. If the phone does not present it, leave production routing as it is.

## Limits

- The broker's route-check endpoint is not part of this seat. Until it exists,
  an enabled silent post records that the endpoint is unsupported.
- Tests talk to loopback mocks only. Nothing here is a live phone check.
- The helper default broker URL is unchanged when `KLAXON_BROKER` is unset.
  The probes refuse to guess a host.
- Exit 0 from a helper does not mean the phone or the PC showed the alert.
