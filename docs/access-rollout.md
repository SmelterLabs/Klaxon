# Klaxon Access Controls, RBAC, and Hardening

Klaxon enforces least-privilege credential boundaries across publishers, desktop renderers, mobile push actions, and detail links (`broker/access_policy.py`).

---

## 1. Security Model

1. **Role-Based API Keys (`keys.yml`):**
   - **`publisher`**: `publish` only (`POST /v1/alert`), bounded by per-key `max_tier`. Cannot read alert history or acknowledge alerts.
   - **`renderer`**: `read` and `ack` only (`GET /v1/alerts*`, `POST /v1/ack/*`, `POST /v1/alerts/*/items/*`, `POST /v1/renderer/heartbeat`). Cannot publish alerts.
   - **`admin` / `operator`**: `publish`, `read`, `ack`, `admin`.
2. **Scoped Expiring Notification Tokens (`kx1.`):**
   - Mobile `STOP ALARM` / `Dismiss` buttons and `/v1/detail/{id}` links never embed reusable API keys when `token_secret_file` (or `KLAXON_TOKEN_SECRET`) is configured.
   - Format: `kx1.<purpose>.<alert_id>.<exp_epoch>.<hmac_sha256_signature>`
   - `purpose=ack` tokens expire after 48 hours and can only acknowledge their bound `alert_id`.
   - `purpose=detail` tokens expire after 7 days and can only render the escaped HTML report for their bound `alert_id`.
3. **Final Tier Hard-Cap & Mandatory Tier-5 Acknowledgement:**
   - Routing rules in `rules.yml` cannot elevate an alert above its caller's `max_tier` unless the rule explicitly sets `operator_override: true` (`enforce_tier_hard_cap`).
   - Effective Tier-5 alerts always enforce `ack_required: true` (`t5-ack-mandatory-override`), ensuring unacknowledged emergency escalation cannot be bypassed.

---

## 2. Dual-Mode Migration (`allow_legacy_keys`)

To allow zero-downtime upgrades on existing installations:
- While `allow_legacy_keys: true` (default) is set in `broker.yml`, a `keys.yml` entry with no `roles` or `permissions` field retains legacy rights (`publish`, `read`, `ack`).
- Once all keys carry explicit roles, set `allow_legacy_keys: false` in `broker.yml` so unannotated keys receive zero permissions.

### Migrating `keys.yml`

```bash
# Preview role assignments
python deploy/security-migrate-keys.py --dry-run

# Apply with automatic timestamped backup
python deploy/security-migrate-keys.py --migrate

# Verify strict-mode compliance
python deploy/security-migrate-keys.py --verify

# Roll back if needed
python deploy/security-migrate-keys.py --rollback
```

---

## 3. Host & Service Hardening

### Linux Broker Host (`deploy/security-acl.sh`)

Restricts `/etc/klaxon` and `/var/lib/klaxon` to `0700` and all secret files and `klaxon.db` to `0600` owned by the service account (`klaxon` by default, or `--user <service-user>`), and generates a 32-byte random `/etc/klaxon/token-secret` if absent:

```bash
./deploy/security-acl.sh --dry-run
./deploy/security-acl.sh --apply
```

### Systemd Sandboxing (`deploy/security-service-hardening.service`)

Provides drop-in or replacement unit isolation (`NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ReadOnlyPaths=/opt/klaxon`, `ReadWritePaths=/var/lib/klaxon`, `--no-access-log`).

### Windows Renderer Host (`deploy/security-acl-windows.ps1`)

Strips inherited `BUILTIN\Users` read permissions from `%ProgramData%\Klaxon\pc.key` and `renderer.yml`, leaving access strictly to `SYSTEM`, `Administrators`, and the interactive desktop user:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\security-acl-windows.ps1 -DryRun
powershell -ExecutionPolicy Bypass -File .\deploy\security-acl-windows.ps1 -Apply
```
