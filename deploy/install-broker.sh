#!/bin/bash
# Klaxon broker install and deploy script for Linux hosts. Idempotent; re-run to redeploy code.
# Supports production deploys (/tmp/klaxon-deploy -> /opt/klaxon),
# offline/non-root staged installs (--staged / --stage-dir DIR), and
# --rollback to restore the prior code snapshot while preserving config & DB.
set -euo pipefail

SRC="${KLAXON_DEPLOY_SRC:-/tmp/klaxon-deploy}"
STAGE_ROOT="${KLAXON_STAGE_ROOT:-}"
APP_DIR="${KLAXON_APP_DIR:-}"
CONFIG_DIR="${KLAXON_CONFIG_DIR:-}"
DATA_DIR="${KLAXON_DATA_DIR:-}"
SYSTEMD_DIR="${KLAXON_SYSTEMD_DIR:-}"
SERVICE_USER="${KLAXON_SERVICE_USER:-klaxon}"
NTFY_USER="${KLAXON_NTFY_USER:-$SERVICE_USER}"
CLI_APP_DIR=""
CLI_CONFIG_DIR=""
CLI_DATA_DIR=""
CLI_SYSTEMD_DIR=""
STAGED="${KLAXON_STAGED:-0}"
ROLLBACK="${KLAXON_ROLLBACK:-0}"
ROLLBACK_ID="${KLAXON_ROLLBACK_ID:-}"

NO_SUDO="${KLAXON_NO_SUDO:-}"
NO_CHOWN="${KLAXON_NO_CHOWN:-}"
SKIP_VENV="${KLAXON_SKIP_VENV:-}"
SKIP_SERVICES="${KLAXON_SKIP_SERVICES:-}"
SKIP_NTFY="${KLAXON_SKIP_NTFY:-}"
SKIP_HEALTHCHECK="${KLAXON_SKIP_HEALTHCHECK:-}"
SKIP_SYNTAX_CHECK="${KLAXON_SKIP_SYNTAX_CHECK:-0}"

usage() {
  cat <<'EOF'
Usage: install-broker.sh [OPTIONS]

Options:
  --src DIR             Source directory (flat deploy dir or repo root). Default: /tmp/klaxon-deploy
  --stage-dir DIR       Stage into DIR/{opt/klaxon,etc/klaxon,var/lib/klaxon,etc/systemd/system} (implies --staged)
  --app-dir DIR         Target application directory (default: /opt/klaxon)
  --config-dir DIR      Target config directory (default: /etc/klaxon)
  --data-dir DIR        Target data directory (default: /var/lib/klaxon)
  --systemd-dir DIR     Target systemd unit directory (default: /etc/systemd/system)
  --service-user USER   Linux account owning /opt/klaxon, /etc/klaxon, /var/lib/klaxon (default: klaxon)
  --staged              Offline/unprivileged mode: skip sudo, chown, pip/venv, ntfy, systemctl, curl
  --rollback [ID]       Restore prior code snapshot (default: latest) while preserving config & DB
  -h, --help            Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --src)
      SRC="$2"; shift 2 ;;
    --stage-dir)
      STAGE_ROOT="$2"; STAGED=1; shift 2 ;;
    --app-dir)
      CLI_APP_DIR="$2"; shift 2 ;;
    --config-dir)
      CLI_CONFIG_DIR="$2"; shift 2 ;;
    --data-dir)
      CLI_DATA_DIR="$2"; shift 2 ;;
    --systemd-dir)
      CLI_SYSTEMD_DIR="$2"; shift 2 ;;
    --service-user)
      SERVICE_USER="$2"; shift 2 ;;
    --staged)
      STAGED=1; shift ;;
    --rollback)
      ROLLBACK=1
      if [ $# -gt 1 ] && [[ "${2:-}" != --* ]]; then
        ROLLBACK_ID="$2"; shift 2
      else
        shift
      fi
      ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

OWNER="${SERVICE_USER}:${SERVICE_USER}"

if [ -n "$STAGE_ROOT" ]; then
  STAGED=1
  APP_DIR="${CLI_APP_DIR:-$STAGE_ROOT/opt/klaxon}"
  CONFIG_DIR="${CLI_CONFIG_DIR:-$STAGE_ROOT/etc/klaxon}"
  DATA_DIR="${CLI_DATA_DIR:-$STAGE_ROOT/var/lib/klaxon}"
  SYSTEMD_DIR="${CLI_SYSTEMD_DIR:-$STAGE_ROOT/etc/systemd/system}"
else
  APP_DIR="${CLI_APP_DIR:-${APP_DIR:-/opt/klaxon}}"
  CONFIG_DIR="${CLI_CONFIG_DIR:-${CONFIG_DIR:-/etc/klaxon}}"
  DATA_DIR="${CLI_DATA_DIR:-${DATA_DIR:-/var/lib/klaxon}}"
  SYSTEMD_DIR="${CLI_SYSTEMD_DIR:-${SYSTEMD_DIR:-/etc/systemd/system}}"
fi

if [ "$STAGED" = "1" ]; then
  NO_SUDO="${NO_SUDO:-1}"
  NO_CHOWN="${NO_CHOWN:-1}"
  SKIP_VENV="${SKIP_VENV:-1}"
  SKIP_SERVICES="${SKIP_SERVICES:-1}"
  SKIP_NTFY="${SKIP_NTFY:-1}"
  SKIP_HEALTHCHECK="${SKIP_HEALTHCHECK:-1}"
else
  NO_SUDO="${NO_SUDO:-0}"
  NO_CHOWN="${NO_CHOWN:-0}"
  SKIP_VENV="${SKIP_VENV:-0}"
  SKIP_SERVICES="${SKIP_SERVICES:-0}"
  SKIP_NTFY="${SKIP_NTFY:-0}"
  SKIP_HEALTHCHECK="${SKIP_HEALTHCHECK:-0}"
fi

run_priv() {
  if [ "$NO_SUDO" = "1" ] || [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

find_python() {
  local cand
  for cand in "${KLAXON_PYTHON:-}" python3 python; do
    [ -n "$cand" ] || continue
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c "import sys; raise SystemExit(0)" >/dev/null 2>&1; then
        echo "$cand"
        return 0
      fi
    fi
  done
  return 1
}

PY_BIN="$(find_python || true)"

to_python_path() {
  local p="$1"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$p"
  else
    printf '%s\n' "$p"
  fi
}

gen_hex24() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  elif [ -n "$PY_BIN" ]; then
    "$PY_BIN" -c "import secrets; print(secrets.token_hex(24))"
  else
    echo "ERROR: neither openssl nor python available to generate keys" >&2
    exit 1
  fi
}

is_excluded_module_name() {
  local name="$1"
  case "$name" in
    test_*.py|*_test.py|conftest.py|*_acceptance.py|*_probe.py|_tk_compat.py)
      return 0 ;;
    security-migrate-keys.py|security_*.py|setup.py)
      return 0 ;;
    *.bak-*)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

is_excluded_pkg_dir() {
  local name="$1"
  case "$name" in
    __pycache__|tests|test|probes|venv|.venv|backups|backup-*|*.egg-info|.git)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

discover_installed_runtime_files() {
  local base="$1"
  [ -d "$base" ] || return 0

  local f name d dname sub
  for f in "$base"/*.py; do
    [ -e "$f" ] || continue
    name="$(basename "$f")"
    if ! is_excluded_module_name "$name"; then
      printf '%s\n' "$name"
    fi
  done

  for d in "$base"/*/; do
    [ -d "$d" ] || continue
    d="${d%/}"
    dname="$(basename "$d")"
    if is_excluded_pkg_dir "$dname"; then
      continue
    fi
    if [ -f "$d/__init__.py" ]; then
      while IFS= read -r sub; do
        printf '%s\n' "${sub#$base/}"
      done < <(find "$d" -type f -name '*.py' ! -path '*/__pycache__/*' | LC_ALL=C sort)
    fi
  done

  if [ -f "$base/requirements.txt" ]; then
    printf '%s\n' "requirements.txt"
  fi
  if [ -f "$base/.install-manifest" ]; then
    printf '%s\n' ".install-manifest"
  fi
}

perform_rollback() {
  local backup_root="$APP_DIR/backups"
  local snap_id="$ROLLBACK_ID"

  if [ -z "$snap_id" ] && [ -f "$backup_root/latest" ]; then
    snap_id="$(tr -d '[:space:]' < "$backup_root/latest")"
  fi
  if [ -z "$snap_id" ] && [ -d "$backup_root" ]; then
    local d
    for d in "$backup_root"/*/; do
      [ -d "$d" ] || continue
      snap_id="$(basename "${d%/}")"
    done
  fi
  if [ -z "$snap_id" ] || [ ! -d "$backup_root/$snap_id/code" ]; then
    echo "ERROR: no rollback snapshot found in $backup_root" >&2
    exit 1
  fi

  local snap_dir="$backup_root/$snap_id"
  echo "=== rollback ($snap_id) ==="

  if [ -f "$snap_dir/new-files.txt" ] && [ -f "$snap_dir/previous-files.txt" ]; then
    local rel
    while IFS= read -r rel; do
      [ -n "$rel" ] || continue
      case "$rel" in
        /*|*..*) continue ;;
      esac
      if ! grep -Fxq "$rel" "$snap_dir/previous-files.txt"; then
        rm -f "$APP_DIR/$rel"
      fi
    done < "$snap_dir/new-files.txt"
  fi

  local had_manifest=0
  while IFS= read -r src_file; do
    local rel="${src_file#$snap_dir/code/}"
    if [ "$rel" = ".install-manifest" ]; then
      had_manifest=1
    fi
    mkdir -p "$APP_DIR/$(dirname "$rel")"
    cp -p "$src_file" "$APP_DIR/$rel.tmp"
    mv -f "$APP_DIR/$rel.tmp" "$APP_DIR/$rel"
  done < <(find "$snap_dir/code" -type f | LC_ALL=C sort)

  if [ "$had_manifest" = "0" ] && [ -f "$snap_dir/previous-files.txt" ]; then
    grep '\.py$' "$snap_dir/previous-files.txt" | LC_ALL=C sort -u > "$APP_DIR/.install-manifest" || true
  fi

  if [ -s "$snap_dir/pip-freeze.txt" ]; then
    if [ -x "$APP_DIR/venv/bin/pip" ]; then
      echo "restoring venv dependencies from pip freeze snapshot"
      "$APP_DIR/venv/bin/pip" install -q -r "$snap_dir/pip-freeze.txt"
    else
      echo "ERROR: snapshot has a pip freeze but $APP_DIR/venv/bin/pip is missing; cannot restore dependencies" >&2
      exit 1
    fi
  fi

  if [ -f "$snap_dir/klaxon-broker.service" ]; then
    run_priv mkdir -p "$SYSTEMD_DIR"
    run_priv cp "$snap_dir/klaxon-broker.service" "$SYSTEMD_DIR/klaxon-broker.service"
    run_priv chmod 644 "$SYSTEMD_DIR/klaxon-broker.service"
  fi

  if [ "$NO_CHOWN" != "1" ]; then
    run_priv chown -R "$OWNER" "$APP_DIR"
  fi

  if [ "$SKIP_SERVICES" != "1" ]; then
    run_priv systemctl daemon-reload
    run_priv systemctl restart klaxon-broker
    sleep 3
    systemctl is-active --quiet klaxon-broker
    if [ "$SKIP_HEALTHCHECK" != "1" ]; then
      HEALTH_JSON="$(curl -sf http://127.0.0.1:8590/v1/health || true)"
      echo "$HEALTH_JSON"
      if ! printf '%s' "$HEALTH_JSON" | grep -q '"healthy"[[:space:]]*:[[:space:]]*true'; then
        echo "ERROR: rolled-back broker did not report healthy=true" >&2
        exit 1
      fi
    fi
  fi

  echo "=== ROLLBACK DONE ($snap_id) ==="
}

if [ "$ROLLBACK" = "1" ]; then
  perform_rollback
  exit 0
fi

# ------------------------------------------------------------------ resolve source
CODE_SRC=""
REQ_FILE=""
UNIT_SRC=""
LAYOUT=""

if [ -f "$SRC/klaxon_broker.py" ]; then
  LAYOUT="flat"
  CODE_SRC="$SRC"
  REQ_FILE="$SRC/requirements.txt"
  UNIT_SRC="$SRC/klaxon-broker.service"
elif [ -f "$SRC/broker/klaxon_broker.py" ]; then
  LAYOUT="repo"
  CODE_SRC="$SRC/broker"
  if [ -f "$SRC/broker/requirements.txt" ]; then
    REQ_FILE="$SRC/broker/requirements.txt"
  else
    REQ_FILE="$SRC/requirements.txt"
  fi
  if [ -f "$SRC/deploy/klaxon-broker.service" ]; then
    UNIT_SRC="$SRC/deploy/klaxon-broker.service"
  else
    UNIT_SRC="$SRC/klaxon-broker.service"
  fi
else
  echo "ERROR: klaxon_broker.py not found in $SRC or $SRC/broker" >&2
  exit 1
fi

for req in klaxon_broker.py click_targets.py; do
  if [ ! -f "$CODE_SRC/$req" ]; then
    echo "ERROR: required broker module missing: $CODE_SRC/$req" >&2
    exit 1
  fi
done

if [ ! -f "$UNIT_SRC" ]; then
  echo "ERROR: required systemd unit missing: $UNIT_SRC" >&2
  exit 1
fi

if [ "$SKIP_VENV" != "1" ] && [ ! -f "$REQ_FILE" ]; then
  echo "ERROR: requirements.txt missing: $REQ_FILE" >&2
  exit 1
fi

# ------------------------------------------------------------------ discover candidate modules
CANDIDATE_MODULES=()
add_module() {
  local rel="$1"
  local existing
  if [ ${#CANDIDATE_MODULES[@]} -gt 0 ]; then
    for existing in "${CANDIDATE_MODULES[@]}"; do
      if [ "$existing" = "$rel" ]; then
        return 0
      fi
    done
  fi
  CANDIDATE_MODULES+=("$rel")
}

# Core + known candidate modules (outbox, access_policy, routing adapters)
for mod in klaxon_broker.py click_targets.py outbox.py access_policy.py \
           routing_adapter.py routing.py routing_adapters.py call_adapter.py \
           delivery_adapter.py adapters.py; do
  if [ -f "$CODE_SRC/$mod" ]; then
    add_module "$mod"
  fi
done

for f in "$CODE_SRC"/*.py; do
  [ -f "$f" ] || continue
  name="$(basename "$f")"
  if ! is_excluded_module_name "$name"; then
    add_module "$name"
  fi
done

for d in "$CODE_SRC"/*/; do
  [ -d "$d" ] || continue
  d="${d%/}"
  dname="$(basename "$d")"
  if is_excluded_pkg_dir "$dname"; then
    continue
  fi
  if [ -f "$d/__init__.py" ]; then
    while IFS= read -r sub; do
      sub_name="$(basename "$sub")"
      if ! is_excluded_module_name "$sub_name"; then
        add_module "${sub#$CODE_SRC/}"
      fi
    done < <(find "$d" -type f -name '*.py' ! -path '*/__pycache__/*' | LC_ALL=C sort)
  fi
done

IFS=$'\n' CANDIDATE_MODULES=($(printf '%s\n' "${CANDIDATE_MODULES[@]}" | LC_ALL=C sort -u))
unset IFS

if [ "$SKIP_SYNTAX_CHECK" != "1" ] && [ -n "$PY_BIN" ]; then
  SYNTAX_TARGETS=()
  for rel in "${CANDIDATE_MODULES[@]}"; do
    SYNTAX_TARGETS+=("$(to_python_path "$CODE_SRC/$rel")")
  done
  "$PY_BIN" -c 'import pathlib, sys
for p in sys.argv[1:]:
    compile(pathlib.Path(p).read_text(encoding="utf-8"), p, "exec")' "${SYNTAX_TARGETS[@]}"
fi

echo "=== dirs ==="
run_priv mkdir -p "$APP_DIR" "$CONFIG_DIR" "$DATA_DIR" "$SYSTEMD_DIR"
if [ "$NO_CHOWN" != "1" ]; then
  run_priv chown "$OWNER" "$APP_DIR" "$DATA_DIR"
fi

echo "=== backup (rollback snapshot, before touching the venv) ==="
PREV_FILES=()
while IFS= read -r prev; do
  [ -n "$prev" ] || continue
  PREV_FILES+=("$prev")
done < <(discover_installed_runtime_files "$APP_DIR")

if [ ${#PREV_FILES[@]} -gt 0 ] || [ -f "$SYSTEMD_DIR/klaxon-broker.service" ]; then
  BACKUP_ROOT="$APP_DIR/backups"
  run_priv mkdir -p "$BACKUP_ROOT"
  SNAP_BASE="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  SNAP_ID="$SNAP_BASE"
  SEQ=1
  while [ -e "$BACKUP_ROOT/$SNAP_ID" ]; do
    SNAP_ID="${SNAP_BASE}-${SEQ}"
    SEQ=$((SEQ + 1))
  done
  SNAP_DIR="$BACKUP_ROOT/$SNAP_ID"
  run_priv mkdir -p "$SNAP_DIR/code"
  if [ "$NO_CHOWN" != "1" ]; then
    run_priv chown "$(id -u):$(id -g)" "$SNAP_DIR" "$SNAP_DIR/code"
  fi

  : > "$SNAP_DIR/previous-files.txt"
  for prev in "${PREV_FILES[@]:-}"; do
    [ -n "$prev" ] || continue
    printf '%s\n' "$prev" >> "$SNAP_DIR/previous-files.txt"
    mkdir -p "$SNAP_DIR/code/$(dirname "$prev")"
    cp -p "$APP_DIR/$prev" "$SNAP_DIR/code/$prev"
  done

  : > "$SNAP_DIR/new-files.txt"
  for rel in "${CANDIDATE_MODULES[@]}"; do
    printf '%s\n' "$rel" >> "$SNAP_DIR/new-files.txt"
  done
  if [ -f "$REQ_FILE" ]; then
    printf '%s\n' "requirements.txt" >> "$SNAP_DIR/new-files.txt"
  fi

  if [ -x "$APP_DIR/venv/bin/pip" ]; then
    "$APP_DIR/venv/bin/pip" freeze > "$SNAP_DIR/pip-freeze.txt"
  else
    : > "$SNAP_DIR/pip-freeze.txt"
  fi

  if [ -f "$SYSTEMD_DIR/klaxon-broker.service" ]; then
    cp -p "$SYSTEMD_DIR/klaxon-broker.service" "$SNAP_DIR/klaxon-broker.service"
  fi

  {
    echo "snapshot_id=$SNAP_ID"
    echo "created_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "layout=$LAYOUT"
    echo "source=$CODE_SRC"
  } > "$SNAP_DIR/snapshot.meta"

  printf '%s\n' "$SNAP_ID" > "$BACKUP_ROOT/latest.tmp"
  mv -f "$BACKUP_ROOT/latest.tmp" "$BACKUP_ROOT/latest"
  echo "snapshot saved: $SNAP_DIR"
else
  echo "fresh install (no prior code to snapshot)"
fi

echo "=== venv + deps ==="
if [ "$SKIP_VENV" != "1" ]; then
  [ -d "$APP_DIR/venv" ] || "${PY_BIN:-python3}" -m venv "$APP_DIR/venv"
  "$APP_DIR/venv/bin/pip" install -q -r "$REQ_FILE"
else
  echo "skipped (staged/no-network mode)"
fi

echo "=== code ==="
for rel in "${CANDIDATE_MODULES[@]}"; do
  mkdir -p "$APP_DIR/$(dirname "$rel")"
  cp "$CODE_SRC/$rel" "$APP_DIR/$rel.tmp"
  mv -f "$APP_DIR/$rel.tmp" "$APP_DIR/$rel"
  echo "packaged: $rel"
done

if [ -f "$REQ_FILE" ]; then
  cp "$REQ_FILE" "$APP_DIR/requirements.txt.tmp"
  mv -f "$APP_DIR/requirements.txt.tmp" "$APP_DIR/requirements.txt"
fi

printf '%s\n' "${CANDIDATE_MODULES[@]}" > "$APP_DIR/.install-manifest.tmp"
mv -f "$APP_DIR/.install-manifest.tmp" "$APP_DIR/.install-manifest"

if [ "$NO_CHOWN" != "1" ]; then
  run_priv chown -R "$OWNER" "$APP_DIR"
fi

echo "=== config (create-if-absent only) ==="
if [ ! -f "$CONFIG_DIR/broker.yml" ]; then
  run_priv tee "$CONFIG_DIR/broker.yml" >/dev/null <<EOF
ntfy_url: "http://127.0.0.1:2586"
ntfy_topic: "klaxon"
ntfy_token_file: "$CONFIG_DIR/ntfy-token"
discord_webhook_file: "$CONFIG_DIR/discord-webhook"
db_path: "$DATA_DIR/klaxon.db"
public_ack_base: "https://alerts.example.com/kx"
# allowed_schemes: ["discord"]
# call:
#   enabled: true
#   provider: "twilio"   # "twilio" or "webhook"
#   account_sid_file: "$CONFIG_DIR/twilio-account-sid"
#   auth_token_file: "$CONFIG_DIR/twilio-auth-token"
#   from_number_file: "$CONFIG_DIR/twilio-from-number"
#   to_number_file: "$CONFIG_DIR/call-to-number"
# redelivery:
#   enabled: true
#   interval_seconds: 30
#   window_minutes: 60
#   max_attempts: 20
#   min_spacing_seconds: 60
# escalation:
#   enabled: true
#   after_minutes: 3
#   priority: 5   # when unset: 5 with calls off, 4 with calls on
EOF
fi
if [ ! -f "$CONFIG_DIR/rules.yml" ]; then
  run_priv tee "$CONFIG_DIR/rules.yml" >/dev/null <<'EOF'
# Klaxon routing rules. Applied after the sender's declared severity, in order:
# per-source cap (keys.yml) -> rules below (all matching rules apply in file order)
# -> quiet-hours demotion (tier 4 only; tier 5 always fires) -> dedupe suppression.
dedupe_window_minutes: 30
# quiet_hours:
#   start: "22:00"
#   end: "07:00"
#   demote_4_to: 3
rules: []
# examples:
#   - match: {source: "collector"}
#     action: {max_tier: 3}
#   - match: {title_contains: "outage"}
#     action: {min_tier: 4}
#   - match: {source: "noisy-job"}
#     action: {mute: true}
EOF
fi
if [ ! -f "$CONFIG_DIR/keys.yml" ]; then
  K_WS="$(gen_hex24)"
  K_SV="$(gen_hex24)"
  K_RN="$(gen_hex24)"
  (
    umask 077
    run_priv tee "$CONFIG_DIR/keys.yml" >/dev/null <<EOF
keys:
  - {key: "$K_WS", source: "workstation", max_tier: 5, roles: ["publisher", "renderer"]}
  - {key: "$K_SV", source: "server",      max_tier: 5, roles: ["publisher"]}
  - {key: "$K_RN", source: "renderer",    max_tier: 1, roles: ["renderer"]}
EOF
  )
fi

echo "=== ntfy token for broker (create-if-absent, retry when empty) ==="
if [ "$SKIP_NTFY" != "1" ]; then
  NEEDS_LOCAL_NTFY_TOKEN=1
  if [ -f "$CONFIG_DIR/broker.yml" ]; then
    if run_priv grep -Eq '^[[:space:]]*ntfy_enabled:[[:space:]]*false' "$CONFIG_DIR/broker.yml" 2>/dev/null; then
      NEEDS_LOCAL_NTFY_TOKEN=0
    elif ! run_priv grep -Eq '^[[:space:]]*ntfy_token_file:' "$CONFIG_DIR/broker.yml" 2>/dev/null; then
      NEEDS_LOCAL_NTFY_TOKEN=0
    fi
  fi
  if [ "$NEEDS_LOCAL_NTFY_TOKEN" = "1" ]; then
    EXISTING_TOKEN=""
    if [ -f "$CONFIG_DIR/ntfy-token" ]; then
      EXISTING_TOKEN="$(tr -d '[:space:]' < "$CONFIG_DIR/ntfy-token" || true)"
    fi
    if [ -z "$EXISTING_TOKEN" ]; then
      TOKEN_VAL="$(ntfy token add --label klaxon-broker "$NTFY_USER" 2>/dev/null | grep -o 'tk_[A-Za-z0-9_]*' || true)"
      if [ -n "$TOKEN_VAL" ]; then
        (
          umask 077
          printf '%s\n' "$TOKEN_VAL" | run_priv tee "$CONFIG_DIR/ntfy-token" >/dev/null
        )
      else
        echo "ERROR: ntfy token creation failed (empty token); refusing to write an empty token file" >&2
        echo "ERROR: fix the ntfy CLI/user and re-run this installer; the broker was NOT restarted with a new token" >&2
        exit 1
      fi
    fi
    echo "ntfy token bytes: $(run_priv wc -c < "$CONFIG_DIR/ntfy-token")"
  else
    echo "skipped (local ntfy token not required by broker.yml)"
  fi
else
  echo "skipped (staged/no-services mode)"
fi

if [ "$NO_CHOWN" != "1" ]; then
  run_priv chown -R "$OWNER" "$CONFIG_DIR"
fi
run_priv chmod 700 "$CONFIG_DIR"
run_priv find "$CONFIG_DIR" -type f -exec chmod 600 {} +

echo "=== unit ==="
if [ "$SERVICE_USER" = "klaxon" ]; then
  run_priv cp "$UNIT_SRC" "$SYSTEMD_DIR/klaxon-broker.service"
else
  sed "s/^User=klaxon$/User=${SERVICE_USER}/; s/^Group=klaxon$/Group=${SERVICE_USER}/" "$UNIT_SRC" | run_priv tee "$SYSTEMD_DIR/klaxon-broker.service" >/dev/null
fi
run_priv chmod 644 "$SYSTEMD_DIR/klaxon-broker.service"
if [ "$SKIP_SERVICES" != "1" ]; then
  ACTIVATION_OK=1
  run_priv systemctl daemon-reload
  run_priv systemctl enable klaxon-broker
  if ! run_priv systemctl restart klaxon-broker; then
    ACTIVATION_OK=0
  fi
  sleep 3
  if [ "$ACTIVATION_OK" = "1" ] && ! systemctl is-active --quiet klaxon-broker; then
    ACTIVATION_OK=0
  fi
  if [ "$ACTIVATION_OK" = "1" ] && [ "$SKIP_HEALTHCHECK" != "1" ]; then
    HEALTH_JSON="$(curl -sf http://127.0.0.1:8590/v1/health || true)"
    echo "$HEALTH_JSON"
    if ! printf '%s' "$HEALTH_JSON" | grep -q '"healthy"[[:space:]]*:[[:space:]]*true'; then
      echo "ERROR: /v1/health did not report healthy=true" >&2
      ACTIVATION_OK=0
    fi
  fi
  if [ "$ACTIVATION_OK" != "1" ]; then
    echo "ERROR: new broker failed to start or is unhealthy; rolling back automatically" >&2
    perform_rollback
    echo "ERROR: install failed; previous broker restored from snapshot, review the failure before retrying" >&2
    exit 1
  fi
else
  echo "skipped systemctl/healthcheck (staged/no-services mode)"
fi
echo "=== DONE ==="
