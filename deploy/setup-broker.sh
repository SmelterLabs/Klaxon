#!/bin/bash
# Klaxon turnkey broker onboarding for Linux hosts (interactive or non-interactive).
#
# Interactive:
#   bash deploy/setup-broker.sh
#
# Non-interactive (for AI agents or automation):
#   bash deploy/setup-broker.sh --advertise-url http://192.168.1.50:8590 --mobile ntfy-sh --yes
#
# Offline staged verification (no root/systemd/network):
#   bash deploy/setup-broker.sh --stage-dir /tmp/klaxon-stage --advertise-url http://10.0.0.5:8590 --mobile ntfy-sh --yes
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

ADVERTISE_URL=""
PUBLIC_ACK_BASE=""
MOBILE_MODE=""          # auto | ntfy-sh | local-ntfy | custom | none
NTFY_URL=""
NTFY_TOPIC=""
NTFY_TOKEN=""
DISCORD_WEBHOOK=""
ENABLE_TWILIO=0
TWILIO_SID=""
TWILIO_TOKEN=""
TWILIO_FROM=""
CALL_TO=""
SERVICE_USER=""
STAGE_DIR=""
ASSUME_YES=0
INSTALL_SKILL=1
SKILL_DIR="${KLAXON_SKILL_DIR:-}"

usage() {
  cat <<'EOF'
Usage: setup-broker.sh [OPTIONS]

Turnkey Klaxon broker installer. Generates keys, writes /etc/klaxon/*, installs
the systemd service and local alert.sh helper, verifies /v1/health, and prints
the one-line Windows PC pairing command.

Options:
  --advertise-url URL     Broker URL reachable from workstations (e.g. http://192.168.1.50:8590)
  --public-ack-base URL   Optional HTTPS base for mobile STOP/Dismiss buttons
  --mobile MODE           Mobile push mode: auto | ntfy-sh | local-ntfy | custom | none
  --ntfy-url URL          Custom ntfy server URL (used with --mobile custom)
  --ntfy-topic TOPIC      Custom ntfy topic name
  --ntfy-token TOKEN      Optional ntfy bearer token (for custom ntfy servers)
  --discord-webhook URL   Optional Discord webhook URL for durable full-text alert logs
  --twilio-sid SID        Optional Twilio Account SID (enables Tier-5 phone calls)
  --twilio-token TOKEN    Twilio Auth Token
  --twilio-from E164      Twilio caller number in E.164 (e.g. +15550100001)
  --call-to E164          Recipient phone number in E.164 (e.g. +15550100002)
  --service-user USER     Linux service user (defaults to current operator user)
  --stage-dir DIR         Offline staged directory (skips sudo/systemd/network)
  --skill-dir DIR         Optional target skills root directory for klaxon-alert
  --no-skill              Skip installing skills/klaxon-alert into ~/.claude/skills and ~/.agents/skills
  -y, --yes               Non-interactive mode (accept defaults for omitted prompts)
  -h, --help              Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --advertise-url)   ADVERTISE_URL="$2"; shift 2 ;;
    --public-ack-base) PUBLIC_ACK_BASE="$2"; shift 2 ;;
    --mobile)          MOBILE_MODE="$2"; shift 2 ;;
    --ntfy-url)        NTFY_URL="$2"; shift 2 ;;
    --ntfy-topic)      NTFY_TOPIC="$2"; shift 2 ;;
    --ntfy-token)      NTFY_TOKEN="$2"; shift 2 ;;
    --discord-webhook) DISCORD_WEBHOOK="$2"; shift 2 ;;
    --twilio-sid)      TWILIO_SID="$2"; ENABLE_TWILIO=1; shift 2 ;;
    --twilio-token)    TWILIO_TOKEN="$2"; ENABLE_TWILIO=1; shift 2 ;;
    --twilio-from)     TWILIO_FROM="$2"; ENABLE_TWILIO=1; shift 2 ;;
    --call-to)         CALL_TO="$2"; shift 2 ;;
    --service-user)    SERVICE_USER="$2"; shift 2 ;;
    --stage-dir)       STAGE_DIR="$2"; shift 2 ;;
    --skill-dir)       SKILL_DIR="$2"; shift 2 ;;
    --no-skill)        INSTALL_SKILL=0; shift ;;
    -y|--yes)          ASSUME_YES=1; shift ;;
    -h|--help)         usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

gen_hex() {
  local bytes="${1:-24}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    python3 -c "import secrets; print(secrets.token_hex($bytes))"
  fi
}

detect_default_host() {
  local ip=""
  if command -v tailscale >/dev/null 2>&1; then
    ip="$(tailscale ip -4 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  fi
  if [ -z "$ip" ] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  printf '%s' "${ip:-127.0.0.1}"
}

OPERATOR_USER="${SUDO_USER:-$(id -un)}"
if [ -z "$SERVICE_USER" ]; then
  if [ "$OPERATOR_USER" != "root" ]; then
    SERVICE_USER="$OPERATOR_USER"
  else
    SERVICE_USER="klaxon"
  fi
fi

if [ -n "$STAGE_DIR" ]; then
  CONFIG_DIR="$STAGE_DIR/etc/klaxon"
  DATA_DIR="$STAGE_DIR/var/lib/klaxon"
  OP_HOME="$STAGE_DIR/home/$OPERATOR_USER"
  NO_SUDO=1
else
  CONFIG_DIR="/etc/klaxon"
  DATA_DIR="/var/lib/klaxon"
  OP_HOME="$(eval echo "~$OPERATOR_USER")"
  NO_SUDO=0
fi

run_priv() {
  if [ "$NO_SUDO" = "1" ] || [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

DEFAULT_HOST="$(detect_default_host)"
DEFAULT_URL="http://${DEFAULT_HOST}:8590"

if [ -z "$ADVERTISE_URL" ]; then
  if [ "$ASSUME_YES" = "1" ]; then
    ADVERTISE_URL="$DEFAULT_URL"
  else
    echo ""
    echo "=== Klaxon Broker Setup ==="
    read -r -p "1) Broker URL workstations should connect to [$DEFAULT_URL]: " ans
    ADVERTISE_URL="${ans:-$DEFAULT_URL}"
  fi
fi
ADVERTISE_URL="${ADVERTISE_URL%/}"

LOCAL_NTFY_UP=0
if [ -z "$STAGE_DIR" ] && command -v curl >/dev/null 2>&1 && command -v ntfy >/dev/null 2>&1; then
  if curl -sf http://127.0.0.1:2586/v1/health >/dev/null 2>&1; then
    LOCAL_NTFY_UP=1
  fi
fi

if [ -z "$MOBILE_MODE" ]; then
  if [ "$ASSUME_YES" = "1" ]; then
    MOBILE_MODE="auto"
  else
    echo ""
    echo "2) Mobile phone notifications (via the free ntfy iOS/Android app):"
    if [ "$LOCAL_NTFY_UP" = "1" ]; then
      echo "   [1] Local ntfy server detected on 127.0.0.1:2586 (Recommended)"
      echo "   [2] Public ntfy.sh with a private random topic (zero server setup)"
      echo "   [3] Desktop popups only (disable mobile push for now)"
      echo "   [4] Custom ntfy server URL"
      read -r -p "   Choice [1]: " mchoice
      case "${mchoice:-1}" in
        1) MOBILE_MODE="local-ntfy" ;;
        2) MOBILE_MODE="ntfy-sh" ;;
        3) MOBILE_MODE="none" ;;
        4) MOBILE_MODE="custom" ;;
        *) MOBILE_MODE="local-ntfy" ;;
      esac
    else
      echo "   [1] Instant mobile push via ntfy.sh with a private random topic (Recommended — no server setup)"
      echo "   [2] Desktop popups only (disable mobile push for now)"
      echo "   [3] Custom self-hosted ntfy server URL"
      read -r -p "   Choice [1]: " mchoice
      case "${mchoice:-1}" in
        1) MOBILE_MODE="ntfy-sh" ;;
        2) MOBILE_MODE="none" ;;
        3) MOBILE_MODE="custom" ;;
        *) MOBILE_MODE="ntfy-sh" ;;
      esac
    fi
  fi
fi

if [ "$MOBILE_MODE" = "auto" ]; then
  if [ "$LOCAL_NTFY_UP" = "1" ]; then
    MOBILE_MODE="local-ntfy"
  else
    MOBILE_MODE="ntfy-sh"
  fi
fi

if [ "$MOBILE_MODE" = "custom" ] && [ "$ASSUME_YES" != "1" ]; then
  [ -n "$NTFY_URL" ] || read -r -p "   Custom ntfy server URL (e.g. https://ntfy.example.com): " NTFY_URL
  [ -n "$NTFY_TOPIC" ] || read -r -p "   ntfy topic [klaxon]: " NTFY_TOPIC
  NTFY_TOPIC="${NTFY_TOPIC:-klaxon}"
  [ -n "$NTFY_TOKEN" ] || read -r -p "   ntfy bearer token (optional, Enter to skip): " NTFY_TOKEN
fi

if [ "$ASSUME_YES" != "1" ] && [ -z "$DISCORD_WEBHOOK" ]; then
  echo ""
  read -r -p "3) Optional Discord webhook URL for full alert history (Enter to skip): " DISCORD_WEBHOOK
fi

if [ "$ASSUME_YES" != "1" ] && [ "$ENABLE_TWILIO" = "0" ]; then
  echo ""
  read -r -p "4) Configure Twilio Voice for Tier-5 emergency phone calls now? [y/N]: " tw_ans
  case "${tw_ans:-N}" in
    y|Y|yes|YES)
      ENABLE_TWILIO=1
      read -r -p "   Twilio Account SID: " TWILIO_SID
      read -r -s -p "   Twilio Auth Token: " TWILIO_TOKEN; echo ""
      read -r -p "   Twilio From number (E.164, e.g. +15550100001): " TWILIO_FROM
      read -r -p "   Your phone number to call (E.164, e.g. +15550100002): " CALL_TO
      ;;
  esac
fi

if [ -z "$STAGE_DIR" ] && [ "$SERVICE_USER" = "klaxon" ] && ! id -u klaxon >/dev/null 2>&1; then
  run_priv useradd --system --home-dir /var/lib/klaxon --shell /usr/sbin/nologin klaxon
fi

run_priv mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$OP_HOME/.local/bin"

# Preserve existing workstation & server keys on re-run; generate fresh ones on first run.
WORKSTATION_KEY=""
SERVER_KEY=""
if run_priv test -f "$CONFIG_DIR/keys.yml"; then
  EXISTING_KEYS="$(run_priv python3 - "$CONFIG_DIR/keys.yml" <<'PY' || true
import re, sys
text = open(sys.argv[1], encoding='utf-8').read()
ws = sv = ''
for line in text.splitlines():
    km = re.search(r'key:\s*["\x27]?([A-Za-z0-9_-]+)', line)
    sm = re.search(r'source:\s*["\x27]?([A-Za-z0-9_-]+)', line)
    if km and sm:
        if sm.group(1) in ('workstation', 'pc') and not ws:
            ws = km.group(1)
        elif sm.group(1) == 'server' and not sv:
            sv = km.group(1)
print(f'{ws}|{sv}')
PY
)"
  WORKSTATION_KEY="${EXISTING_KEYS%%|*}"
  SERVER_KEY="${EXISTING_KEYS#*|}"
fi

if [ -z "$WORKSTATION_KEY" ] || [ -z "$SERVER_KEY" ]; then
  WORKSTATION_KEY="$(gen_hex 24)"
  SERVER_KEY="$(gen_hex 24)"
  (
    umask 077
    run_priv tee "$CONFIG_DIR/keys.yml" >/dev/null <<EOF
keys:
  - {key: "$WORKSTATION_KEY", source: "workstation", max_tier: 5, roles: ["publisher", "renderer"]}
  - {key: "$SERVER_KEY",      source: "server",      max_tier: 5, roles: ["publisher"]}
EOF
  )
fi

if ! run_priv test -f "$CONFIG_DIR/token-secret"; then
  (
    umask 077
    printf '%s\n' "$(gen_hex 32)" | run_priv tee "$CONFIG_DIR/token-secret" >/dev/null
  )
fi

NTFY_ENABLED_YAML="true"
NTFY_TOKEN_LINE=""
case "$MOBILE_MODE" in
  none)
    NTFY_ENABLED_YAML="false"
    NTFY_URL=""
    NTFY_TOPIC="klaxon"
    ;;
  local-ntfy)
    NTFY_URL="http://127.0.0.1:2586"
    NTFY_TOPIC="${NTFY_TOPIC:-klaxon}"
    NTFY_TOKEN_LINE="ntfy_token_file: \"$CONFIG_DIR/ntfy-token\""
    ;;
  ntfy-sh)
    NTFY_URL="https://ntfy.sh"
    if [ -z "$NTFY_TOPIC" ] && run_priv test -f "$CONFIG_DIR/broker.yml"; then
      NTFY_TOPIC="$(run_priv sed -n 's/^ntfy_topic:[[:space:]]*"\(klaxon-[a-z0-9]*\)".*/\1/p' "$CONFIG_DIR/broker.yml" | head -n 1 || true)"
    fi
    NTFY_TOPIC="${NTFY_TOPIC:-klaxon-$(gen_hex 12)}"
    ;;
  custom)
    NTFY_URL="${NTFY_URL%/}"
    NTFY_TOPIC="${NTFY_TOPIC:-klaxon}"
    if [ -n "$NTFY_TOKEN" ]; then
      (
        umask 077
        printf '%s\n' "$NTFY_TOKEN" | run_priv tee "$CONFIG_DIR/ntfy-token" >/dev/null
      )
      NTFY_TOKEN_LINE="ntfy_token_file: \"$CONFIG_DIR/ntfy-token\""
    fi
    ;;
  *)
    echo "ERROR: invalid --mobile mode: $MOBILE_MODE" >&2
    exit 2
    ;;
esac

if [ -n "$DISCORD_WEBHOOK" ]; then
  (
    umask 077
    printf '%s\n' "$DISCORD_WEBHOOK" | run_priv tee "$CONFIG_DIR/discord-webhook" >/dev/null
  )
fi

CALL_YAML="call:
  enabled: false"
if [ "$ENABLE_TWILIO" = "1" ] && [ -n "$TWILIO_SID" ] && [ -n "$TWILIO_TOKEN" ] && [ -n "$TWILIO_FROM" ] && [ -n "$CALL_TO" ]; then
  (
    umask 077
    printf '%s\n' "$TWILIO_SID"   | run_priv tee "$CONFIG_DIR/twilio-account-sid" >/dev/null
    printf '%s\n' "$TWILIO_TOKEN" | run_priv tee "$CONFIG_DIR/twilio-auth-token" >/dev/null
    printf '%s\n' "$TWILIO_FROM"  | run_priv tee "$CONFIG_DIR/twilio-from-number" >/dev/null
    printf '%s\n' "$CALL_TO"      | run_priv tee "$CONFIG_DIR/call-to-number" >/dev/null
  )
  CALL_YAML="call:
  enabled: true
  provider: \"twilio\"
  account_sid_file: \"$CONFIG_DIR/twilio-account-sid\"
  auth_token_file: \"$CONFIG_DIR/twilio-auth-token\"
  from_number_file: \"$CONFIG_DIR/twilio-from-number\"
  to_number_file: \"$CONFIG_DIR/call-to-number\""
fi

if [ -z "$PUBLIC_ACK_BASE" ]; then
  case "$ADVERTISE_URL" in
    https://*) PUBLIC_ACK_BASE="$ADVERTISE_URL" ;;
  esac
fi

(
  umask 077
  run_priv tee "$CONFIG_DIR/broker.yml" >/dev/null <<EOF
ntfy_enabled: $NTFY_ENABLED_YAML
ntfy_url: "$NTFY_URL"
ntfy_topic: "$NTFY_TOPIC"
${NTFY_TOKEN_LINE:+$NTFY_TOKEN_LINE
}discord_webhook_file: "$CONFIG_DIR/discord-webhook"
db_path: "$DATA_DIR/klaxon.db"
public_ack_base: "$PUBLIC_ACK_BASE"
token_secret_file: "$CONFIG_DIR/token-secret"
allow_legacy_keys: false
allowed_schemes: []
action_routes: []
$CALL_YAML
EOF
)

INSTALL_ARGS=("--src" "$REPO_ROOT" "--service-user" "$SERVICE_USER")
if [ -n "$STAGE_DIR" ]; then
  INSTALL_ARGS+=("--stage-dir" "$STAGE_DIR")
fi
bash "$SCRIPT_DIR/install-broker.sh" "${INSTALL_ARGS[@]}"

# Configure local CLI helper for the operator user.
cp "$REPO_ROOT/helpers/alert.sh" "$OP_HOME/.local/bin/alert.sh"
chmod 755 "$OP_HOME/.local/bin/alert.sh"
printf '%s\n' "http://127.0.0.1:8590" > "$OP_HOME/.klaxon-broker"
(
  umask 077
  printf '%s\n' "$SERVER_KEY" > "$OP_HOME/.klaxon-key"
)
if [ "$NO_SUDO" != "1" ] && [ "$(id -u)" -eq 0 ] && [ "$OPERATOR_USER" != "root" ]; then
  chown "$OPERATOR_USER:$OPERATOR_USER" "$OP_HOME/.local/bin/alert.sh" "$OP_HOME/.klaxon-broker" "$OP_HOME/.klaxon-key"
fi

if [ "$INSTALL_SKILL" = "1" ] && [ -f "$REPO_ROOT/skills/klaxon-alert/SKILL.md" ]; then
  for sroot in "$OP_HOME/.claude/skills" "$OP_HOME/.agents/skills"; do
    if [ -d "$(dirname "$sroot")" ]; then
      mkdir -p "$sroot/klaxon-alert"
      cp "$REPO_ROOT/skills/klaxon-alert/SKILL.md" "$sroot/klaxon-alert/SKILL.md"
      if [ "$NO_SUDO" != "1" ] && [ "$(id -u)" -eq 0 ] && [ "$OPERATOR_USER" != "root" ]; then
        chown -R "$OPERATOR_USER:$OPERATOR_USER" "$sroot/klaxon-alert"
      fi
    fi
  done
  if [ -n "$SKILL_DIR" ]; then
    mkdir -p "$SKILL_DIR/klaxon-alert"
    cp "$REPO_ROOT/skills/klaxon-alert/SKILL.md" "$SKILL_DIR/klaxon-alert/SKILL.md"
  fi
fi

echo ""
echo "======================================================================"
echo "  Klaxon Broker Ready"
echo "======================================================================"
echo "  Broker URL:    $ADVERTISE_URL"
echo "  Local helper:  ~/.local/bin/alert.sh 3 \"Service check: ok\" \"All systems nominal\""
if [ "$MOBILE_MODE" = "ntfy-sh" ]; then
  echo ""
  echo "  Mobile phone setup (15 seconds):"
  echo "    1. Install the free 'ntfy' app on iOS or Android"
  echo "    2. Subscribe to topic:  $NTFY_TOPIC"
elif [ "$MOBILE_MODE" = "local-ntfy" ] || [ "$MOBILE_MODE" = "custom" ]; then
  echo ""
  echo "  Mobile phone setup:"
  echo "    Subscribe the ntfy app to server $NTFY_URL, topic: $NTFY_TOPIC"
fi
echo ""
echo "  Pair your Windows PC (run this inside a Klaxon checkout on Windows):"
echo "    powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1 -Mode remote -BrokerUrl \"$ADVERTISE_URL\" -Key \"$WORKSTATION_KEY\" -Yes"
echo "======================================================================"
