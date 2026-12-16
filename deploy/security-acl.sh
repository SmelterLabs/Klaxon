#!/bin/bash
# Klaxon Linux Host & ACL Hardening Tool
# Usage:
#   ./deploy/security-acl.sh [--dry-run | --apply] [--user USER]
#
# - Restricts permissions on /etc/klaxon to <user>:<user> 0700/0600
# - Verifies and restricts /var/lib/klaxon/klaxon.db to 0600
# - Initializes server-only token secret (/etc/klaxon/token-secret) if absent
# - Reports world/group-accessible files before hardening

set -euo pipefail

MODE="--dry-run"
SERVICE_USER="${KLAXON_SERVICE_USER:-klaxon}"
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run|--apply)
            MODE="$1"; shift ;;
        --user)
            SERVICE_USER="$2"; shift 2 ;;
        *)
            echo "Usage: $0 [--dry-run | --apply] [--user USER]" >&2
            exit 2 ;;
    esac
done

OWNER="${SERVICE_USER}:${SERVICE_USER}"
CONFIG_DIR="${KLAXON_CONFIG_DIR:-/etc/klaxon}"
DATA_DIR="${KLAXON_DATA_DIR:-/var/lib/klaxon}"
CODE_DIR="${KLAXON_APP_DIR:-/opt/klaxon}"
TOKEN_SECRET_FILE="$CONFIG_DIR/token-secret"

echo "=== Klaxon Host ACL Hardening ($MODE, owner=$OWNER) ==="

check_permissions() {
    local target="$1"
    local expected_perms="$2"
    local expected_owner="$3"

    if [ ! -e "$target" ]; then
        echo "  [-] $target: does not exist (skip)"
        return 0
    fi

    local current_perms current_owner
    current_perms=$(stat -c "%a" "$target" 2>/dev/null || stat -f "%Lp" "$target" 2>/dev/null)
    current_owner=$(stat -c "%U:%G" "$target" 2>/dev/null || stat -f "%Su:%Sg" "$target" 2>/dev/null)

    echo "  [*] $target: current=$current_owner $current_perms | expected=$expected_owner $expected_perms"

    if [ "$current_perms" != "$expected_perms" ] || [ "$current_owner" != "$expected_owner" ]; then
        if [ "$MODE" = "--apply" ]; then
            echo "      -> Fixing permissions on $target..."
            sudo chown "$expected_owner" "$target"
            sudo chmod "$expected_perms" "$target"
        else
            echo "      -> [DRY-RUN] Would run: sudo chown $expected_owner $target && sudo chmod $expected_perms $target"
        fi
    else
        echo "      -> OK: already compliant."
    fi
}

echo "1. Checking directory boundaries..."
check_permissions "$CONFIG_DIR" "700" "$OWNER"
check_permissions "$DATA_DIR" "700" "$OWNER"
check_permissions "$CODE_DIR" "755" "$OWNER"

echo "2. Checking configuration and credential files..."
if [ -d "$CONFIG_DIR" ]; then
    for file in "$CONFIG_DIR"/*; do
        [ -f "$file" ] || continue
        check_permissions "$file" "600" "$OWNER"
    done
fi

echo "3. Checking SQLite database permissions..."
if [ -f "$DATA_DIR/klaxon.db" ]; then
    check_permissions "$DATA_DIR/klaxon.db" "600" "$OWNER"
fi

echo "4. Checking server-only token secret..."
SECRET_CHANGED=0
if [ ! -f "$TOKEN_SECRET_FILE" ]; then
    echo "  [-] $TOKEN_SECRET_FILE missing."
    if [ "$MODE" = "--apply" ]; then
        echo "      -> Generating cryptographically random 32-byte (64 hex) secret..."
        sudo bash -c "umask 077; openssl rand -hex 32 > '$TOKEN_SECRET_FILE'"
        sudo chown "$OWNER" "$TOKEN_SECRET_FILE"
        sudo chmod 600 "$TOKEN_SECRET_FILE"
        echo "      -> Created $TOKEN_SECRET_FILE with mode 0600"
        SECRET_CHANGED=1
    else
        echo "      -> [DRY-RUN] Would generate new 32-byte secret in $TOKEN_SECRET_FILE (mode 0600, $OWNER)"
    fi
else
    check_permissions "$TOKEN_SECRET_FILE" "600" "$OWNER"
fi

echo "5. Wiring token secret into broker configuration..."
BROKER_YML="$CONFIG_DIR/broker.yml"
if [ -f "$BROKER_YML" ]; then
    if grep -q '^[[:space:]]*token_secret_file:' "$BROKER_YML"; then
        echo "  [*] $BROKER_YML already references token_secret_file."
    elif [ "$MODE" = "--apply" ]; then
        echo "token_secret_file: $TOKEN_SECRET_FILE" | sudo tee -a "$BROKER_YML" >/dev/null
        sudo chown "$OWNER" "$BROKER_YML"
        sudo chmod 600 "$BROKER_YML"
        echo "  [*] Added token_secret_file: $TOKEN_SECRET_FILE to $BROKER_YML"
        SECRET_CHANGED=1
    else
        echo "  [!] $BROKER_YML has no token_secret_file entry."
        echo "      -> [DRY-RUN] Would append: token_secret_file: $TOKEN_SECRET_FILE"
    fi
else
    echo "  [-] $BROKER_YML does not exist (skip)"
fi

if [ "$MODE" = "--apply" ] && [ "$SECRET_CHANGED" = "1" ]; then
    echo "  [!] Broker restart needed for the token secret change to take effect:"
    echo "      sudo systemctl restart klaxon-broker"
fi

echo "=== ACL Hardening Complete ($MODE) ==="
