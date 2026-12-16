"""Migration tool for Klaxon credentials and least-privilege RBAC roles.

Usage:
  python deploy/security-migrate-keys.py --dry-run [--keys-file PATH]
  python deploy/security-migrate-keys.py --migrate [--keys-file PATH]
  python deploy/security-migrate-keys.py --verify [--keys-file PATH]
  python deploy/security-migrate-keys.py --rollback [--keys-file PATH]

Upgrades keys.yml schema to include explicit least-privilege roles and permissions:
- Publishers receive 'publisher' role (publish-only)
- Renderer receives 'renderer' role (read, ack only; cannot publish)
- Admin/operator keys receive 'admin' role
- Supports dry-run inspection, verification, and safe rollback
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

try:
    from broker.access_policy import (
        PERM_ACK,
        PERM_ADMIN,
        PERM_PUBLISH,
        PERM_READ,
        AccessPolicy,
    )
except ImportError:
    AccessPolicy = None  # type: ignore


DEFAULT_KEYS_PATH = Path(os.environ.get("KLAXON_CONFIG_DIR", "/etc/klaxon")) / "keys.yml"


def load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def write_yaml_secure(path: Path, data: dict[str, Any]) -> None:
    temp_path = path.with_suffix(".tmp")
    content = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    temp_path.write_text(content, encoding="utf-8")
    try:
        temp_path.chmod(0o600)
    except OSError:
        pass
    temp_path.replace(path)


def plan_migration(current_data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Analyze current keys and produce migrated configuration with audit notes."""
    migrated: dict[str, Any] = {"keys": []}
    audit_notes: list[str] = []

    raw_keys = current_data.get("keys", [])
    if not raw_keys:
        audit_notes.append("No keys found in keys.yml.")
        return migrated, audit_notes

    for idx, entry in enumerate(raw_keys):
        source = entry.get("source", "unknown")
        max_tier = int(entry.get("max_tier", 3))
        new_entry = dict(entry)

        if "roles" not in new_entry:
            if source == "renderer":
                new_entry["roles"] = ["renderer"]
                new_entry["permissions"] = [PERM_READ, PERM_ACK]
                audit_notes.append(
                    f"Key #{idx} (source={source!r}): assigned role 'renderer' (permissions: read, ack; cannot publish)."
                )
            elif source in ("admin", "operator"):
                new_entry["roles"] = ["admin"]
                new_entry["permissions"] = [PERM_PUBLISH, PERM_READ, PERM_ACK, PERM_ADMIN]
                audit_notes.append(
                    f"Key #{idx} (source={source!r}): assigned role 'admin' (all permissions)."
                )
            else:
                new_entry["roles"] = ["publisher"]
                new_entry["permissions"] = [PERM_PUBLISH]
                audit_notes.append(
                    f"Key #{idx} (source={source!r}): assigned role 'publisher' (permission: publish-only; max_tier={max_tier})."
                )
        else:
            audit_notes.append(f"Key #{idx} (source={source!r}): already annotated with roles {new_entry['roles']}.")

        migrated["keys"].append(new_entry)

    return migrated, audit_notes


def run_verify(keys_path: Path) -> bool:
    """Verify that keys.yml is compliant with AccessPolicy."""
    print(f"[*] Verifying keys configuration at: {keys_path}")
    data = load_yaml(keys_path)
    keys = data.get("keys", [])
    if not keys:
        print("[!] No keys found in configuration.")
        return False

    if AccessPolicy is None:
        print("[!] AccessPolicy could not be imported.")
        return False

    policy = AccessPolicy(keys_config=keys, allow_legacy_keys=False)
    compliant = True

    for entry in keys:
        key = entry.get("key")
        source = entry.get("source")
        caller = policy._keys_by_token.get(key)
        if not caller:
            print(f"[-] Key for source {source!r} failed to load.")
            compliant = False
            continue

        print(
            f"  [+] Source: {str(source):12s} | Roles: {sorted(caller.roles)} | "
            f"Permissions: {sorted(caller.permissions)} | MaxTier: {caller.max_tier}"
        )
        if source == "renderer" and PERM_PUBLISH in caller.permissions:
            print("  [!] VIOLATION: renderer has publish permission!")
            compliant = False
        if "publisher" in caller.roles and "admin" not in caller.roles and (
            PERM_READ in caller.permissions or PERM_ACK in caller.permissions
        ):
            print(f"  [!] VIOLATION: publisher {source} has read/ack permission!")
            compliant = False

    if compliant:
        print("[OK] All keys adhere strictly to least-privilege policy.")
    else:
        print("[FAIL] Compliance violations detected.")
    return compliant


def pre_migration_path(keys_path: Path) -> Path:
    return keys_path.with_name(f"{keys_path.name}.pre-migration.bak")


def unique_backup_path(keys_path: Path) -> Path:
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    candidate = keys_path.with_name(f"{keys_path.name}.bak-{timestamp}")
    seq = 1
    while candidate.exists():
        candidate = keys_path.with_name(f"{keys_path.name}.bak-{timestamp}-{seq}")
        seq += 1
    return candidate


def run_rollback(keys_path: Path) -> None:
    marker = pre_migration_path(keys_path)
    if marker.exists():
        print(f"[*] Restoring pre-migration backup: {marker}")
        shutil.copy2(marker, keys_path)
        marker.rename(marker.with_name(marker.name + ".restored"))
        print(f"[OK] Restored {keys_path} from {marker.name}")
        return

    pattern = str(keys_path) + ".bak-*"
    backups = sorted(glob.glob(pattern))
    if not backups:
        print(f"[!] No backup files found matching {pattern}")
        sys.exit(1)

    latest_backup = Path(backups[-1])
    print(f"[*] Restoring from latest backup: {latest_backup}")
    shutil.copy2(latest_backup, keys_path)
    print(f"[OK] Restored {keys_path} from {latest_backup.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Klaxon keys.yml migration & RBAC tooling")
    parser.add_argument("--keys-file", type=Path, default=DEFAULT_KEYS_PATH, help="Path to keys.yml")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dry-run", action="store_true", help="Inspect planned changes without modifying disk")
    group.add_argument("--migrate", action="store_true", help="Apply migration with automatic backup")
    group.add_argument("--verify", action="store_true", help="Validate current keys against AccessPolicy compliance")
    group.add_argument("--rollback", action="store_true", help="Restore the most recent keys.yml backup")

    args = parser.parse_args()
    keys_path = args.keys_file

    if args.rollback:
        run_rollback(keys_path)
        return

    if args.verify:
        success = run_verify(keys_path)
        sys.exit(0 if success else 1)

    if not keys_path.exists():
        print(f"[!] Target keys file {keys_path} does not exist.")
        sys.exit(1)

    current_data = load_yaml(keys_path)
    migrated_data, notes = plan_migration(current_data)

    print("=== Klaxon RBAC Key Migration Plan ===")
    for note in notes:
        print(f"  * {note}")

    if args.dry_run:
        print("\n=== [DRY-RUN] Proposed keys.yml Content ===")
        print(yaml.safe_dump(migrated_data, sort_keys=False, default_flow_style=False))
        print("[DRY-RUN] No changes written to disk.")
    elif args.migrate:
        backup_path = unique_backup_path(keys_path)
        print(f"\n[*] Creating backup at: {backup_path}")
        shutil.copy2(keys_path, backup_path)
        marker = pre_migration_path(keys_path)
        if not marker.exists():
            shutil.copy2(keys_path, marker)
            print(f"[*] Recorded pre-migration original at: {marker}")

        print(f"[*] Writing migrated keys to: {keys_path}")
        write_yaml_secure(keys_path, migrated_data)
        print("[*] Running compliance verification...")
        if not run_verify(keys_path):
            print(
                "[FAIL] Migration written but verification failed; "
                "fix the keys above or run --rollback before restarting the broker."
            )
            sys.exit(1)
        print("[OK] Migration complete and verified.")


if __name__ == "__main__":
    main()
