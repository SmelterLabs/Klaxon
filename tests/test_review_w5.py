"""Regression tests for deploy and security configuration invariants.

Loopback/temp dirs and fake keys only.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _section(text: str, start: str, end: str | None = None) -> str:
    body = text.split(start, 1)[1]
    return body.split(end, 1)[0] if end else body


class HardenedUnitReachability(unittest.TestCase):
    def test_hardened_unit_does_not_bind_loopback_only(self):
        # Off-host publishers and desktop renderers reach the broker over VPN/LAN;
        # a loopback-only bind breaks every remote client.
        unit = (DEPLOY / "security-service-hardening.service").read_text(encoding="utf-8")
        exec_start = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
        self.assertNotIn("--host 127.0.0.1", exec_start,
                         "hardened unit binds loopback only; remote senders cannot reach the broker")


class KeyMigrationSafety(unittest.TestCase):
    def _write_keys(self, directory: Path, entries: list[dict]) -> Path:
        path = directory / "keys.yml"
        path.write_text(yaml.safe_dump({"keys": entries}), encoding="utf-8")
        return path

    def test_migrate_reports_failure_when_post_migration_verify_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = self._write_keys(Path(tmp), [
                {"key": "fake-renderer-key-123", "source": "renderer",
                 "max_tier": 1, "roles": ["publisher"]}])
            proc = subprocess.run(
                [sys.executable, str(DEPLOY / "security-migrate-keys.py"),
                 "--migrate", "--keys-file", str(keys)],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0,
                                f"migration claimed success despite failed verify:\n{proc.stdout}\n{proc.stderr}")

    def test_rerunning_migrate_preserves_the_pre_migration_backup(self):
        spec = importlib.util.spec_from_file_location("security_migrate_keys_review", DEPLOY / "security-migrate-keys.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            keys = self._write_keys(Path(tmp), [
                {"key": "fake-workstation-key-123", "source": "workstation", "max_tier": 5}])
            argv = ["security-migrate-keys.py", "--migrate", "--keys-file", str(keys)]
            with patch.object(sys, "argv", argv), \
                    patch.object(module.time, "strftime", return_value="20000101-000000"):
                module.main()
                module.main()
            with patch.object(sys, "argv", ["security-migrate-keys.py", "--rollback", "--keys-file", str(keys)]):
                module.main()
            restored = yaml.safe_load(keys.read_text(encoding="utf-8"))["keys"][0]
            self.assertNotIn("roles", restored,
                             "rollback restored the migrated file, not the pre-migration original")


class InstallAndRollback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (DEPLOY / "install-broker.sh").read_text(encoding="utf-8")

    def test_rollback_restores_the_dependency_environment(self):
        body = _section(self.script, "perform_rollback() {", "\nif [ \"$ROLLBACK\"")
        self.assertIn("venv", body, "rollback never rebuilds the venv from the restored requirements")
        self.assertIn("pip", body, "rollback never reinstalls the restored requirements.txt")

    def test_failed_activation_triggers_the_rollback_snapshot(self):
        unit_section = _section(self.script, 'echo "=== unit ==="')
        self.assertIn("perform_rollback", unit_section,
                      "activation failure leaves the new (broken) broker in place; snapshot is manual-only")

    def test_ntfy_token_is_not_written_when_token_creation_fails(self):
        body = _section(self.script, 'echo "=== ntfy token for broker (create-if-absent, retry when empty) ==="', 'echo "=== unit ==="')
        self.assertIn('[ -n "$TOKEN_VAL" ]', body,
                      "script writes TOKEN_VAL to the token file without checking it is non-empty")

    def test_snapshot_directory_is_writable_by_the_writing_user(self):
        body = _section(self.script, 'echo "=== backup (rollback snapshot, before touching the venv) ==="',
                        'echo "=== venv + deps ==="')
        self.assertIn('run_priv chown "$(id -u):$(id -g)" "$SNAP_DIR"', body,
                      "a sudo-created snapshot dir the operator cannot write aborts the install")
        self.assertIn("pip-freeze.txt", body,
                      "snapshot must capture the pip freeze before the venv is touched")
        self.assertLess(self.script.index('echo "=== backup (rollback snapshot, before touching the venv) ==="'),
                        self.script.index('echo "=== venv + deps ==="'),
                        "snapshot must be taken before the venv is touched")

    def test_both_units_disable_access_log_so_tokens_stay_out_of_the_journal(self):
        for name in ("klaxon-broker.service", "security-service-hardening.service"):
            unit = (DEPLOY / name).read_text(encoding="utf-8")
            exec_start = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
            self.assertIn("--no-access-log", exec_start, f"{name} logs request URLs (with tokens) to the journal")

    def test_generated_scoped_secret_is_wired_into_broker_config(self):
        template = _section(self.script, 'echo "=== config (create-if-absent only) ==="', 'echo "=== ntfy token')
        unit = (DEPLOY / "security-service-hardening.service").read_text(encoding="utf-8")
        acl = (DEPLOY / "security-acl.sh").read_text(encoding="utf-8")
        wired = ("token_secret_file" in template or "KLAXON_TOKEN_SECRET" in unit
                 or "token_secret_file" in acl)
        self.assertTrue(wired, "token-secret is generated but no deploy artifact wires it into the broker")


if __name__ == "__main__":
    unittest.main()
