"""Tests for deploy/install-broker.sh packaging, staged offline install, and rollback preservation."""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SCRIPT = ROOT / "deploy" / "install-broker.sh"
BROKER_DIR = ROOT / "broker"
UNIT_FILE = ROOT / "deploy" / "klaxon-broker.service"

EXCLUDED_BROKER_FILES = {"test_broker_delivery.py", "test_click_targets.py"}
DEPLOY_HELPER_SCRIPTS = (
    "security-migrate-keys.py",
)


def _find_working_bash() -> str:
    """Locate a real GNU bash binary (skipping the unconfigured Windows WSL shim)."""
    candidates: list[str] = []
    if os.name == "nt":
        candidates.extend([
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ])
    which_bash = shutil.which("bash")
    if which_bash and which_bash not in candidates:
        candidates.append(which_bash)

    for cand in candidates:
        if not Path(cand).exists():
            continue
        try:
            res = subprocess.run(
                [cand, "-c", "echo bash-ok"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and "bash-ok" in res.stdout:
                return cand
        except OSError:
            continue
    raise unittest.SkipTest("No working GNU bash executable found")


class InstallManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bash = _find_working_bash()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp_path = Path(self.tmp.name)
        self.trap_bin = self.tmp_path / "trap-bin"
        self.trap_bin.mkdir(parents=True, exist_ok=True)
        self.trap_log = self.tmp_path / "forbidden-calls.log"
        self._install_forbidden_command_traps()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _install_forbidden_command_traps(self) -> None:
        # Staged installs must never invoke system services, privilege escalation,
        # network package managers, ntfy CLI, or live health probes.
        log_posix = self.trap_log.as_posix()
        for tool in ("sudo", "chown", "systemctl", "pip", "pip3", "ntfy", "curl"):
            stub = self.trap_bin / tool
            stub.write_text(
                f"#!/bin/sh\necho \"{tool} $*\" >> \"{log_posix}\"\nexit 99\n",
                encoding="utf-8",
                newline="\n",
            )
            try:
                stub.chmod(0o755)
            except OSError:
                pass

    def _run_installer(self, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KLAXON_")}
        sep = ";" if os.name == "nt" else ":"
        env["PATH"] = f"{self.trap_bin}{sep}{env.get('PATH', '')}"
        env["KLAXON_PYTHON"] = Path(sys.executable).as_posix()
        if extra_env:
            env.update(extra_env)
        cmd = [self.bash, INSTALL_SCRIPT.as_posix(), *args]
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)

    def _write_module(self, path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")

    def _make_flat_source(self, name: str, modules: dict[str, str], include_deploy_junk: bool = True) -> Path:
        src = self.tmp_path / name
        src.mkdir(parents=True, exist_ok=True)
        for rel, body in modules.items():
            self._write_module(src / rel, body)
        self._write_module(src / "requirements.txt", "fastapi>=0.115\nuvicorn>=0.30\n")
        self._write_module(
            src / "klaxon-broker.service",
            "[Unit]\nDescription=Klaxon test\n[Service]\nExecStart=/opt/klaxon/venv/bin/uvicorn klaxon_broker:app\n",
        )
        if include_deploy_junk:
            for test_name in EXCLUDED_BROKER_FILES:
                self._write_module(src / test_name, "# test file should not be packaged\n")
            for helper_name in DEPLOY_HELPER_SCRIPTS:
                self._write_module(src / helper_name, "# deploy helper should not be packaged\n")
        return src

    def test_install_script_uses_lf_line_endings(self) -> None:
        raw = INSTALL_SCRIPT.read_bytes()
        self.assertNotIn(b"\r\n", raw, "deploy/install-broker.sh must use LF line endings for Linux")

    def test_staged_repo_install_packages_all_runtime_modules_offline(self) -> None:
        stage = self.tmp_path / "stage-repo"
        res = self._run_installer(["--src", ROOT.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertFalse(self.trap_log.exists(), f"Forbidden commands invoked: {self.trap_log.read_text() if self.trap_log.exists() else ''}")

        app_dir = stage / "opt" / "klaxon"
        cfg_dir = stage / "etc" / "klaxon"
        data_dir = stage / "var" / "lib" / "klaxon"
        unit_path = stage / "etc" / "systemd" / "system" / "klaxon-broker.service"

        expected_runtime = sorted(
            p.name for p in BROKER_DIR.glob("*.py") if not p.name.startswith("test_")
        )
        self.assertIn("klaxon_broker.py", expected_runtime)
        self.assertIn("click_targets.py", expected_runtime)
        self.assertIn("access_policy.py", expected_runtime)

        for mod in expected_runtime:
            self.assertTrue((app_dir / mod).is_file(), f"Missing packaged module: {mod}")
            self.assertEqual((app_dir / mod).read_bytes(), (BROKER_DIR / mod).read_bytes())

        for excluded in EXCLUDED_BROKER_FILES:
            self.assertFalse((app_dir / excluded).exists(), f"Test file must not be packaged: {excluded}")

        self.assertTrue((app_dir / "requirements.txt").is_file())
        manifest = (app_dir / ".install-manifest").read_text(encoding="utf-8").splitlines()
        self.assertEqual(manifest, expected_runtime)

        self.assertTrue((cfg_dir / "broker.yml").is_file())
        self.assertTrue((cfg_dir / "rules.yml").is_file())
        self.assertTrue((cfg_dir / "keys.yml").is_file())
        broker_yml = (cfg_dir / "broker.yml").read_text(encoding="utf-8")
        self.assertIn(f"{data_dir.as_posix()}/klaxon.db", broker_yml)
        self.assertIn(f"{cfg_dir.as_posix()}/ntfy-token", broker_yml)
        self.assertTrue(data_dir.is_dir())
        self.assertTrue(unit_path.is_file())
        self.assertEqual(unit_path.read_bytes(), UNIT_FILE.read_bytes())

    def test_flat_layout_packages_all_candidate_modules_including_routing_adapter(self) -> None:
        src = self._make_flat_source(
            "flat-all-candidates",
            {
                "klaxon_broker.py": "VERSION = 'cand'\n",
                "click_targets.py": "TARGETS = True\n",
                "outbox.py": "OUTBOX = True\n",
                "access_policy.py": "ACCESS_POLICY = True\n",
                "routing_adapter.py": "ROUTING_ADAPTER = True\n",
                "routing.py": "ROUTING = True\n",
                "routing_adapters/__init__.py": "ADAPTER_PKG = True\n",
                "routing_adapters/twilio.py": "TWILIO = True\n",
                "routing_adapters/test_twilio.py": "# excluded test inside package\n",
            },
        )
        stage = self.tmp_path / "stage-flat"
        res = self._run_installer(["--src", src.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertFalse(self.trap_log.exists())

        app_dir = stage / "opt" / "klaxon"
        expected = [
            "access_policy.py",
            "click_targets.py",
            "klaxon_broker.py",
            "outbox.py",
            "routing.py",
            "routing_adapter.py",
            "routing_adapters/__init__.py",
            "routing_adapters/twilio.py",
        ]
        for rel in expected:
            self.assertTrue((app_dir / rel).is_file(), f"Expected packaged file missing: {rel}")

        for excluded in (*EXCLUDED_BROKER_FILES, *DEPLOY_HELPER_SCRIPTS, "routing_adapters/test_twilio.py"):
            self.assertFalse((app_dir / excluded).exists(), f"Excluded file was packaged: {excluded}")

        manifest = (app_dir / ".install-manifest").read_text(encoding="utf-8").splitlines()
        self.assertEqual(manifest, expected)

    def test_partial_candidate_set_succeeds_without_optional_modules(self) -> None:
        src = self._make_flat_source(
            "flat-minimal",
            {
                "klaxon_broker.py": "MINIMAL = True\n",
                "click_targets.py": "MINIMAL_TARGETS = True\n",
            },
            include_deploy_junk=False,
        )
        stage = self.tmp_path / "stage-minimal"
        res = self._run_installer(["--src", src.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")

        app_dir = stage / "opt" / "klaxon"
        manifest = (app_dir / ".install-manifest").read_text(encoding="utf-8").splitlines()
        self.assertEqual(manifest, ["click_targets.py", "klaxon_broker.py"])

    def test_preflight_failure_does_not_clobber_existing_install(self) -> None:
        v1 = self._make_flat_source(
            "v1-good",
            {
                "klaxon_broker.py": "VERSION = 1\n",
                "click_targets.py": "CT = 1\n",
                "access_policy.py": "AP = 1\n",
            },
        )
        stage = self.tmp_path / "stage-preflight"
        res1 = self._run_installer(["--src", v1.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res1.returncode, 0, res1.stderr)

        bad = self._make_flat_source(
            "v2-broken",
            {
                "klaxon_broker.py": "VERSION = 2\n",
                "click_targets.py": "CT = 2\n",
                "outbox.py": "def broken_syntax(:\n",
            },
        )
        res_bad = self._run_installer(["--src", bad.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertNotEqual(res_bad.returncode, 0, "Syntax error in candidate module should fail preflight")

        app_dir = stage / "opt" / "klaxon"
        self.assertEqual((app_dir / "klaxon_broker.py").read_text(encoding="utf-8"), "VERSION = 1\n")
        self.assertFalse((app_dir / "outbox.py").exists())
        self.assertFalse((app_dir / "backups").exists())

    def test_upgrade_and_rollback_preserve_configs_db_secrets_and_prior_backups(self) -> None:
        stage = self.tmp_path / "stage-rollback"
        app_dir = stage / "opt" / "klaxon"
        cfg_dir = stage / "etc" / "klaxon"
        data_dir = stage / "var" / "lib" / "klaxon"
        unit_path = stage / "etc" / "systemd" / "system" / "klaxon-broker.service"

        # 1. Install v1
        v1 = self._make_flat_source(
            "src-v1",
            {
                "klaxon_broker.py": "VERSION = 'v1'\n",
                "click_targets.py": "CT = 'v1'\n",
                "access_policy.py": "AP = 'v1'\n",
            },
        )
        res1 = self._run_installer(["--src", v1.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Customize configs, secrets, SQLite DB, and legacy backup artifacts.
        custom_broker_yml = "ntfy_url: 'http://127.0.0.1:2586'\ncustom_flag: true\n"
        custom_rules_yml = "dedupe_window_minutes: 15\nrules: []\n"
        custom_keys_yml = "keys:\n  - {key: 'fake-pc-key', source: 'pc', max_tier: 5}\n"
        custom_ntfy_token = "tk_fake_preserved_token\n"
        custom_token_secret = "fake-server-secret-preserved\n"
        (cfg_dir / "broker.yml").write_text(custom_broker_yml, encoding="utf-8")
        (cfg_dir / "rules.yml").write_text(custom_rules_yml, encoding="utf-8")
        (cfg_dir / "keys.yml").write_text(custom_keys_yml, encoding="utf-8")
        (cfg_dir / "ntfy-token").write_text(custom_ntfy_token, encoding="utf-8")
        (cfg_dir / "token-secret").write_text(custom_token_secret, encoding="utf-8")

        db_path = data_dir / "klaxon.db"
        with sqlite3.connect(db_path) as conn:
            conn.execute("CREATE TABLE alerts (id TEXT PRIMARY KEY, title TEXT)")
            conn.execute("INSERT INTO alerts (id, title) VALUES ('a1', 'preserved-alert')")
            conn.commit()

        legacy_backup_dir = app_dir / "backup-20261020-quiet"
        legacy_backup_dir.mkdir(parents=True, exist_ok=True)
        (legacy_backup_dir / "klaxon_broker.py").write_text("LEGACY_BACKUP = True\n", encoding="utf-8")
        (app_dir / "klaxon_broker.py.bak-2026-10-20").write_text("LEGACY_BAK_FILE = True\n", encoding="utf-8")

        # 2. Upgrade to v2 (adds outbox, routing_adapter and updates unit)
        v2 = self._make_flat_source(
            "src-v2",
            {
                "klaxon_broker.py": "VERSION = 'v2'\n",
                "click_targets.py": "CT = 'v2'\n",
                "access_policy.py": "AP = 'v2'\n",
                "outbox.py": "OUTBOX = 'v2'\n",
                "routing_adapter.py": "ROUTER = 'v2'\n",
            },
        )
        (v2 / "klaxon-broker.service").write_text(
            "[Unit]\nDescription=Klaxon v2\n[Service]\nExecStart=/opt/klaxon/venv/bin/uvicorn klaxon_broker:app\n",
            encoding="utf-8",
        )
        res2 = self._run_installer(["--src", v2.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res2.returncode, 0, res2.stderr)

        snap1_id = (app_dir / "backups" / "latest").read_text(encoding="utf-8").strip()
        self.assertTrue((app_dir / "backups" / snap1_id / "pip-freeze.txt").is_file(),
                        "snapshot must capture the dependency environment before the venv is touched")
        self.assertTrue((app_dir / "backups" / snap1_id / "code" / "klaxon_broker.py").is_file())
        self.assertTrue((app_dir / "backups" / snap1_id / "code" / "click_targets.py").is_file())
        self.assertTrue((app_dir / "backups" / snap1_id / "code" / "access_policy.py").is_file())
        self.assertEqual((app_dir / "klaxon_broker.py").read_text(encoding="utf-8"), "VERSION = 'v2'\n")
        self.assertEqual((app_dir / "outbox.py").read_text(encoding="utf-8"), "OUTBOX = 'v2'\n")
        self.assertIn("Klaxon v2", unit_path.read_text(encoding="utf-8"))

        # 3. Upgrade again to v3 (same day) - must preserve snap1 alongside snap2
        v3 = self._make_flat_source(
            "src-v3",
            {
                "klaxon_broker.py": "VERSION = 'v3'\n",
                "click_targets.py": "CT = 'v3'\n",
                "access_policy.py": "AP = 'v3'\n",
                "outbox.py": "OUTBOX = 'v3'\n",
                "routing_adapter.py": "ROUTER = 'v3'\n",
            },
        )
        res3 = self._run_installer(["--src", v3.as_posix(), "--stage-dir", stage.as_posix()])
        self.assertEqual(res3.returncode, 0, res3.stderr)

        snap2_id = (app_dir / "backups" / "latest").read_text(encoding="utf-8").strip()
        self.assertNotEqual(snap1_id, snap2_id)
        self.assertTrue((app_dir / "backups" / snap1_id / "code" / "klaxon_broker.py").is_file())
        self.assertTrue((app_dir / "backups" / snap2_id / "code" / "klaxon_broker.py").is_file())

        # 4. Rollback latest (v3 -> v2)
        rb_latest = self._run_installer(["--stage-dir", stage.as_posix(), "--rollback"])
        self.assertEqual(rb_latest.returncode, 0, rb_latest.stderr)
        self.assertEqual((app_dir / "klaxon_broker.py").read_text(encoding="utf-8"), "VERSION = 'v2'\n")
        self.assertEqual((app_dir / "outbox.py").read_text(encoding="utf-8"), "OUTBOX = 'v2'\n")

        # 5. Rollback to snap1 (v2 -> v1), removing modules newly added by v2
        rb_v1 = self._run_installer(["--stage-dir", stage.as_posix(), "--rollback", snap1_id])
        self.assertEqual(rb_v1.returncode, 0, rb_v1.stderr)
        self.assertEqual((app_dir / "klaxon_broker.py").read_text(encoding="utf-8"), "VERSION = 'v1'\n")
        self.assertEqual((app_dir / "click_targets.py").read_text(encoding="utf-8"), "CT = 'v1'\n")
        self.assertEqual((app_dir / "access_policy.py").read_text(encoding="utf-8"), "AP = 'v1'\n")
        for added_in_v2 in ("outbox.py", "routing_adapter.py"):
            self.assertFalse((app_dir / added_in_v2).exists(), f"Newly added module {added_in_v2} should be removed on rollback to v1")
        self.assertIn("Klaxon test", unit_path.read_text(encoding="utf-8"))

        # Verify configs, secrets, DB, legacy backups, and both snapshots survived intact
        self.assertEqual((cfg_dir / "broker.yml").read_text(encoding="utf-8"), custom_broker_yml)
        self.assertEqual((cfg_dir / "rules.yml").read_text(encoding="utf-8"), custom_rules_yml)
        self.assertEqual((cfg_dir / "keys.yml").read_text(encoding="utf-8"), custom_keys_yml)
        self.assertEqual((cfg_dir / "ntfy-token").read_text(encoding="utf-8"), custom_ntfy_token)
        self.assertEqual((cfg_dir / "token-secret").read_text(encoding="utf-8"), custom_token_secret)
        self.assertEqual((legacy_backup_dir / "klaxon_broker.py").read_text(encoding="utf-8"), "LEGACY_BACKUP = True\n")
        self.assertEqual((app_dir / "klaxon_broker.py.bak-2026-10-20").read_text(encoding="utf-8"), "LEGACY_BAK_FILE = True\n")
        self.assertTrue((app_dir / "backups" / snap1_id / "code" / "klaxon_broker.py").is_file())
        self.assertTrue((app_dir / "backups" / snap2_id / "code" / "klaxon_broker.py").is_file())

        with sqlite3.connect(db_path) as conn:
            row = conn.execute("SELECT title FROM alerts WHERE id='a1'").fetchone()
        self.assertEqual(row, ("preserved-alert",))
        self.assertFalse(self.trap_log.exists())


if __name__ == "__main__":
    unittest.main()
