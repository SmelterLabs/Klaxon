"""Tests for native broker SSE (/v1/events), optional ntfy, remote ack sync, and turnkey onboarding scripts."""
from __future__ import annotations

from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from fastapi.testclient import TestClient

from renderer.renderer import Alert, BrokerSseListener, SseListener, resolve_broker_key

ROOT = Path(__file__).resolve().parents[1]


def _find_bash() -> str:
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
            res = subprocess.run([cand, "-c", "echo ok"], capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and "ok" in res.stdout:
                return cand
        except OSError:
            continue
    raise unittest.SkipTest("No working GNU bash found")


def _find_powershell() -> str:
    for name in ("pwsh", "powershell.exe", "powershell"):
        found = shutil.which(name)
        if found:
            return found
    raise unittest.SkipTest("No PowerShell / pwsh executable found")


def _parse_sse_frames(raw_text: str) -> list[dict]:
    frames: list[dict] = []
    buf: list[str] = []
    for line in raw_text.splitlines():
        if line == "":
            if buf:
                frames.append(json.loads("\n".join(buf)))
                buf = []
        elif line.startswith("data:"):
            buf.append(line[5:].lstrip())
    if buf:
        frames.append(json.loads("\n".join(buf)))
    return frames


class BrokerEventsAndDesktopOnlyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = self.dir / "test.sqlite"
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, {
            "KLAXON_CONFIG_DIR": str(self.dir),
            "KLAXON_DB_PATH": str(self.db),
            "KLAXON_TOKEN_SECRET": "fixture-server-secret-for-events-test-123456",
        }))
        (self.dir / "broker.yml").write_text(json.dumps({
            "ntfy_enabled": False,
            "ntfy_url": "",
            "allow_legacy_keys": False,
            "admission": {"response_wait_seconds": 0.5},
        }), encoding="utf-8")
        (self.dir / "keys.yml").write_text(json.dumps({
            "keys": [
                {"key": "ws-key", "source": "workstation", "max_tier": 5, "roles": ["publisher", "renderer"]},
                {"key": "pub-only", "source": "server", "max_tier": 5, "roles": ["publisher"]},
                {"key": "rend-only", "source": "renderer", "max_tier": 1, "roles": ["renderer"]},
            ]
        }), encoding="utf-8")
        (self.dir / "rules.yml").write_text("dedupe_window_minutes: 30\nrules: []\n", encoding="utf-8")

        name = "broker._events_test_" + str(time.time_ns())
        spec = importlib.util.spec_from_file_location(name, ROOT / "broker" / "klaxon_broker.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        self.addCleanup(lambda: sys.modules.pop(name, None))
        spec.loader.exec_module(module)
        self.broker = module
        self.addCleanup(module.outbox.stop)
        module.init_db()
        self.client = TestClient(module.app)
        self.addCleanup(self.client.close)

    def test_desktop_only_mode_is_healthy_and_skips_ntfy_without_network(self) -> None:
        with patch.object(self.broker.httpx, "get", side_effect=AssertionError("must not query ntfy")), \
             patch.object(self.broker.httpx, "post", side_effect=AssertionError("must not post ntfy")):
            h = self.client.get("/v1/health").json()
            self.assertTrue(h["healthy"])
            self.assertFalse(h["ntfy_enabled"])
            self.assertFalse(h["ntfy"])

            r = self.client.post(
                "/v1/alert",
                headers={"Authorization": "Bearer ws-key"},
                json={"severity": 4, "title": "Build monitor: action needed", "body": "Check artifacts"},
            )
            self.assertEqual(r.status_code, 200, r.text)
            doc = r.json()
            self.assertIn("ntfy-skipped", doc["delivered"])
            self.assertIn("discord-skipped", doc["delivered"])

    def test_events_endpoint_enforces_read_permission_and_replays_alert_item_and_ack(self) -> None:
        self.assertEqual(self.client.get("/v1/events?once=true").status_code, 401)
        self.assertEqual(
            self.client.get("/v1/events?once=true", headers={"Authorization": "Bearer pub-only"}).status_code,
            403,
        )
        scoped = self.broker.ap.create_scoped_token(
            "fixture-server-secret-for-events-test-123456", "abc123", self.broker.ap.PURPOSE_DETAIL, ttl_seconds=300
        )
        self.assertEqual(
            self.client.get("/v1/events?once=true", headers={"Authorization": f"Bearer {scoped}"}).status_code,
            403,
        )

        init_res = self.client.get("/v1/events?once=true", headers={"Authorization": "Bearer ws-key"})
        self.assertEqual(init_res.status_code, 200)
        open_frames = _parse_sse_frames(init_res.text)
        self.assertEqual(open_frames[0]["event"], "open")
        start_seq = open_frames[0]["seq"]

        created = self.client.post(
            "/v1/alert",
            headers={"Authorization": "Bearer ws-key"},
            json={
                "severity": 4,
                "title": "Triage: 1 item",
                "body": "Review item",
                "items": [{"id": "1", "text": "Approve deployment", "action": {"label": "Approve", "url": "https://tasks.example.test/api/1"}}],
            },
        ).json()
        aid = created["id"]

        self.assertEqual(
            self.client.post(
                f"/v1/alerts/{aid}/items/1",
                headers={"Authorization": "Bearer ws-key"},
                json={"completed": True, "result_url": "https://tasks.example.test/card/1"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(f"/v1/ack/{aid}", headers={"Authorization": "Bearer rend-only"}).status_code,
            200,
        )

        replay_res = self.client.get(
            f"/v1/events?since={start_seq}&once=true",
            headers={"Authorization": "Bearer rend-only"},
        )
        self.assertEqual(replay_res.status_code, 200)
        frames = _parse_sse_frames(replay_res.text)
        events = [f["event"] for f in frames]
        self.assertEqual(events, ["open", "alert", "item", "ack"])
        self.assertEqual(frames[1]["alert"]["id"], aid)
        self.assertEqual(len(frames[1]["alert"]["items"]), 1)
        self.assertEqual(frames[2]["item_id"], "1")
        self.assertEqual(frames[3]["alert_id"], aid)


class RendererStreamAndKeyResolutionTests(unittest.TestCase):
    def test_resolve_broker_key_prefers_inline_then_explicit_file_then_pc_key(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "pc.key").write_text("from-pc-key\n", encoding="utf-8")
            explicit = base / "custom.key"
            explicit.write_text("from-custom-file\n", encoding="utf-8")

            self.assertEqual(resolve_broker_key({"broker_key": "inline-secret"}, base), "inline-secret")
            self.assertEqual(resolve_broker_key({"broker_key_file": str(explicit)}, base), "from-custom-file")
            self.assertEqual(resolve_broker_key({}, base), "from-pc-key")

    def test_broker_sse_listener_dispatches_alerts_and_acks_and_falls_back_on_404(self) -> None:
        alerts: list[Alert] = []
        acks: list[str] = []
        fallback_mock = MagicMock(spec=SseListener)
        listener = BrokerSseListener(
            base_url="http://broker.example.test:8590",
            key="ws-key",
            on_alert=alerts.append,
            on_ack=acks.append,
            logger=Mock(),
            fallback_factory=lambda: fallback_mock,
        )
        listener._dispatch(json.dumps({"event": "open", "seq": 10}))
        self.assertEqual(listener._last_seq, 10)
        listener._dispatch(json.dumps({
            "event": "alert",
            "seq": 11,
            "alert": {
                "id": "a1b2c3",
                "severity_effective": 4,
                "title": "Queue monitor: stalled",
                "body": "2 jobs waiting",
                "ack_required": True,
                "items": [{"id": "1", "text": "Retry job"}],
            },
        }))
        listener._dispatch(json.dumps({"event": "ack", "seq": 12, "alert_id": "a1b2c3"}))
        # Simulated broker restart lowers seq on next open frame
        listener._dispatch(json.dumps({"event": "open", "seq": 0}))
        self.assertEqual(listener._last_seq, 0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].broker_id, "a1b2c3")
        self.assertEqual(len(alerts[0].items), 1)
        self.assertEqual(acks, ["a1b2c3"])

        resp_404 = MagicMock()
        resp_404.status_code = 404
        resp_404.__enter__.return_value = resp_404
        resp_404.__exit__.return_value = False
        with patch("renderer.renderer.requests.get", return_value=resp_404):
            outcome = listener._listen_once()
        self.assertEqual(outcome, "fallback")
        fallback_mock.start.assert_called_once()


class TurnkeySetupScriptsTests(unittest.TestCase):
    def test_shell_scripts_use_lf_line_endings(self) -> None:
        for rel in ("deploy/install-broker.sh", "deploy/setup-broker.sh"):
            raw = (ROOT / rel).read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{rel} must use LF line endings")

    def test_setup_broker_staged_generates_complete_config_helpers_and_pairing_command(self) -> None:
        bash = _find_bash()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            stage = Path(d) / "linux-stage"
            # Pre-create .claude and .agents in staged operator home to verify automatic skill installation.
            op_user = os.environ.get("SUDO_USER") or subprocess.check_output([bash, "-c", "id -un"], text=True).strip()
            for agent_dir in (".claude", ".agents"):
                (stage / "home" / op_user / agent_dir).mkdir(parents=True, exist_ok=True)

            env = {k: v for k, v in os.environ.items() if not k.startswith("KLAXON_")}
            env["KLAXON_PYTHON"] = Path(sys.executable).as_posix()
            res = subprocess.run(
                [
                    bash,
                    (ROOT / "deploy" / "setup-broker.sh").as_posix(),
                    "--stage-dir", stage.as_posix(),
                    "--advertise-url", "http://198.51.100.10:8590",
                    "--mobile", "ntfy-sh",
                    "--yes",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=40,
            )
            self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
            self.assertIn("setup-pc.ps1 -Mode remote -BrokerUrl", res.stdout)

            cfg_dir = stage / "etc" / "klaxon"
            broker_text = (cfg_dir / "broker.yml").read_text(encoding="utf-8")
            self.assertIn("ntfy_enabled: true", broker_text)
            self.assertIn('ntfy_url: "https://ntfy.sh"', broker_text)
            self.assertRegex(broker_text, r'ntfy_topic: "klaxon-[0-9a-f]+"')

            keys_text = (cfg_dir / "keys.yml").read_text(encoding="utf-8")
            self.assertIn('roles: ["publisher", "renderer"]', keys_text)

            op_home = stage / "home" / op_user
            self.assertTrue((op_home / ".local" / "bin" / "alert.sh").is_file())
            self.assertEqual((op_home / ".klaxon-broker").read_text(encoding="utf-8").strip(), "http://127.0.0.1:8590")
            self.assertTrue((op_home / ".klaxon-key").read_text(encoding="utf-8").strip())
            self.assertTrue((op_home / ".claude" / "skills" / "klaxon-alert" / "SKILL.md").is_file())
            self.assertTrue((op_home / ".agents" / "skills" / "klaxon-alert" / "SKILL.md").is_file())

    def test_setup_pc_staged_supports_local_all_in_one_and_remote_pairing(self) -> None:
        ps = _find_powershell()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            local_stage = Path(d) / "win-local"
            (local_stage / "UserHome" / ".claude").mkdir(parents=True, exist_ok=True)
            res_local = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(ROOT / "deploy" / "setup-pc.ps1"),
                    "-Mode", "local",
                    "-Mobile", "ntfy-sh",
                    "-StageDir", str(local_stage),
                    "-Yes",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_local.returncode, 0, f"stdout:\n{res_local.stdout}\nstderr:\n{res_local.stderr}")
            pd_local = local_stage / "ProgramData" / "Klaxon"
            self.assertTrue((pd_local / "broker.yml").is_file())
            self.assertTrue((pd_local / "keys.yml").is_file())
            self.assertTrue((pd_local / "pc.key").is_file())
            self.assertEqual((pd_local / "broker.url").read_text(encoding="utf-8").strip(), "http://127.0.0.1:8590")
            rend_local = (pd_local / "renderer.yml").read_text(encoding="utf-8")
            self.assertIn('broker_base_url: "http://127.0.0.1:8590"', rend_local)
            self.assertTrue((local_stage / "UserHome" / ".claude" / "skills" / "klaxon-alert" / "SKILL.md").is_file())

            remote_stage = Path(d) / "win-remote"
            res_remote = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(ROOT / "deploy" / "setup-pc.ps1"),
                    "-Mode", "remote",
                    "-BrokerUrl", "http://198.51.100.10:8590",
                    "-Key", "fixture-workstation-key-123456",
                    "-StageDir", str(remote_stage),
                    "-Yes",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_remote.returncode, 0, f"stdout:\n{res_remote.stdout}\nstderr:\n{res_remote.stderr}")
            pd_remote = remote_stage / "ProgramData" / "Klaxon"
            self.assertFalse((pd_remote / "broker.yml").exists())
            self.assertEqual((pd_remote / "pc.key").read_text(encoding="utf-8").strip(), "fixture-workstation-key-123456")
            self.assertEqual((pd_remote / "broker.url").read_text(encoding="utf-8").strip(), "http://198.51.100.10:8590")
            rend_remote = (pd_remote / "renderer.yml").read_text(encoding="utf-8")
            self.assertIn('broker_base_url: "http://198.51.100.10:8590"', rend_remote)


if __name__ == "__main__":
    unittest.main()
