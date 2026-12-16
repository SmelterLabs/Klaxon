"""Producer receipts and inert route checks, against loopback mocks only.

No production key is read and no live broker, phone, or ntfy host is contacted.
Authorization headers are recorded only as a match/mismatch flag.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import contextmanager, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
PROBES = ROOT / "deploy" / "probes"
sys.path.insert(0, str(PROBES))

import contract  # noqa: E402
import independent_monitor  # noqa: E402
import phone_presentation_drill  # noqa: E402
import silent_route_check  # noqa: E402

_WIN_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")
# git-bash on Windows, the system bash everywhere else (Linux is where
# alert.sh runs in production).
BASH = _WIN_BASH if os.name == "nt" else Path(shutil.which("bash") or "/bin/bash")
ALERT_SH = ROOT / "helpers" / "alert.sh"
ALERT_PS1 = ROOT / "helpers" / "alert.ps1"
KEY = "fixture-key-zz"
CANARY = "canary-home-key"
POISON = "SHOULD-NOT-LEAK"
PYTHON = sys.executable


def git_path(path: Path) -> str:
    """Path as the bash under test sees it: /c/... under git-bash, unchanged on POSIX."""
    resolved = path.resolve()
    if os.name != "nt":
        return str(resolved)
    drive = resolved.drive.rstrip(":").lower()
    tail = resolved.as_posix().split(":", 1)[1]
    return f"/{drive}{tail}"


def make_shim(directory: Path) -> Path:
    bin_dir = directory / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    shim = bin_dir / "python3"
    shim.write_bytes(
        b"#!/bin/sh\n"
        b'exec "' + PYTHON.replace("\\", "/").encode("ascii") + b'" "$@"\n'
    )
    # The shim is a POSIX script. Python's path must be a git-bash path.
    text = shim.read_text(encoding="ascii").replace(
        PYTHON.replace("\\", "/"), git_path(Path(PYTHON)))
    shim.write_text(text, encoding="ascii", newline="\n")
    shim.chmod(0o755)  # needed on POSIX; a no-op under git-bash
    return bin_dir


class ScriptedHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        auth = self.headers.get("Authorization")
        expected = getattr(self.server, "expected_auth", None)
        self.server.auth_match.append(True if expected is None else auth == expected)
        self.server.auth_present.append(bool(auth))
        self.server.hits.append({
            "method": self.command,
            "path": urlparse(self.path).path,
            "body": body,
        })
        step = self.server.steps.pop(0) if self.server.steps else None
        if step is None:
            self._reply(500, b"{}")
            return
        step(self)

    def _reply(self, code: int, payload: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return


def serve(steps):
    server = ThreadingHTTPServer(("127.0.0.1", 0), ScriptedHandler)
    server.steps = list(steps)
    server.hits = []
    server.auth_match = []
    server.auth_present = []
    server.expected_auth = "Bearer " + KEY
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop_server(server):
    server.shutdown()
    server.server_close()


def reply(code, obj):
    raw = json.dumps(obj).encode("utf-8")

    def step(handler, raw=raw, code=code):
        handler._reply(code, raw)

    return step


def drop_connection():
    def step(handler):
        try:
            handler.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        handler.connection.close()

    return step


def hang(seconds):
    def step(handler, seconds=seconds):
        time.sleep(seconds)
        try:
            handler.connection.close()
        except OSError:
            pass

    return step


def redirect_to_closed_port():
    def step(handler):
        handler.send_response(302)
        handler.send_header("Location", "http://127.0.0.1:9/steal")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    return step


def durable(alert_id="kx-1", suppressed=False, delivered=None):
    return {
        "durable": True,
        "id": alert_id,
        "suppressed": suppressed,
        "delivered": ["pending"] if delivered is None else delivered,
    }


def closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@contextmanager
def cleared_env(**updates):
    previous = {}
    removed = [name for name in os.environ if name.startswith("KLAXON_")]
    saved = {name: os.environ.pop(name) for name in removed}
    try:
        for name, value in updates.items():
            previous[name] = os.environ.get(name)
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        yield
    finally:
        for name in updates:
            if previous.get(name) is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = previous[name]
        os.environ.update(saved)


def capture_main(module, **env):
    buffer = StringIO()
    with cleared_env(**env), redirect_stdout(buffer):
        code = module.main()
    text = buffer.getvalue()
    return code, text, json.loads(text)


def _ps_targets() -> list[str]:
    targets = []
    if shutil.which("powershell.exe"):
        targets.append("ps51")
    if shutil.which("pwsh"):
        targets.append("pwsh")
    return targets


def _helper_targets() -> tuple[str, ...]:
    return ("sh", *_ps_targets())


class HelperReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory()
        root = Path(cls.work.name)
        cls.shim = make_shim(root)
        cls.key_path = root / "publisher.key"
        cls.key_path.write_text(KEY + "\n", encoding="utf-8")
        (root / ".klaxon-key").write_text(CANARY + "\n", encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def setUp(self):
        self.server, self.thread = serve([])
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def invoke(self, which, *, title="receipt-check", body="hello", click=None,
               dedupe=None, request_id=None, request_id_arg=None, retries="0",
               timeout="2", delay="0", severity="2", broker=None, include_body=True):
        env = os.environ.copy()
        for name in list(env):
            if name.startswith("KLAXON_"):
                del env[name]
        env["KLAXON_BROKER"] = broker or f"http://127.0.0.1:{self.server.server_address[1]}"
        env["KLAXON_KEY_FILE"] = git_path(self.key_path) if which == "sh" else str(self.key_path)
        env["KLAXON_RETRIES"] = str(retries)
        env["KLAXON_TIMEOUT"] = str(timeout)
        env["KLAXON_RETRY_DELAY"] = str(delay)
        env["HOME"] = git_path(Path(self.work.name))
        env["USERPROFILE"] = self.work.name
        # mktemp must use a directory Windows curl and Python can open.
        # Convert POSIX paths for those programs, but never rewrite http URLs.
        env["TMPDIR"] = git_path(Path(self.work.name))
        env["TEMP"] = self.work.name
        env["TMP"] = self.work.name
        env["PYTHONIOENCODING"] = "utf-8"
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"
        env.pop("MSYS_NO_PATHCONV", None)
        env["MSYS2_ARG_CONV_EXCL"] = "http://;https://"
        if request_id is not None:
            env["KLAXON_REQUEST_ID"] = request_id
        if which == "sh":
            env["PATH"] = str(self.shim) + os.pathsep + env.get("PATH", "")
            cmd = [str(BASH), git_path(ALERT_SH), severity, title]
            if include_body or click is not None:
                cmd.append("" if body is None else body)
            if click is not None:
                cmd.append(click)
        else:
            ps_exe = "powershell.exe" if which == "ps51" else "pwsh"
            cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                   "-Severity", severity, "-Title", title]
            if include_body and body is not None:
                cmd += ["-Body", body]
            if click is not None:
                cmd += ["-ClickUrl", click]
            if dedupe is not None:
                cmd += ["-DedupeKey", dedupe]
            if request_id_arg is not None:
                cmd += ["-RequestId", request_id_arg]
        proc = subprocess.run(
            cmd, env=env, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20, check=False)
        self.assertNotIn(KEY, proc.stdout + proc.stderr, which)
        self.assertNotIn(CANARY, proc.stdout + proc.stderr, which)
        self.assertNotIn("203.0.113.61", proc.stdout + proc.stderr, which)
        return proc

    def bodies(self):
        return [json.loads(hit["body"].decode("utf-8")) for hit in self.server.hits]

    def assert_authed(self):
        self.assertTrue(self.server.auth_match, "no requests, or the test forgot to check")
        self.assertTrue(all(self.server.auth_match))
        self.assertNotIn(CANARY.encode("ascii"), b"".join(hit["body"] for hit in self.server.hits))

    def test_durable_pending_receipt_exits_0(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.auth_match.clear()
                self.server.steps[:] = [reply(200, durable())]
                proc = self.invoke(which)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout), durable())
                sent = self.bodies()
                self.assertEqual(len(sent), 1)
                self.assertEqual(sent[0]["severity"], 2)
                self.assertEqual(sent[0]["title"], "receipt-check")
                self.assertEqual(sent[0]["body"], "hello")
                uuid.UUID(sent[0]["request_id"])
                self.assert_authed()

    def test_legacy_2xx_without_durable_still_exits_0(self):
        legacy = {"id": "kx-old", "severity_effective": 2, "delivered": ["ntfy"], "suppressed": False}
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.auth_match.clear()
                self.server.steps[:] = [reply(200, legacy)]
                proc = self.invoke(which, retries="2")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["id"], "kx-old")
                self.assertEqual(len(self.server.hits), 1)

    def test_degraded_receipt_does_not_retry(self):
        body = {"durable": False, "id": None, "suppressed": False, "delivered": ["db-FAILED"]}
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(200, body), reply(200, durable())]
                proc = self.invoke(which, retries="3")
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertFalse(json.loads(proc.stdout)["durable"])
                self.assertEqual(len(self.server.hits), 1)

    def test_suppressed_durable_is_acceptance(self):
        body = durable("kx-same", suppressed=True, delivered=[])
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(200, body)]
                proc = self.invoke(which)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(json.loads(proc.stdout)["suppressed"])

    def test_incomplete_durable_is_ambiguous(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(200, {"durable": True, "id": "kx-1"})]
                proc = self.invoke(which, title="receipt-check-title")
                self.assertEqual(proc.returncode, 3, proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["outcome"], "ambiguous")
                self.assertNotIn("receipt-check-title", proc.stdout)
                self.assertEqual(parsed["request_id"], self.bodies()[0]["request_id"])

    def test_lost_first_response_reuses_request_id(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.auth_match.clear()
                self.server.steps[:] = [drop_connection(), reply(200, durable("kx-retry"))]
                proc = self.invoke(which, retries="1")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["id"], "kx-retry")
                sent = self.bodies()
                self.assertEqual(len(sent), 2)
                self.assertEqual(sent[0]["request_id"], sent[1]["request_id"])
                self.assert_authed()

    def test_timeout_is_ambiguous_and_does_not_echo_title(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [hang(3)]
                proc = self.invoke(which, timeout="1", title="receipt-check-title")
                self.assertEqual(proc.returncode, 3, proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["outcome"], "ambiguous")
                self.assertIsNone(parsed["id"])
                self.assertNotIn("receipt-check-title", proc.stdout)
                self.assertEqual(parsed["request_id"], self.bodies()[0]["request_id"])

    def test_server_error_then_durable_reuses_request_id(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(500, {"error": "later"}), reply(200, durable("kx-after"))]
                proc = self.invoke(which, retries="1")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["id"], "kx-after")
                sent = self.bodies()
                self.assertEqual([item["request_id"] for item in sent], [sent[0]["request_id"], sent[0]["request_id"]])

    def test_server_error_exhausted_is_ambiguous(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(500, {"error": "no"}), reply(500, {"title": "receipt-check-title"})]
                proc = self.invoke(which, retries="1", title="receipt-check-title")
                self.assertEqual(proc.returncode, 3, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["outcome"], "ambiguous")
                self.assertNotIn("receipt-check-title", proc.stdout)
                self.assertEqual(len(self.server.hits), 2)

    def test_rejected_4xx_does_not_retry(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(401, {"detail": "no"}), reply(200, durable())]
                proc = self.invoke(which, retries="3")
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("NOT accepted", proc.stderr)
                self.assertEqual(len(self.server.hits), 1)

    def test_rate_limit_exhausted_is_not_sent(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(429, {"detail": "rate"}), reply(429, {"detail": "rate"})]
                proc = self.invoke(which, retries="1")
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("NOT sent", proc.stderr)
                self.assertEqual(len(self.server.hits), 2)

    def test_unspecified_address_is_not_sent(self):
        # 0.0.0.0 is rejected before a packet leaves. This host blackholes a
        # closed loopback port, so a refused-port test cannot tell timeout
        # from refusal.
        for which in _helper_targets():
            with self.subTest(which=which):
                proc = self.invoke(which, retries="1", broker="http://0.0.0.0:1")
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("NOT sent", proc.stderr)
                self.assertEqual(self.server.hits, [])

    def test_caller_request_id_is_reused(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [drop_connection(), reply(200, durable("kx-caller"))]
                proc = self.invoke(which, retries="1", request_id="caller-override-1")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                sent = self.bodies()
                self.assertEqual([item["request_id"] for item in sent], ["caller-override-1", "caller-override-1"])

    def test_powershell_parameter_beats_environment(self):
        for which in _ps_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(200, durable("kx-param"))]
                proc = self.invoke(which, request_id="from-env", request_id_arg="from-param")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(self.bodies()[0]["request_id"], "from-param")

    def test_invalid_request_id_sends_nothing(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(200, durable())]
                proc = self.invoke(which, request_id="bad id")
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(self.server.hits, [])

    def test_optional_fields_and_unicode_title(self):
        title = "caf\u00e9 \u2014 check"
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.auth_match.clear()
                self.server.steps[:] = [reply(200, durable("kx-uni"))]
                kwargs = {"title": title, "click": "https://example.test/item"}
                if which != "sh":
                    kwargs["dedupe"] = "case-17"
                proc = self.invoke(which, **kwargs)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                sent = self.bodies()[0]
                self.assertEqual(sent["title"], title)
                self.assertEqual(sent["click_url"], "https://example.test/item")
                if which != "sh":
                    self.assertEqual(sent["dedupe_key"], "case-17")
                else:
                    self.assertNotIn("dedupe_key", sent)
                self.assert_authed()

    def test_title_and_body_defaults_without_extra_args(self):
        for which in _helper_targets():
            with self.subTest(which=which):
                self.server.hits.clear()
                self.server.steps[:] = [reply(200, durable())]
                proc = self.invoke(which, include_body=False, body=None)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                sent = self.bodies()[0]
                self.assertEqual(sent["body"], "")
                self.assertNotIn("click_url", sent)

    def test_broker_url_file_discovery_when_env_omitted(self):
        self.server.hits.clear()
        self.server.steps[:] = [reply(200, durable("kx-file"))]
        broker_file = Path(self.work.name) / ".klaxon-broker"
        broker_file.write_text(f"http://127.0.0.1:{self.server.server_address[1]}\n", encoding="utf-8")
        try:
            env = os.environ.copy()
            for name in list(env):
                if name.startswith("KLAXON_"):
                    del env[name]
            env["KLAXON_KEY_FILE"] = git_path(self.key_path)
            env["KLAXON_RETRIES"] = "0"
            env["KLAXON_TIMEOUT"] = "2"
            env["HOME"] = git_path(Path(self.work.name))
            env["TMPDIR"] = git_path(Path(self.work.name))
            env["TEMP"] = self.work.name
            env["TMP"] = self.work.name
            env.pop("MSYS_NO_PATHCONV", None)
            env["MSYS2_ARG_CONV_EXCL"] = "http://;https://"
            env["PATH"] = str(self.shim) + os.pathsep + env.get("PATH", "")
            proc = subprocess.run(
                [str(BASH), git_path(ALERT_SH), "2", "file-discovery"],
                env=env, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=20, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["id"], "kx-file")
        finally:
            broker_file.unlink(missing_ok=True)


class ShellClassifierTests(unittest.TestCase):
    def classify(self, curl_rc, http_code, body=b""):
        source = ALERT_SH.read_text(encoding="utf-8")
        marker = "cat > \"$tmpdir/classify.py\" <<'PY'\n"
        start = source.index(marker) + len(marker)
        end = source.index("\nPY\n", start)
        script = source[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "classify.py"
            body_path = Path(tmp) / "body"
            program.write_text(script, encoding="utf-8", newline="\n")
            body_path.write_bytes(body)
            env = os.environ.copy()
            env["CURL_RC"] = str(curl_rc)
            env["HTTP_CODE"] = str(http_code)
            proc = subprocess.run(
                [PYTHON, str(program), str(body_path)],
                env=env, capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outcome, _retry, reason = proc.stdout.strip().split("\t")
        return outcome, reason

    def test_transport_codes(self):
        self.assertEqual(self.classify(7, "000")[0], "not_sent")
        self.assertEqual(self.classify(6, "000")[0], "not_sent")
        self.assertEqual(self.classify(28, "000")[0], "ambiguous")
        self.assertEqual(self.classify(52, "000")[0], "ambiguous")
        self.assertEqual(self.classify(56, "000")[0], "ambiguous")
        receipt = json.dumps(durable("kx-1")).encode()
        self.assertEqual(self.classify(0, "200", receipt)[0], "durable")
        # A timeout after the receipt arrived is still confirmed.
        self.assertEqual(self.classify(28, "200", receipt)[0], "durable")
        degraded = json.dumps({"durable": False, "id": None, "suppressed": False, "delivered": []}).encode()
        self.assertEqual(self.classify(0, "200", degraded)[0], "degraded")
        legacy = json.dumps({"id": "kx-old", "suppressed": False, "delivered": ["ntfy"]}).encode()
        self.assertEqual(self.classify(0, "200", legacy)[0], "legacy")
        self.assertEqual(self.classify(0, "401", b"{}")[0], "rejected")
        self.assertEqual(self.classify(0, "429", b"{}")[0], "rejected_retry")
        self.assertEqual(self.classify(0, "500", b"{}")[0], "ambiguous")
        incomplete = json.dumps({"durable": True, "id": "kx-1"}).encode()
        self.assertEqual(self.classify(0, "200", incomplete)[0], "ambiguous")


class MetricContractTests(unittest.TestCase):
    def test_sanitize_drops_content_and_keeps_counts(self):
        metrics = contract.sanitize_health({
            "healthy": True,
            "db": True,
            "ntfy": True,
            "open_unacked_t5": 0,
            "failed_deliveries_1h": 1,
            "awaiting_redelivery": 2,
            "oldest_outstanding_critical_s": 4.5,
            "expired_retries": 3,
            "renderer_heartbeat_age_s": 9,
            "suppressed_1h": 4,
            "acked_1h": 5,
            "admitted_1h": 8,
            "admitted_by_tier": {"1": 1, "5": 0, "9": 7, "4": True},
            "counts_by_source": {"pc": 2, POISON: 1, "Disk Full": 3},
            "title": POISON,
            "body": POISON,
            "token": POISON,
            "redelivery_enabled": True,
            "escalation_enabled": False,
            "seconds_since_route_check": 1,
        })
        encoded = json.dumps(metrics)
        self.assertNotIn(POISON, encoded)
        self.assertNotIn("Disk Full", encoded)
        self.assertTrue(metrics["healthy"])
        self.assertTrue(metrics["db_ok"])
        self.assertTrue(metrics["ntfy_accepting"])
        self.assertEqual(metrics["expired_critical_retries"], 3)
        self.assertEqual(metrics["admitted_by_tier"], {"1": 1, "5": 0})
        self.assertEqual(metrics["counts_by_source"], {"pc": 2})
        self.assertFalse(metrics["escalation_enabled"])
        self.assertIsNone(contract.sanitize_health(["nope"])["healthy"])

    def test_state_file_keeps_success_clock_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "state.json")
            contract.save_state(path, True, now=100)
            contract.save_state(path, False, now=500)
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
            self.assertEqual(doc, {"last_ok": False, "last_success_unix": 100})
            self.assertEqual(contract.route_age(doc, now=130), 30)

    def test_remote_and_credential_urls_are_refused(self):
        self.assertIsNone(contract.url_problem("http://127.0.0.1:9/v1/health", False))
        self.assertEqual(contract.url_problem("http://203.0.113.5:8590/v1/health", False), "remote_blocked")
        self.assertIsNone(contract.url_problem("http://203.0.113.5:8590/v1/health", True))
        self.assertEqual(contract.url_problem("http://user:x@127.0.0.1:9/v1/health", True), "credentials_in_url")


class ProbeTests(unittest.TestCase):
    def test_inert_probe_and_monitor_do_not_connect(self):
        with patch.object(contract, "exchange", side_effect=AssertionError("network")):
            code, _text, doc = capture_main(silent_route_check)
            self.assertEqual(code, 0)
            self.assertEqual(doc["mode"], "inert")
            self.assertFalse(doc["network"])
            self.assertFalse(doc["sent_alert"])
            code, _text, doc = capture_main(independent_monitor)
            self.assertEqual(code, 0)
            self.assertEqual(doc["mode"], "inert")
            self.assertFalse(doc["network"])

    def test_enabled_probe_refuses_remote_without_connecting(self):
        with patch.object(contract, "exchange", side_effect=AssertionError("network")):
            code, text, doc = capture_main(
                silent_route_check,
                KLAXON_PROBE_ENABLE="1",
                KLAXON_PROBE_BROKER="http://203.0.113.5:8590",
            )
        self.assertEqual(code, 2)
        self.assertEqual(doc["error"], "remote_blocked")
        self.assertNotIn("203.0.113.5", text)

    def test_health_metrics_strip_poison_and_do_not_publish(self):
        health = {
            "healthy": True, "db": True, "ntfy": False,
            "open_unacked_t5": 1, "title": POISON, "token": POISON,
            "counts_by_source": {"pc": 4, POISON: 9},
        }
        server, _thread = serve([reply(200, health)])
        self.addCleanup(lambda: stop_server(server))
        port = server.server_address[1]
        code, text, doc = capture_main(
            silent_route_check,
            KLAXON_PROBE_ENABLE="1",
            KLAXON_PROBE_BROKER=f"http://127.0.0.1:{port}",
            KLAXON_PROBE_KEY_FILE=None,
        )
        self.assertEqual(code, 0, text)
        self.assertNotIn(POISON, text)
        self.assertTrue(doc["broker_up"])
        self.assertFalse(doc["sent_alert"])
        self.assertFalse(doc["route_check_performed"])
        self.assertEqual(doc["metrics"]["ntfy_accepting"], False)
        self.assertEqual(doc["metrics"]["counts_by_source"], {"pc": 4})
        self.assertEqual([hit["path"] for hit in server.hits], ["/v1/health"])
        self.assertFalse(any(server.auth_present))

    def test_silent_post_is_marker_only_and_records_state(self):
        health = {"healthy": True, "db": True, "ntfy": True, "title": POISON}
        server, _thread = serve([
            reply(200, health),
            reply(200, {"ok": True, "title": POISON}),
        ])
        self.addCleanup(lambda: stop_server(server))
        server.expected_auth = "Bearer " + KEY
        port = server.server_address[1]
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "probe.key"
            key_path.write_text(KEY + "\n", encoding="utf-8")
            state = str(Path(tmp) / "state.json")
            code, text, doc = capture_main(
                silent_route_check,
                KLAXON_PROBE_ENABLE="1",
                KLAXON_PROBE_BROKER=f"http://127.0.0.1:{port}",
                KLAXON_PROBE_SILENT_POST="1",
                KLAXON_PROBE_KEY_FILE=str(key_path),
                KLAXON_PROBE_STATE=state,
            )
            self.assertEqual(code, 0, text)
            self.assertNotIn(KEY, text)
            self.assertNotIn(POISON, text)
            self.assertTrue(doc["route_check_ok"])
            self.assertTrue(doc["route_check_supported"])
            self.assertEqual([hit["path"] for hit in server.hits], ["/v1/health", "/v1/route-check"])
            self.assertEqual(server.hits[1]["body"], b'{"mode":"silent"}')
            self.assertTrue(all(server.auth_match))
            saved = json.loads(Path(state).read_text(encoding="utf-8"))
            self.assertEqual(set(saved), {"last_ok", "last_success_unix"})
            self.assertTrue(saved["last_ok"])

    def test_missing_route_check_does_not_publish(self):
        server, _thread = serve([reply(200, {"healthy": True, "db": True, "ntfy": True}), reply(404, {"detail": "no"})])
        self.addCleanup(lambda: stop_server(server))
        server.expected_auth = None
        port = server.server_address[1]
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            contract.save_state(str(state), True, now=50)
            code, text, doc = capture_main(
                silent_route_check,
                KLAXON_PROBE_ENABLE="1",
                KLAXON_PROBE_BROKER=f"http://127.0.0.1:{port}",
                KLAXON_PROBE_SILENT_POST="1",
                KLAXON_PROBE_STATE=str(state),
            )
            self.assertEqual(code, 0, text)
            self.assertFalse(doc["route_check_supported"])
            self.assertFalse(doc["route_check_ok"])
            self.assertFalse(doc["sent_alert"])
            self.assertEqual([hit["path"] for hit in server.hits], ["/v1/health", "/v1/route-check"])
            saved = json.loads(state.read_text(encoding="utf-8"))
            self.assertFalse(saved["last_ok"])
            self.assertEqual(saved["last_success_unix"], 50)

    def test_redirect_is_not_followed(self):
        server, _thread = serve([redirect_to_closed_port()])
        self.addCleanup(lambda: stop_server(server))
        server.expected_auth = None
        port = server.server_address[1]
        started = time.monotonic()
        code, text, doc = capture_main(
            silent_route_check,
            KLAXON_PROBE_ENABLE="1",
            KLAXON_PROBE_BROKER=f"http://127.0.0.1:{port}",
            KLAXON_PROBE_TIMEOUT="2",
        )
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(code, 0, text)
        self.assertEqual(doc["http_status"], 302)
        self.assertEqual(len(server.hits), 1)
        self.assertNotIn(POISON, text)

    def test_monitor_reports_dead_broker_and_keeps_route_clock(self):
        port = closed_port()
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            contract.save_state(str(state), True, now=time.time() - 30)
            code, text, doc = capture_main(
                independent_monitor,
                KLAXON_MONITOR_ENABLE="1",
                KLAXON_MONITOR_HEALTH_URL=f"http://127.0.0.1:{port}/v1/health",
                KLAXON_PROBE_STATE=str(state),
                KLAXON_MONITOR_TIMEOUT="2",
            )
        self.assertEqual(code, 1, text)
        self.assertFalse(doc["broker_up"])
        self.assertFalse(doc["metrics"]["broker_up"])
        self.assertGreaterEqual(doc["metrics"]["seconds_since_route_check"], 25)
        self.assertNotIn("Traceback", text)
        self.assertNotIn("actively refused", text.lower())

    def test_monitor_strips_poison_and_pages_when_unhealthy(self):
        server, _thread = serve([reply(200, {
            "healthy": False, "db": True, "ntfy": True, "title": POISON, "body": POISON,
            "seconds_since_route_check": 1,
        })])
        self.addCleanup(lambda: stop_server(server))
        server.expected_auth = None
        port = server.server_address[1]
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            contract.save_state(str(state), True, now=time.time() - 40)
            code, text, doc = capture_main(
                independent_monitor,
                KLAXON_MONITOR_ENABLE="1",
                KLAXON_MONITOR_HEALTH_URL=f"http://127.0.0.1:{port}/v1/health",
                KLAXON_PROBE_STATE=str(state),
            )
        self.assertEqual(code, 1, text)
        self.assertNotIn(POISON, text)
        self.assertTrue(doc["broker_up"])
        self.assertFalse(doc["metrics"]["healthy"])
        self.assertGreaterEqual(doc["metrics"]["seconds_since_route_check"], 30)

    def test_probe_sources_have_no_production_target(self):
        banned = ("203.0.113.61", "internal.example.invalid", "/v1/alert")
        for path in PROBES.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for item in banned:
                self.assertNotIn(item, text, f"{path.name} contains {item}")


class PhoneDrillTests(unittest.TestCase):
    def test_drill_never_connects(self):
        with patch.object(contract, "exchange", side_effect=AssertionError("network")):
            code, text, doc = capture_main(phone_presentation_drill)
            self.assertEqual(code, 2)
            self.assertEqual(doc["mode"], "not-approved")
            self.assertFalse(doc["sends_alert"])
            self.assertNotIn("http", text)
            code, text, doc = capture_main(
                phone_presentation_drill,
                KLAXON_DRILL_APPROVED="1",
                KLAXON_DRILL_APPROVAL_REF="change-window-1",
            )
        self.assertEqual(code, 0, text)
        self.assertFalse(doc["network"])
        self.assertFalse(doc["sends_alert"])
        self.assertFalse(doc["proves_phone_presentation"])
        joined = " ".join(doc["steps"]).lower()
        self.assertIn("phone", joined)
        self.assertIn("pc", joined)
        self.assertIn("pc_unavailable_confirmed", doc["evidence_fields"])
        self.assertIn("phone_observed", doc["evidence_fields"])


if __name__ == "__main__":
    unittest.main()
