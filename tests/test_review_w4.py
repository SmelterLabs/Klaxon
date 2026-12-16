"""Verification tests for w4 review findings on helpers/alert.sh, helpers/alert.ps1, and deploy/CONTRACT.md.

All tests run offline against loopback HTTP mocks, temp dirs, and fake keys.
"""
from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
ALERT_SH = ROOT / "helpers" / "alert.sh"
ALERT_PS1 = ROOT / "helpers" / "alert.ps1"
CONTRACT_MD = ROOT / "deploy" / "CONTRACT.md"
GITATTRIBUTES = ROOT / ".gitattributes"
FAKE_KEY = "fake-review-key-w4"


def _git_bash_path(path: Path) -> str:
    """Path as the bash under test sees it: /c/... under git-bash, unchanged on POSIX."""
    resolved = path.resolve()
    if os.name != "nt":
        return str(resolved)
    drive = resolved.drive.rstrip(":").lower()
    tail = resolved.as_posix().split(":", 1)[1]
    return f"/{drive}{tail}"


def _find_bash() -> Path:
    for cand in (
        Path(r"C:\Program Files\Git\bin\bash.exe"),
        Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
    ):
        if cand.exists():
            return cand
    found = shutil.which("bash")
    if found:
        return Path(found)
    raise unittest.SkipTest("bash not available")


class _MockBroker(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def _dispatch(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        self.server.hits.append({
            "method": self.command,
            "path": urlparse(self.path).path,
            "headers": dict(self.headers),
            "body": body,
        })
        handler = self.server.steps.pop(0) if self.server.steps else None
        if handler is None:
            self._send_json(500, {"detail": "no scripted reply"})
            return
        handler(self)

    def _send_json(self, status: int, obj: dict | str) -> None:
        raw = obj.encode("utf-8") if isinstance(obj, str) else json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt, *args):
        return


def _start_server(steps=()):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockBroker)
    srv.hits = []
    srv.steps = list(steps)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _stop_server(srv):
    srv.shutdown()
    srv.server_close()


class ReviewW4HelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.work = tempfile.TemporaryDirectory()
        cls.work_path = Path(cls.work.name)
        cls.key_file = cls.work_path / "fake.key"
        cls.key_file.write_text(FAKE_KEY + "\n", encoding="utf-8")
        cls.empty_key_file = cls.work_path / "empty.key"
        cls.empty_key_file.write_bytes(b"")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.work.cleanup()

    def _ps_env(self, broker_url: str, key_file: Path | None = None, **extra: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KLAXON_")}
        env["KLAXON_BROKER"] = broker_url
        env["KLAXON_KEY_FILE"] = str(key_file or self.key_file)
        env["KLAXON_RETRIES"] = extra.pop("KLAXON_RETRIES", "0")
        env["KLAXON_TIMEOUT"] = extra.pop("KLAXON_TIMEOUT", "2")
        env["KLAXON_RETRY_DELAY"] = extra.pop("KLAXON_RETRY_DELAY", "0")
        env.update(extra)
        return env

    def _sh_env(self, broker_url: str, **extra: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KLAXON_")}
        env["KLAXON_BROKER"] = broker_url
        env["KLAXON_KEY_FILE"] = _git_bash_path(self.key_file)
        env["KLAXON_RETRIES"] = extra.pop("KLAXON_RETRIES", "0")
        env["KLAXON_TIMEOUT"] = extra.pop("KLAXON_TIMEOUT", "1")
        env["KLAXON_RETRY_DELAY"] = extra.pop("KLAXON_RETRY_DELAY", "0")
        env["MSYS2_ARG_CONV_EXCL"] = "http://;https://"
        # A caller that disables git-bash path conversion would stop the native
        # Windows Python from opening the helper's temp files.
        env.pop("MSYS_NO_PATHCONV", None)
        # mktemp must land where both bash and a native Windows Python can open it.
        env["TMPDIR"] = _git_bash_path(self.work_path)
        env["TEMP"] = env["TMP"] = str(self.work_path)
        python_dir = Path(os.sys.executable).parent
        shim_bin = self.work_path / "sh-shim"
        shim_bin.mkdir(exist_ok=True)
        (shim_bin / "python3").write_text(
            f'#!/bin/sh\nexec "{_git_bash_path(Path(os.sys.executable))}" "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        (shim_bin / "python3").chmod(0o755)  # needed on POSIX
        env["PATH"] = f"{shim_bin}{os.pathsep}{python_dir}{os.pathsep}{env.get('PATH', '')}"
        env.update(extra)
        return env

    def _ps_shells(self) -> list[str]:
        return [exe for exe in ("powershell.exe", "pwsh") if shutil.which(exe)]

    def test_alert_ps1_works_on_windows_powershell_5_1(self) -> None:
        """Finding 1: alert.ps1 must work under Windows PowerShell 5.1 (and pwsh)."""
        for shell in self._ps_shells():
            with self.subTest(shell=shell):
                def ok_durable(h):
                    h._send_json(200, {"durable": True, "id": "kx-ps51", "suppressed": False, "delivered": ["ntfy"]})

                srv = _start_server([ok_durable])
                self.addCleanup(lambda s=srv: _stop_server(s))
                env = self._ps_env(f"http://127.0.0.1:{srv.server_address[1]}")
                proc = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                     "-Severity", "4", "-Title", "ps51 check"],
                    env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r} stdout={proc.stdout!r}")
                self.assertEqual(len(srv.hits), 1)
                self.assertEqual(json.loads(proc.stdout)["id"], "kx-ps51")

    def test_alert_ps1_dns_failure_matches_ps51_message_as_not_sent(self) -> None:
        """Finding 3: Get-Transport classifies PS 5.1 'The remote name could not be resolved' as not_sent."""
        if not shutil.which("powershell.exe"):
            return
        ps1_text = ALERT_PS1.read_text(encoding="utf-8")
        start = ps1_text.index("function Get-Transport")
        end = ps1_text.index("function Write-Ambiguous")
        get_transport_fn = ps1_text[start:end]
        check = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             f"{get_transport_fn}\n"
             "$err = New-Object System.Net.WebException('The remote name could not be resolved: nonexistent.invalid', [System.Net.WebExceptionStatus]::NameResolutionFailure)\n"
             "Write-Output (Get-Transport $err)"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(check.stdout.strip(), "not_sent")

    def test_alert_ps1_sends_utf8_bytes_not_latin1_on_ps51(self) -> None:
        """Finding 2: alert.ps1 sends UTF-8 JSON bytes with charset across powershell.exe and pwsh."""
        title = "caf\u00e9 \u2014 check"
        for shell in self._ps_shells():
            with self.subTest(shell=shell):
                def ok_uni(h):
                    h._send_json(200, {"durable": True, "id": "kx-uni", "suppressed": False, "delivered": ["ntfy"], "title": title})

                srv = _start_server([ok_uni])
                self.addCleanup(lambda s=srv: _stop_server(s))
                env = self._ps_env(f"http://127.0.0.1:{srv.server_address[1]}")
                proc = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                     "-Severity", "2", "-Title", title],
                    env=env, capture_output=True, text=True, encoding="utf-8", timeout=20,
                )
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
                self.assertEqual(len(srv.hits), 1)
                ct = srv.hits[0]["headers"].get("Content-Type", "")
                self.assertIn("charset=utf-8", ct.lower())
                decoded = json.loads(srv.hits[0]["body"].decode("utf-8"))
                self.assertEqual(decoded["title"], title)
                self.assertEqual(json.loads(proc.stdout)["title"], title)

    def test_alert_ps1_does_not_follow_302_redirect_and_exit_0(self) -> None:
        """Finding 4: alert.ps1 must not follow HTTP 302 redirects."""
        for shell in self._ps_shells():
            with self.subTest(shell=shell):
                tgt = _start_server([lambda h: h._send_json(200, {"id": "not-an-alert-post"})])
                self.addCleanup(lambda s=tgt: _stop_server(s))

                def send_302(h):
                    h.send_response(302)
                    h.send_header("Location", f"http://127.0.0.1:{tgt.server_address[1]}/redirected-get")
                    h.send_header("Content-Length", "0")
                    h.end_headers()

                src = _start_server([send_302])
                self.addCleanup(lambda s=src: _stop_server(s))
                env = self._ps_env(f"http://127.0.0.1:{src.server_address[1]}")
                proc = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                     "-Severity", "4", "-Title", "redirect check"],
                    env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(tgt.hits, [], f"{shell}: alert.ps1 followed 302 redirect")
                self.assertEqual(proc.returncode, 3, f"stderr={proc.stderr!r}")

    def test_alert_ps1_rejects_trailing_newline_in_request_id(self) -> None:
        """Finding 7: alert.ps1 anchors RequestId regex with \\A and \\z and rejects trailing newline."""
        for shell in self._ps_shells():
            with self.subTest(shell=shell):
                srv = _start_server([lambda h: h._send_json(500, {"detail": "err"})])
                self.addCleanup(lambda s=srv: _stop_server(s))
                env = self._ps_env(
                    f"http://127.0.0.1:{srv.server_address[1]}",
                    KLAXON_REQUEST_ID="req-newline-1\n",
                )
                proc = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                     "-Severity", "2", "-Title", "newline req_id"],
                    env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(srv.hits, [])

    def test_alert_ps1_empty_key_file_and_invalid_timeout_errors(self) -> None:
        """Finding 8: 0-byte key file and invalid timeout/retries fail cleanly with exit 1."""
        for shell in self._ps_shells():
            with self.subTest(shell=shell):
                env = self._ps_env("http://127.0.0.1:9", key_file=self.empty_key_file)
                proc = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                     "-Severity", "2", "-Title", "empty key"],
                    env=env, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertIn("key file is empty", proc.stderr)
                self.assertNotIn("null-valued expression", proc.stderr)

                env_bad_t = self._ps_env("http://127.0.0.1:9", KLAXON_TIMEOUT="0")
                proc_t = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                     "-Severity", "2", "-Title", "bad timeout"],
                    env=env_bad_t, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(proc_t.returncode, 1)
                self.assertIn("KLAXON_TIMEOUT", proc_t.stderr)

    def test_alert_sh_malformed_url_curl_3_is_not_sent_exit_1(self) -> None:
        """Finding 6: helpers/alert.sh classifies pre-request curl failure (exit 3) as not_sent (exit 1)."""
        bash = _find_bash()
        env = self._sh_env("http://[::1")
        proc = subprocess.run(
            [str(bash), _git_bash_path(ALERT_SH), "2", "bad url"],
            env=env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")

    def test_non_2xx_durable_body_is_not_trusted_as_durable(self) -> None:
        """Finding 6: helpers require 2xx before trusting durable=true or durable=false."""
        bash = _find_bash()
        for code in (400, 500):
            with self.subTest(code=code):
                srv = _start_server([lambda h, c=code: h._send_json(c, {"durable": True, "id": "kx-bad", "suppressed": False, "delivered": []})])
                self.addCleanup(lambda s=srv: _stop_server(s))
                expected_rc = 1 if code == 400 else 3

                proc_sh = subprocess.run(
                    [str(bash), _git_bash_path(ALERT_SH), "2", "non2xx"],
                    env=self._sh_env(f"http://127.0.0.1:{srv.server_address[1]}"),
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(proc_sh.returncode, expected_rc, proc_sh.stderr)

                for shell in self._ps_shells():
                    srv.steps[:] = [lambda h, c=code: h._send_json(c, {"durable": True, "id": "kx-bad", "suppressed": False, "delivered": []})]
                    proc_ps = subprocess.run(
                        [shell, "-NoProfile", "-NonInteractive", "-File", str(ALERT_PS1),
                         "-Severity", "2", "-Title", "non2xx"],
                        env=self._ps_env(f"http://127.0.0.1:{srv.server_address[1]}"),
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(proc_ps.returncode, expected_rc, f"{shell}: {proc_ps.stderr}")

    def test_contract_md_and_gitattributes_match_branch(self) -> None:
        """Findings 5.2 & 6 & LF: CONTRACT.md describes integrated broker + exit 3 retry rule; .gitattributes pins *.sh."""
        contract_text = CONTRACT_MD.read_text(encoding="utf-8")
        self.assertNotIn("No broker in the production or w1 trees implements that route.", contract_text)
        self.assertNotIn("This worktree's `broker/klaxon_broker.py` is the production broker.", contract_text)
        self.assertIn("KLAXON_REQUEST_ID", contract_text)
        self.assertTrue(GITATTRIBUTES.is_file())
        self.assertIn("*.sh text eol=lf", GITATTRIBUTES.read_text(encoding="utf-8"))
        self.assertNotIn(b"\r\n", ALERT_SH.read_bytes())


if __name__ == "__main__":
    unittest.main()
