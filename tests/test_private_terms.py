"""No file in the public repository may carry a term from a private denylist.

`scripts/check_private_terms.py` holds the mechanism. The list of hashed words is kept outside
the repository (the Git directory, or the file `KLAXON_PRIVATE_TERMS_FILE` names): a hashed name
or hostname is recovered by guessing, so the list must never be published. Where a list is
configured, these tests run it over every tracked file; without one that check is skipped.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_private_terms.py"


def _is_git_checkout() -> bool:
    res = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return res.returncode == 0 and res.stdout.strip() == "true"


def _load():
    spec = importlib.util.spec_from_file_location("check_private_terms", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivateTermsTests(unittest.TestCase):
    def _run_main(self, mod, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = mod.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_denylist_is_never_tracked(self):
        if not _is_git_checkout():
            self.skipTest("not a Git checkout")
        mod = _load()
        tracked = [p.relative_to(ROOT).as_posix() for p in mod.tracked_files() if p.exists()]
        self.assertEqual([name for name in tracked if name.endswith(".sha256")], [])

    def test_default_denylist_lives_in_the_git_directory(self):
        if not _is_git_checkout():
            self.skipTest("not a Git checkout")
        mod = _load()
        env = {k: v for k, v in os.environ.items() if k != mod.ENV_FILE}
        with patch.dict(os.environ, env, clear=True):
            path = mod.denylist_path()
        self.assertIsNotNone(path)
        assert path is not None
        self.assertEqual(path.name, mod.LIST_NAME)
        self.assertIn(".git", path.parts)

    def test_env_names_the_denylist(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "terms.sha256"
            path.write_text(mod._hash("privatetestword") + "\n", encoding="utf-8")
            with patch.dict(os.environ, {mod.ENV_FILE: str(path)}):
                self.assertEqual(mod.denylist_path(), path)
                self.assertEqual(mod.load_hashes(), {mod._hash("privatetestword")})

    def test_configured_denylist_is_hashed(self):
        mod = _load()
        hashes = mod.load_hashes()
        if hashes is None:
            self.skipTest("no private denylist in this checkout")
        self.assertTrue(all(len(h) == 64 and set(h) <= set("0123456789abcdef") for h in hashes))

    def test_scanner_catches_a_denied_word(self):
        mod = _load()
        word = "probe-word"
        hashes = {mod._hash("probeword")}
        self.assertEqual(mod.scan_text("ok line\nthis has probeword here", hashes), [(2, "probeword")])
        self.assertEqual(mod.scan_text(f"nothing {word} split", hashes), [])

    def test_no_private_terms_in_tracked_files(self):
        if not _is_git_checkout():
            self.skipTest("not a Git checkout")
        mod = _load()
        hashes = mod.load_hashes()
        if hashes is None:
            self.skipTest("no private denylist in this checkout")
        hits = [
            f"{p.relative_to(ROOT).as_posix()}:{line}: {w}"
            for p in mod.tracked_files()
            if p.exists()
            for line, w in mod.scan_file(p, hashes)
        ]
        self.assertEqual(hits, [], "private terms found:\n" + "\n".join(hits))

    def test_scans_paths_and_previously_excluded_text(self):
        mod = _load()
        hashes = {mod._hash("privatetestword")}
        with tempfile.TemporaryDirectory() as td:
            for name in ("LICENSE", "requirements.txt", "example.pdf"):
                path = Path(td) / name
                path.write_text("privatetestword", encoding="utf-8")
                self.assertTrue(mod.scan_file(path, hashes))
        self.assertTrue(mod.scan_bytes("privatetestword/note.txt", b"ordinary text", hashes))

    def test_scans_office_text_and_metadata(self):
        mod = _load()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("word/document.xml", "<t>privatetestword</t>")
            archive.writestr("docProps/core.xml", "<creator>privatetestword</creator>")
        self.assertEqual(
            len(mod.scan_bytes("sample.docx", buf.getvalue(), {mod._hash("privatetestword")})),
            2,
        )

    def test_no_denylist_checks_nothing(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {mod.ENV_FILE: str(Path(td) / "absent.sha256")}):
                self.assertIsNone(mod.load_hashes())
                rc, _out, err = self._run_main(mod, [])
                self.assertEqual(rc, 0)
                self.assertIn("nothing to check", err)
                rc2, _out2, err2 = self._run_main(mod, ["--staged"])
                self.assertEqual(rc2, 0)
                self.assertEqual(err2, "")

    def test_malformed_denylist_fails_closed(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.sha256"
            with patch.dict(os.environ, {mod.ENV_FILE: str(path)}):
                for content in ("", "not-a-hash\n"):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "denylist"):
                        mod.load_hashes()

    def test_add_writes_to_the_local_list(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "new.sha256"
            with patch.dict(os.environ, {mod.ENV_FILE: str(path)}):
                rc, _, _ = self._run_main(mod, ["--add", "PrivateTestWord", "privatetestword", "another"])
                self.assertEqual(rc, 0)
                self.assertEqual(mod.load_hashes(), {mod._hash("privatetestword"), mod._hash("another")})
                rc2, _, _ = self._run_main(mod, ["--add", "another"])
                self.assertEqual(rc2, 0)
                self.assertEqual(len(path.read_text(encoding="utf-8").split()), 2)

    def test_add_refuses_a_term_the_scanner_can_never_match(self):
        mod = _load()
        for term in ("my-host", "box.example.net", "Two Words", "alex@example.com", "ключ", ""):
            with self.subTest(term=term), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "new.sha256"
                with patch.dict(os.environ, {mod.ENV_FILE: str(path)}):
                    rc, _, err = self._run_main(mod, ["--add", "privatetestword", term])
                    self.assertEqual(rc, 2)
                    self.assertFalse(path.exists())
                    self.assertIn("one word", err)
                    if term == "my-host":
                        self.assertIn("my host", err)

    def test_accented_words_are_found_with_or_without_their_accents(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "new.sha256"
            with patch.dict(os.environ, {mod.ENV_FILE: str(path)}):
                rc, _, _ = self._run_main(mod, ["--add", "Renée"])
                self.assertEqual(rc, 0)
                hashes = mod.load_hashes()
                assert hashes is not None
                self.assertEqual(mod.scan_text("written by renée", hashes), [(1, "renee")])
                self.assertEqual(mod.scan_text("written by RENEE", hashes), [(1, "renee")])
                self.assertEqual(mod.scan_text("written by René", hashes), [])
                self.assertEqual(mod.scan_text("prénom: renée-x", hashes), [(1, "renee")])

    def test_ci_logs_name_the_place_not_the_word(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            path = tmp_path / "terms.sha256"
            path.write_text(mod._hash("privatetestword") + "\n", encoding="utf-8")
            note = tmp_path / "note.txt"
            note.write_text("has privatetestword", encoding="utf-8")
            with patch.object(mod, "ROOT", tmp_path):
                with patch.dict(os.environ, {mod.ENV_FILE: str(path), "CI": "true"}):
                    rc, out, _ = self._run_main(mod, [str(note)])
                    self.assertEqual(rc, 1)
                    self.assertIn("note.txt:1", out)
                    self.assertNotIn("privatetestword", out)
                env = {k: v for k, v in os.environ.items() if k != "CI"}
                env[mod.ENV_FILE] = str(path)
                with patch.dict(os.environ, env, clear=True):
                    rc2, out2, _ = self._run_main(mod, [str(note)])
                    self.assertEqual(rc2, 1)
                    self.assertIn("privatetestword", out2)

    def test_staged_scan_reads_index_not_working_copy(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
            path = tmp_path / "name with spaces.txt"
            path.write_text("privatetestword", encoding="utf-8")
            subprocess.run(["git", "-C", str(tmp_path), "add", "--", path.name], check=True)
            path.write_text("clean working copy", encoding="utf-8")
            with patch.object(mod, "ROOT", tmp_path), patch.object(
                mod, "load_hashes", return_value={mod._hash("privatetestword")}
            ):
                rc, out, _ = self._run_main(mod, ["--staged"])
                self.assertEqual(rc, 1)
                self.assertIn(path.name, out)

    def test_commit_message_check_allows_author_name_but_checks_email(self):
        mod = _load()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
            for key, value in (("user.name", "privatetestword"), ("user.email", "dev@example.invalid")):
                subprocess.run(["git", "-C", str(tmp_path), "config", key, value], check=True)
            message = tmp_path / "message.txt"
            message.write_text("A product change", encoding="utf-8")
            with patch.object(mod, "ROOT", tmp_path), patch.object(
                mod, "load_hashes", return_value={mod._hash("privatetestword")}
            ):
                rc, _, _ = self._run_main(mod, ["--message", str(message)])
                self.assertEqual(rc, 0)
                subprocess.run(
                    ["git", "-C", str(tmp_path), "config", "user.email", "privatetestword@example.invalid"],
                    check=True,
                )
                rc2, _, _ = self._run_main(mod, ["--message", str(message)])
                self.assertEqual(rc2, 1)
                subprocess.run(
                    [
                        "git",
                        "-C",
                        str(tmp_path),
                        "config",
                        "user.email",
                        "123+privatetestword@users.noreply.github.com",
                    ],
                    check=True,
                )
                rc3, _, _ = self._run_main(mod, ["--message", str(message)])
                self.assertEqual(rc3, 0)


if __name__ == "__main__":
    unittest.main()
