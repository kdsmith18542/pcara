"""Tests for V1-03 HTTPS allow-list clone hardening (stdlib only)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "services") not in sys.path:
    sys.path.insert(0, str(ROOT / "services"))

from common.repo_clone import (  # noqa: E402
    CloneError,
    cleanup_repository,
    clone_repository,
    redact_text,
    validate_clone_url,
)


def _write_fake_git(directory: Path, name: str, body: str) -> Path:
    script = directory / name
    script.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    if os.name == "nt":
        # Windows cannot execute shebang scripts directly; use a .cmd launcher
        # that runs the same Python body through the current interpreter.
        launcher = directory / f"{script.stem}.cmd"
        launcher.write_text(
            f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n',
            encoding="utf-8",
        )
        return launcher
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


class CloneHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.base = self.root / "repos"

    def tearDown(self):
        self.temp.cleanup()

    def test_validate_clone_url_enforces_https_allowlist_and_shape(self):
        self.assertEqual(
            validate_clone_url("https://github.com/owner/repo"),
            "https://github.com/owner/repo.git",
        )
        self.assertEqual(
            validate_clone_url("https://github.com/owner/repo.git"),
            "https://github.com/owner/repo.git",
        )
        for bad in [
            "",
            "http://github.com/owner/repo",
            "git@github.com:owner/repo.git",
            "https://user:secret@github.com/owner/repo.git",
            "https://localhost/owner/repo.git",
            "https://127.0.0.1/owner/repo.git",
            "https://evil.example/owner/repo.git",
            "https://github.com/owner/repo.git?token=abc",
            "https://github.com:8443/owner/repo.git",
            "https://github.com/only-owner",
        ]:
            with self.subTest(url=bad):
                with self.assertRaises(CloneError):
                    validate_clone_url(bad)
        with unittest.mock.patch.dict(
            os.environ, {"PCARA_CLONE_ALLOWED_HOSTS": "git.example.com"}, clear=False
        ):
            self.assertEqual(
                validate_clone_url("https://git.example.com/owner/repo"),
                "https://git.example.com/owner/repo.git",
            )

    def test_redact_text_hides_credentials_and_query_tokens(self):
        redacted = redact_text(
            "clone https://user:secret@github.com/o/r.git?token=abc&x=1 failed"
        )
        self.assertNotIn("secret", redacted)
        self.assertNotIn("user:secret", redacted)
        self.assertNotIn("abc", redacted)
        self.assertIn("https://***@github.com/o/r.git?token=***&x=1", redacted)

    def test_clone_uses_bounded_git_flags_and_unique_job_workdir(self):
        log = self.root / "git.log"
        fake_git = _write_fake_git(
            self.root,
            "git_ok.py",
            f"""
import json, pathlib, sys
dest = pathlib.Path(sys.argv[-1])
log = pathlib.Path({str(log)!r})
with log.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
dest.mkdir(parents=True, exist_ok=True)
(dest / "hello.txt").write_text("ok")
""",
        )
        first = Path(
            clone_repository(
                "https://github.com/example/demo",
                "job-1",
                self.base,
                timeout_seconds=5,
                max_size_mb=1,
                git_binary=str(fake_git),
            )
        )
        second = Path(
            clone_repository(
                "https://github.com/example/demo",
                "job-2",
                self.base,
                timeout_seconds=5,
                max_size_mb=1,
                git_binary=str(fake_git),
            )
        )
        self.assertNotEqual(first.parent, second.parent)
        self.assertTrue((first / "hello.txt").exists())
        args = json.loads(log.read_text().strip().splitlines()[0])
        self.assertIn("--depth", args)
        self.assertIn("1", args)
        self.assertIn("protocol.file.allow=never", args)
        self.assertIn("http.followRedirects=false", args)
        self.assertIn("https://github.com/example/demo.git", args)
        cleanup_repository(first, self.base)
        self.assertFalse(first.parent.exists())
        cleanup_repository(second, self.base)
        self.assertFalse(second.parent.exists())

    def test_clone_timeout_kills_process_and_cleans_workdir(self):
        fake_git = _write_fake_git(
            self.root,
            "git_sleep.py",
            "import time\ntime.sleep(5)\n",
        )
        started = time.monotonic()
        with self.assertRaises(CloneError) as raised:
            clone_repository(
                "https://github.com/example/demo",
                "slow",
                self.base,
                timeout_seconds=0.2,
                git_binary=str(fake_git),
            )
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertIn("timed out", str(raised.exception))
        self.assertEqual(list(self.base.iterdir()), [])

    def test_clone_enforces_size_and_file_count_limits_and_rejects_symlinks(self):
        big_git = _write_fake_git(
            self.root,
            "git_big.py",
            """
import pathlib, sys
dest = pathlib.Path(sys.argv[-1])
dest.mkdir(parents=True, exist_ok=True)
(dest / "big.bin").write_bytes(b"x" * (2 * 1024 * 1024))
(dest / "a.txt").write_text("a")
(dest / "b.txt").write_text("b")
""",
        )
        with self.assertRaises(CloneError) as size_error:
            clone_repository(
                "https://github.com/example/demo",
                "big",
                self.base,
                max_size_mb=0.001,
                git_binary=str(big_git),
            )
        self.assertIn("size limit", str(size_error.exception))
        with self.assertRaises(CloneError) as count_error:
            clone_repository(
                "https://github.com/example/demo",
                "many",
                self.base,
                max_size_mb=10,
                max_files=2,
                git_binary=str(big_git),
            )
        self.assertIn("file-count limit", str(count_error.exception))
        self.assertEqual(list(self.base.iterdir()), [])

        symlink_git = _write_fake_git(
            self.root,
            "git_symlink.py",
            """
import os, pathlib, sys
dest = pathlib.Path(sys.argv[-1])
dest.mkdir(parents=True, exist_ok=True)
os.symlink("/etc/passwd", dest / "escape")
""",
        )
        with self.assertRaises(CloneError) as link_error:
            clone_repository(
                "https://github.com/example/demo",
                "link",
                self.base,
                git_binary=str(symlink_git),
            )
        self.assertIn("symbolic links", str(link_error.exception))
        self.assertEqual(list(self.base.iterdir()), [])

    def test_clone_failure_redacts_credentials_from_stderr(self):
        fake_git = _write_fake_git(
            self.root,
            "git_fail.py",
            """
import sys
sys.stderr.write("fatal: could not read from https://user:topsecret@github.com/x/y.git?token=abc123\\n")
sys.exit(128)
""",
        )
        with self.assertRaises(CloneError) as raised:
            clone_repository(
                "https://github.com/example/demo",
                "fail",
                self.base,
                git_binary=str(fake_git),
            )
        message = str(raised.exception)
        self.assertNotIn("topsecret", message)
        self.assertNotIn("abc123", message)
        self.assertIn("https://***@github.com", message)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_cleanup_refuses_paths_outside_base_dir(self):
        outside = self.root / "outside"
        outside.mkdir()
        sentinel = outside / "keep.txt"
        sentinel.write_text("keep")
        cleanup_repository(outside, self.base)
        self.assertTrue(sentinel.exists())


import unittest.mock  # noqa: E402

if __name__ == "__main__":
    unittest.main()
