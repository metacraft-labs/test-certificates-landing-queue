"""The register and close commands, end to end against real repositories."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.cli import main
from landing_queue.registry import entry
from landing_queue.store import RecordStore


class CliTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.records = self.scratch.clone("records", self.scratch.root / "records")
        self.scratch.origin("proj")
        self.project = self.scratch.clone("proj", self.scratch.root / "proj")
        git(self.project, "switch", "--quiet", "-c", "feat")
        (self.project / "f").write_text("f\n")
        git(self.project, "add", "f")
        git(self.project, "commit", "--quiet", "-m", "f")
        git(self.project, "push", "--quiet", "origin", "feat")
        self.tip = git(self.project, "rev-parse", "HEAD")

    def run_cli(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = main(list(args))
        return code, out.getvalue()

    def store(self) -> RecordStore:
        return RecordStore(self.records, branch="main")

    def test_register_then_close(self) -> None:
        code, out = self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--session", "host:win", "--manager", "mgr-host:mgr", "--target", "main",
        )
        self.assertEqual(code, 0, out)
        got = entry(self.store(), "proj", "feat")
        self.assertEqual((got.session, got.target, got.state), ("host:win@mgr-host:mgr", "main", "active"))

        code, out = self.run_cli(
            "close", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--project", str(self.project),
        )
        self.assertEqual(code, 0, out)
        got = entry(self.store(), "proj", "feat")
        self.assertEqual((got.state, got.closed_tip), ("closed", self.tip))

    def test_a_manager_must_be_host_and_window(self) -> None:
        for manager in ("ah-mgr-1", "-x:y", "h:-w"):
            with self.subTest(manager=manager):
                code, out = self.run_cli(
                    "register", "--store", str(self.records), "--repo", "proj", "--branch",
                    "feat", "--session", "host:win", f"--manager={manager}",
                )
                self.assertNotEqual(code, 0)
                self.assertIn("manager must be <host>:<window>", out)
                self.assertIsNone(entry(self.store(), "proj", "feat"))

    def test_a_session_that_would_be_read_back_differently_is_refused(self) -> None:
        # Without --manager, "h:a@b:c" would read as window "a" of h with
        # the manager b:c.
        code, out = self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--session", "h:a@b:c")
        self.assertNotEqual(code, 0)
        self.assertIn("would be read back as", out)
        self.assertIsNone(entry(self.store(), "proj", "feat"))
        code, out = self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--session", "bare-1:lq3@agent-upgrades", "--manager", "m4:mgr")
        self.assertEqual(code, 0, out)

    def test_mode_shows_and_sets(self) -> None:
        code, out = self.run_cli("mode", "--store", str(self.records), "--repo", "proj")
        self.assertEqual((code, out.strip()), (0, "direct"))
        code, out = self.run_cli("mode", "--store", str(self.records), "--repo", "proj", "queue")
        self.assertEqual(code, 0, out)
        code, out = self.run_cli("mode", "--store", str(self.records), "--repo", "proj")
        self.assertEqual(out.strip(), "queue")

    def test_pre_push_check_reads_git_s_protocol(self) -> None:
        # A push of a branch that is not managed: nothing to say, exit 0.
        tip = self.tip
        import io as io_module
        from unittest import mock
        stdin = io_module.StringIO(f"refs/heads/x {tip} refs/heads/x {'0' * 40}\n")
        import os
        cwd = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, cwd)
        with mock.patch("sys.stdin", stdin):
            code, out = self.run_cli("pre-push-check", "origin", str(self.project))
        self.assertEqual((code, out), (0, ""))

    def test_close_of_a_branch_the_remote_lacks(self) -> None:
        self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "gone",
            "--session", "h:w",
        )
        code, out = self.run_cli(
            "close", "--store", str(self.records), "--repo", "proj", "--branch", "gone",
            "--project", str(self.project),
        )
        self.assertEqual(code, 0, out)
        self.assertIn("nothing is left to land", out)
        got = entry(self.store(), "proj", "gone")
        self.assertEqual((got.state, got.closed_tip), ("closed", None))

    def test_close_takes_the_exact_branch(self) -> None:
        # A ref that ends like the branch's must not be mistaken for it.
        git(self.project, "push", "--quiet", "origin", "HEAD~0:refs/heads/x/refs/heads/feat")
        self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--session", "h:w",
        )
        (self.project / "g").write_text("g\n")
        git(self.project, "add", "g")
        git(self.project, "commit", "--quiet", "-m", "g")
        git(self.project, "push", "--quiet", "origin", "feat")
        tip = git(self.project, "rev-parse", "HEAD")
        code, out = self.run_cli(
            "close", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--project", str(self.project),
        )
        self.assertEqual(code, 0, out)
        self.assertEqual(entry(self.store(), "proj", "feat").closed_tip, tip)

    def test_a_bad_name_is_a_clear_error(self) -> None:
        code, out = self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "a..b",
            "--session", "h:w",
        )
        self.assertEqual(code, 1)
        self.assertIn("not a branch name", out)

    def test_the_store_branch_defaults_to_the_store_clones_default(self) -> None:
        code, out = self.run_cli(
            "register", "--store", str(self.records), "--repo", "proj", "--branch", "feat",
            "--session", "h:w",
        )
        self.assertEqual(code, 0, out)
        self.assertIsNotNone(entry(self.store(), "proj", "feat"))


if __name__ == "__main__":
    unittest.main()
