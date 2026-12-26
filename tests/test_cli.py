"""The command line, end to end against real repositories."""

from __future__ import annotations

import io
import shutil
import tempfile
from pathlib import Path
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
            "--session", "host-1:lane-3@upgrades", "--manager", "hq:mgr")
        self.assertEqual(code, 0, out)

    def test_mode_shows_and_sets(self) -> None:
        code, out = self.run_cli("mode", "--store", str(self.records), "--repo", "proj")
        self.assertEqual((code, out.strip()), (0, "direct"))
        code, out = self.run_cli("mode", "--store", str(self.records), "--repo", "proj", "queue")
        self.assertEqual(code, 0, out)
        code, out = self.run_cli("mode", "--store", str(self.records), "--repo", "proj")
        self.assertEqual(out.strip(), "queue")

    def test_pre_push_check_reads_git_s_protocol_and_refuses(self) -> None:
        # A managed project with a registered branch, and git's protocol on
        # standard input: the command's exit status is the hook's verdict.
        import os, subprocess, sys
        from gitfixture import git_env
        from landing_queue.registry import register
        from datetime import datetime, timezone
        seed = self.scratch.seed("proj")
        (seed / ".landing-queue.toml").write_text('landing_branch = "main"\n')
        git(seed, "add", ".landing-queue.toml")
        git(seed, "commit", "--quiet", "-m", "plug-in")
        git(seed, "push", "--quiet", "origin", "main")
        git(self.project, "fetch", "--quiet", "origin")
        git(self.project, "remote", "set-head", "origin", "main")
        register(self.store(), "proj", "feat", session="h:w", registered_by="t",
                 now=datetime(2026, 12, 8, tzinfo=timezone.utc))
        git(self.project, "commit", "--quiet", "--amend", "-m", "rewritten")
        local = git(self.project, "rev-parse", "HEAD")
        src = Path(__file__).resolve().parent.parent / "src"
        done = subprocess.run(
            [sys.executable, "-m", "landing_queue.cli", "pre-push-check", "origin",
             str(self.scratch.root / "origins" / "proj.git")],
            cwd=self.project, text=True, capture_output=True,
            input=f"refs/heads/feat {local} refs/heads/feat {self.tip}\n",
            env={**git_env(), "PYTHONPATH": str(src), "LANDING_STORE": str(self.records),
                 "LANDING_REPO": "proj"})
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)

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



class StepManagedHooksTest(unittest.TestCase):
    """The step parses --managed-hooks into its request.

    run_step is replaced by a spy (the one mock here): the test is about
    the request the command line builds, not about gating, which the gate
    tests cover with real repositories.
    """

    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-cli-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def request_for(self, *extra: str):
        from unittest import mock

        from landing_queue import cli, gate

        seen = []

        def spy(request, status, **kwargs):
            seen.append(request)
            return gate.GateOutcome(gate.QUEUE_ERROR, "test", "spy")

        argv = ["step", "--checkout", str(self.dir), "--tip", "a" * 40, "--base", "b" * 40,
                "--branch", "main", "--url", "https://h.example/r.git",
                "--state-dir", str(self.dir / "state"), "--status", str(self.dir / "status"),
                "--log", str(self.dir / "log"), "--scratch", str(self.dir / "scratch"), *extra]
        with mock.patch.object(gate, "run_step", spy), mock.patch.object(gate, "become_subreaper"):
            try:
                cli._step(cli._parser().parse_args(argv))
            except SystemExit:
                pass
        return seen

    def test_the_manifest_reaches_the_request(self) -> None:
        from landing_queue import hookset

        manifest = self.dir / "managed-hooks"
        manifest.write_text("product pre-push " + "a" * 64 + "\n")
        seen = self.request_for("--managed-hooks", str(manifest))
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].managed_hooks, hookset.parse_manifest(manifest))

    def test_the_store_reaches_the_request(self) -> None:
        seen = self.request_for("--store", str(self.dir / "records"))
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].store, self.dir / "records")

    def test_the_signer_reaches_the_request(self) -> None:
        seen = self.request_for("--signing-key", str(self.dir / "key"),
                                "--signing-program", "/nix/store/x-openssh/bin/ssh-keygen",
                                "--signing-email", "queue@example.invalid",
                                "--signing-key-sha256", "a" * 64)
        self.assertEqual(len(seen), 1)
        self.assertEqual((seen[0].signer.key, seen[0].signer.public_sha256),
                         (self.dir / "key", "a" * 64))

    def test_a_partial_signer_refuses(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(
            ["step", "--checkout", str(self.dir), "--tip", "a" * 40, "--base", "b" * 40,
             "--branch", "main", "--url", "https://h.example/r.git", "--state-dir",
             str(self.dir), "--status", str(self.dir / "s"), "--log", str(self.dir / "l"),
             "--signing-key", str(self.dir / "key")])
        with self.assertRaises(cli.CliError):
            cli._signer(args)

    def test_without_it_the_request_has_none(self) -> None:
        seen = self.request_for()
        self.assertEqual(len(seen), 1)
        self.assertIsNone(seen[0].managed_hooks)
        self.assertIsNone(seen[0].signer)


class VerifyInstallCommandTest(unittest.TestCase):
    """verify-install refuses, exiting non-zero with the reason, when the
    install cannot be shown to be the recorded commit (here the record is
    the test user's, not root's)."""

    def test_an_untrusted_record_refuses(self) -> None:
        import shutil as sh

        directory = Path(tempfile.mkdtemp(prefix="landing-queue-verify-"))
        self.addCleanup(sh.rmtree, directory, True)
        record = directory / "install.record"
        record.write_text("commit=" + "a" * 40 + "\nremote=https://h.example/r.git\n"
                          "ref=refs/heads/main\n")
        record.chmod(0o644)
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["verify-install", "--install", str(directory), "--record", str(record),
                         "--install-record-sha256", "0" * 64, "--work-root", str(directory),
                         "--git", sh.which("git")])
        # Refused (only root is trusted there), with the reason; which check
        # speaks first is not the point.
        self.assertNotEqual(code, 0)
        self.assertIn("can be changed by others", err.getvalue())



class PinnedFlagsOnceTest(unittest.TestCase):
    """A chain flag given twice on the command line refuses: argparse would
    keep the last, and a pinned value given twice is not clear."""

    def test_each_chain_flag_given_twice_refuses(self) -> None:
        for flag in ("--chain-files", "--chain-build-file", "--chain-build-variable"):
            with self.subTest(flag=flag):
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    main(["run", flag, "a", flag, "b"])
                self.assertEqual(caught.exception.code, 2)
                self.assertIn(f"{flag} is given more than once", err.getvalue())

    def test_once_is_taken(self) -> None:
        # The control: the same flags once each get as far as the
        # configuration, which this test leaves incomplete.
        err = io.StringIO()
        with redirect_stderr(err):
            try:
                main(["run", "--chain-files", "a", "--chain-build-file", "a",
                      "--chain-build-variable", "B"])
            except SystemExit as stopped:
                self.assertNotEqual(stopped.code, 2, err.getvalue())
        self.assertNotIn("more than once", err.getvalue())


if __name__ == "__main__":
    unittest.main()
