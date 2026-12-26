"""The gate: one step on the batch tip, the certificate, and the push.

Everything here runs against real git repositories (see ``gitfixture``):
a bare origin, a gate checkout cloned from it, and real hooks. The check
the plug-in declares is a real program, ``check.py`` below, that the test
steers through a control file: it can pass and issue a certificate into a
real certificate store, fail, sleep, kill itself, change the checkout, or
push to the landing branch from another clone to cause a real lost race.
That stand-in is the "recording gate" the policy allows where a test must
fix the verdict; nothing in the queue's own code is replaced.

Most tests call :func:`run_step` in this process, so the push retry's
delays can be skipped (``sleep``). The :class:`GateRunner` tests start
the real ``step`` subcommand under a real wrap command, with a real hold
keeper pushing hold refs to the origin.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

import envcheck
from gitfixture import Scratch, git, pin_git_environment

from landing_queue import gate, hookset, processes, pushhooks
from landing_queue.gate import (
    LANDED, LOST_RACE, NO_VERDICT, QUEUE_ERROR, RED, TIMEOUT,
    GateRunner, StatusWriter, StepRequest, run_step,
)
from landing_queue.derived import DerivedSettings
from landing_queue.hold import HoldKeeper, HoldSettings

CHECK = textwrap.dedent('''
    import json, os, signal, subprocess, sys, time
    control = json.load(open(sys.argv[1]))
    record = control.get("record")
    def git(*args, cwd="."):
        return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,
                              check=True).stdout.strip()
    if record:
        holds = git("ls-remote", "origin", "refs/landing/hold/*")
        with open(record, "a") as f:
            f.write(json.dumps({"holds": holds.splitlines()}) + "\\n")
    print("checking", flush=True)
    for line in control.get("say", []):
        print(line, flush=True)
    time.sleep(control.get("sleep", 0))
    if control.get("kill"):
        os.kill(os.getpid(), signal.SIGKILL)
    if control.get("touch"):
        open(control["touch"], "w").write("x")
    if control.get("modify"):
        open(control["modify"], "a").write("changed\\n")
    race = control.get("race")
    if race:
        open(os.path.join(race["clone"], "race.txt"), "a").write("x\\n")
        git("add", "race.txt", cwd=race["clone"])
        git("commit", "-q", "-m", "race", cwd=race["clone"])
        git("push", "-q", "origin", "HEAD:main", cwd=race["clone"])
    cert = control.get("cert")
    if cert:
        tree = git("rev-parse", "HEAD^{tree}") if cert == "tree" else "0" * 40
        d = os.path.join(os.environ["TEST_CERTIFICATES_DIR"], "v1", "git-tree-sha1", tree)
        os.makedirs(d, exist_ok=True)
        content = "git-tree-sha1:" + tree
        open(os.path.join(d, "c.toml"), "w").write(f"""schema = "test-certificate.v1"
    [certificate]
    framework = "test"
    project = "proj"
    platform = "linux/x86_64"
    targets = ["{control.get('target', 'check-set')}"]
    result = "passed"
    issued_at = "2026-12-07T00:00:00Z"
    issuer = "check.py"
    [certificate.vcs]
    repo = "proj"
    content = "{content}"
    untracked = false
    [[certificate.command]]
    argv = ["check.py"]
    """)
    sys.exit(control.get("exit", 0))
''')

GATE_TOML = """
landing_branch = "main"
[gate]
step = {step}
certificate = "check-set"
red_exit = [2]
timeout = {timeout}
red_patterns = ['^(?P<hook>[a-z-]+)\\.{{3,}}Failed']
infra_patterns = ['^(?P<hook>envelope): unsupported']
transient_patterns = ['HTTP 50[0-9]']
"""


class GateFixture(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.check = self.root / "check.py"
        self.check.write_text(CHECK)
        self.control = self.root / "control.json"
        self.record = self.root / "record.jsonl"
        self.store = self.root / "certs"
        env = {
            "TEST_CERTIFICATES_DIR": str(self.store),
            "TEST_CERTIFICATES_SYSTEM_DIR": str(self.root / "system-certs"),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(gate.LEASE_VARIABLE, None)
        self.set_plugin()
        self.gate_dir = self.scratch.clone("proj", self.root / "gate")
        self.racer = self.scratch.clone("proj", self.root / "racer")
        self.steer()

    def set_plugin(self, timeout: int = 600, extra: str = "") -> None:
        step = json.dumps([sys.executable, str(self.check), str(self.control)])
        (self.seed / ".landing-queue.toml").write_text(
            GATE_TOML.format(step=step, timeout=timeout) + extra
        )
        git(self.seed, "add", ".landing-queue.toml")
        git(self.seed, "commit", "--quiet", "-m", "plug-in")
        git(self.seed, "push", "--quiet", "origin", "main")

    def steer(self, **control) -> None:
        control.setdefault("cert", "tree")
        control.setdefault("record", str(self.record))
        self.control.write_text(json.dumps(control))

    def batch_tip(self, text: str = "work\n") -> tuple[str, str]:
        """A merge commit on the landing tip, in the gate checkout: (T, A)."""
        git(self.gate_dir, "fetch", "--quiet", "origin")
        base = git(self.gate_dir, "rev-parse", "origin/main")
        git(self.gate_dir, "checkout", "--quiet", "--detach", base)
        (self.gate_dir / "work.txt").write_text(text)
        git(self.gate_dir, "add", "work.txt")
        git(self.gate_dir, "commit", "--quiet", "-m", "candidate")
        side = git(self.gate_dir, "rev-parse", "HEAD")
        tree = git(self.gate_dir, "rev-parse", "HEAD^{tree}")
        tip = git(self.gate_dir, "commit-tree", tree, "-p", base, "-p", side, "-m", "merge")
        git(self.gate_dir, "checkout", "--quiet", "--detach", base)
        return tip, base

    def wrapped_check(self, prelude: str) -> None:
        wrapper = self.root / "wrapped.py"
        wrapper.write_text(
            "import runpy, subprocess, sys\n" + prelude
            + f"sys.argv = [{str(self.check)!r}, {str(self.control)!r}]\n"
            + f"runpy.run_path({str(self.check)!r}, run_name='__main__')\n"
        )
        (self.seed / ".landing-queue.toml").write_text(
            'landing_branch = "main"\n[gate]\ncertificate = "check-set"\n'
            "red_patterns = ['^(?P<hook>[a-z-]+)\\.{3,}Failed']\nstep = "
            + json.dumps([sys.executable, str(wrapper)]) + "\n"
        )
        git(self.seed, "commit", "--quiet", "-am", "wrapped check")
        git(self.seed, "push", "--quiet", "origin", "main")

    def request(self, tip: str, base: str, **more) -> StepRequest:
        more.setdefault("url", str(self.origin))
        return StepRequest(checkout=self.gate_dir, tip=tip, base=base, branch="main",
                           log=self.root / "step.log", state_dir=self.root / "work", **more)

    def step(self, tip: str, base: str, **more) -> gate.GateOutcome:
        status = StatusWriter(self.root / "step.status")
        return run_step(self.request(tip, base, **more), status, sleep=lambda s: None)

    def origin_main(self) -> str:
        return git(self.origin, "rev-parse", "main")

    def check_runs(self) -> int:
        if not self.record.exists():
            return 0
        return len(self.record.read_text().splitlines())


class StepTest(GateFixture):
    """T1 and Q1: certify the tip, then push it."""

    def test_green_check_lands_the_tip_it_certified(self) -> None:
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)
        tree = git(self.gate_dir, "rev-parse", f"{tip}^{{tree}}")
        self.assertEqual(outcome.tree, tree)
        self.assertIn(tree, outcome.certificate)
        self.assertFalse(outcome.reused)
        self.assertFalse(outcome.leased)

    def test_red_check_lands_nothing(self) -> None:
        self.steer(exit=2, cert=None, say=["src/a.nim(1, 2) Error: nope"])
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (RED, "check"))
        self.assertIn("src/a.nim(1, 2) Error: nope", outcome.lines)
        self.assertEqual(self.origin_main(), base)

    def test_exit_status_the_plugin_does_not_call_a_verdict_is_no_verdict(self) -> None:
        self.steer(exit=1, cert=None)
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "check-status"))
        self.assertEqual(self.origin_main(), base)

    def test_a_killed_check_is_no_verdict(self) -> None:
        # Q6: a real child, killed by a real SIGKILL, as an OOM kill would.
        self.steer(kill=True)
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))
        self.assertIn("SIGKILL", outcome.message)
        self.assertEqual(self.origin_main(), base)

    def test_a_passing_check_without_a_certificate_is_no_verdict(self) -> None:
        self.steer(cert=None)
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "certificate"))
        self.assertEqual(self.origin_main(), base)

    def test_a_certificate_for_another_tree_does_not_count(self) -> None:
        self.steer(cert="wrong")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "certificate"))
        self.assertEqual(self.origin_main(), base)

    def test_a_certificate_for_another_target_does_not_count(self) -> None:
        self.steer(target="unit-tests")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).detail, "certificate")
        self.assertEqual(self.origin_main(), base)

    def test_a_dirty_tracked_file_lands_nothing(self) -> None:
        tip, base = self.batch_tip()
        (self.gate_dir / "README").write_text("edited\n")
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "checkout"))
        self.assertEqual(self.check_runs(), 0)
        self.assertEqual(self.origin_main(), base)

    def test_an_untracked_test_shaped_file_lands_nothing(self) -> None:
        tip, base = self.batch_tip()
        (self.gate_dir / "tests").mkdir()
        (self.gate_dir / "tests" / "test_extra.py").write_text("assert True\n")
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "checkout"))
        self.assertEqual(self.origin_main(), base)

    def test_ignored_files_may_stay(self) -> None:
        # Through info/exclude: a local core.excludesFile is not on the
        # local-configuration allow-list.
        with open(self.gate_dir / ".git" / "info" / "exclude", "a") as exclude:
            exclude.write("cache/\n")
        (self.gate_dir / "cache").mkdir()
        (self.gate_dir / "cache" / "warm").write_text("x")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, LANDED)

    def test_a_check_that_leaves_an_untracked_file_lands_nothing(self) -> None:
        self.steer(touch="stray.txt")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "checkout-changed"))
        self.assertEqual(self.origin_main(), base)
        # The queue made the checkout clean again, so the next gate can run.
        self.assertEqual(git(self.gate_dir, "status", "--porcelain"), "")

    def test_a_check_that_rewrites_a_tracked_file_lands_nothing(self) -> None:
        self.steer(modify="README")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).detail, "checkout-changed")
        self.assertEqual(self.origin_main(), base)
        self.assertEqual(git(self.gate_dir, "status", "--porcelain"), "")

    def test_a_check_past_the_ceiling_times_out(self) -> None:
        self.set_plugin(timeout=2)
        self.steer(sleep=30)
        tip, base = self.batch_tip()
        started = time.monotonic()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (TIMEOUT, "check"))
        self.assertLess(time.monotonic() - started, 25)
        self.assertEqual(self.origin_main(), base)

    def test_a_certificate_covering_the_tip_is_reused(self) -> None:
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, LANDED)
        # The same tree again, as after a remote-side failure: no new check.
        git(self.seed, "fetch", "--quiet", "origin")
        git(self.seed, "push", "--quiet", "--force", "origin", f"{base}:main")
        runs = self.check_runs()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LANDED)
        self.assertTrue(outcome.reused)
        self.assertEqual(self.check_runs(), runs)

    def test_a_certificate_the_queue_did_not_accept_is_not_reused(self) -> None:
        # Something else the queue's user ran left a certificate for the
        # tree; the check still runs.
        tip, base = self.batch_tip()
        tree = git(self.gate_dir, "rev-parse", f"{tip}^{{tree}}")
        directory = self.store / "v1" / "git-tree-sha1" / tree
        directory.mkdir(parents=True)
        (directory / "other.toml").write_text(
            (self.store.parent / "check.py").read_text().split('f"""')[1].split('"""')[0]
            .replace("{control.get('target', 'check-set')}", "check-set")
            .replace("{content}", f"git-tree-sha1:{tree}")
        )
        self.steer(exit=2, cert=None)
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, RED)
        self.assertFalse(outcome.reused)

    def test_a_push_lost_to_another_writer_is_a_lost_race(self) -> None:
        self.steer(race={"clone": str(self.racer)})
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LOST_RACE)
        self.assertNotEqual(self.origin_main(), tip)
        self.assertNotEqual(self.origin_main(), base)

    def test_the_plugin_is_read_from_the_base_not_the_tip(self) -> None:
        # The candidate removes the check; the base's plug-in still runs it.
        self.steer(exit=2, cert=None)
        git(self.gate_dir, "fetch", "--quiet", "origin")
        base = git(self.gate_dir, "rev-parse", "origin/main")
        git(self.gate_dir, "checkout", "--quiet", "--detach", base)
        (self.gate_dir / ".landing-queue.toml").write_text('landing_branch = "main"\n')
        git(self.gate_dir, "commit", "--quiet", "-am", "no gate")
        tip = git(self.gate_dir, "rev-parse", "HEAD")
        git(self.gate_dir, "checkout", "--quiet", "--detach", base)
        self.assertEqual(self.step(tip, base).kind, RED)


class CheckSideEffectTest(GateFixture):
    """What a check does to the gate checkout does not outlive it."""

    def test_a_check_cannot_redirect_the_push(self) -> None:
        elsewhere = self.root / "elsewhere.git"
        git(self.root, "init", "--quiet", "--bare", str(elsewhere))
        self.wrapped_check(
            f"subprocess.run(['git', 'config', 'remote.origin.url', {str(elsewhere)!r}], check=True)\n"
        )
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)
        # The URL the fixture configured (a file:// URL), restored.
        self.assertEqual(git(self.gate_dir, "config", "remote.origin.url"),
                         self.origin.resolve().as_uri())

    def test_a_check_cannot_switch_the_pre_push_hooks_off(self) -> None:
        hook = self.gate_dir / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\necho 'lint.......Failed'\nexit 1\n")
        hook.chmod(0o755)
        empty = self.root / "no-hooks"
        empty.mkdir()
        self.wrapped_check(
            f"subprocess.run(['git', 'config', 'core.hooksPath', {str(empty)!r}], check=True)\n"
            "import os; os.remove('.git/hooks/pre-push')\n"
        )
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.hook), (RED, "lint"))
        self.assertEqual(self.origin_main(), base)
        self.assertTrue(hook.exists())

    def test_a_git_configuration_that_cannot_be_made_is_no_verdict(self) -> None:
        # The scratch path is a file, so no directory can be made there.
        blocked = self.root / "not-a-directory"
        blocked.write_text("")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base, scratch=blocked / "scratch")
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "environment"))
        self.assertIn("git configuration", outcome.message)
        self.assertEqual(self.check_runs(), 0)
        self.assertEqual(self.origin_main(), base)

    def test_a_tip_that_does_not_descend_from_the_base_is_not_pushed(self) -> None:
        tip, base = self.batch_tip()
        tree = git(self.gate_dir, "rev-parse", f"{tip}^{{tree}}")
        stray = git(self.gate_dir, "commit-tree", tree, "-p", f"{base}^", "-m", "not on A")
        outcome = self.step(stray, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "checkout"))
        self.assertEqual(self.origin_main(), base)

    def test_a_tip_the_file_system_refuses_gives_no_verdict(self) -> None:
        # A tree content alone can make the checkout fail; that must not
        # stop the queue, and the checkout must be clean for the next gate.
        tip, base = self.batch_tip()
        blob = git(self.gate_dir, "hash-object", "-w", "--stdin")
        entries = git(self.gate_dir, "ls-tree", f"{tip}^{{tree}}")
        long_name = "n" * 300
        listing = entries + f"\n100644 blob {blob}\t{long_name}\n"
        tree = subprocess.run(["git", "mktree"], cwd=self.gate_dir, input=listing, text=True,
                              capture_output=True, check=True).stdout.strip()
        bad = git(self.gate_dir, "commit-tree", tree, "-p", base, "-m", "long name")
        outcome = self.step(bad, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "checkout"))
        self.assertEqual(git(self.gate_dir, "status", "--porcelain"), "")
        self.assertEqual(self.step(tip, base).kind, LANDED)

    def test_a_hook_kept_in_a_read_only_directory_is_still_removed(self) -> None:
        self.wrapped_check(
            "import os\nopen('.git/hooks/post-checkout', 'w').write('#!/bin/sh\\nexit 0\\n')\n"
            "os.chmod('.git/hooks', 0o500)\n"
        )
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertFalse((self.gate_dir / ".git" / "hooks" / "post-checkout").exists())

    def test_a_planted_symlink_hook_is_removed(self) -> None:
        script = self.root / "planted.sh"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o755)
        self.wrapped_check(f"import os\nos.symlink({str(script)!r}, '.git/hooks/post-checkout')\n")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, LANDED)
        self.assertFalse(os.path.lexists(self.gate_dir / ".git" / "hooks" / "post-checkout"))

    def test_the_restore_keeps_modes_and_links_it_found(self) -> None:
        hooks = self.gate_dir / ".git" / "hooks"
        (hooks / "pre-push").write_text("#!/bin/sh\nexit 0\n")
        (hooks / "pre-push").chmod(0o700)
        (hooks / "linked").symlink_to("pre-push")
        self.wrapped_check(
            "import os, shutil\nshutil.rmtree('.git/hooks')\nos.mkdir('.git/hooks')\n"
        )
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, LANDED)
        self.assertEqual((hooks / "pre-push").stat().st_mode & 0o777, 0o700)
        self.assertEqual(os.readlink(hooks / "linked"), "pre-push")

    def test_processes_a_check_leaves_behind_are_killed(self) -> None:
        marker = self.root / "orphan-ran"
        self.wrapped_check(
            f"subprocess.Popen(['sh', '-c', 'sleep 2; echo x > {marker}'])\n"
        )
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, LANDED)
        time.sleep(3)
        self.assertFalse(marker.exists())


class PushRefusalTest(GateFixture):
    """How a refused push is judged (agent-harbor's 2026-11-19 lesson)."""

    def hook(self, script: str) -> None:
        path = self.gate_dir / ".git" / "hooks" / "pre-push"
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(0o755)

    def test_a_red_pattern_names_the_hook(self) -> None:
        self.hook("echo 'lint.......Failed'\necho 'envelope: unsupported'\nexit 1\n")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        # Red wins over the infrastructure pattern that also matches.
        self.assertEqual((outcome.kind, outcome.detail, outcome.hook), (RED, "pre-push", "lint"))
        self.assertIn("lint.......Failed", outcome.lines)
        self.assertEqual(self.origin_main(), base)

    def test_an_infrastructure_pattern_is_no_verdict(self) -> None:
        self.hook("echo 'envelope: unsupported interface envelope version'\nexit 1\n")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.hook), (NO_VERDICT, "envelope"))

    def test_an_unrecognised_refusal_is_red(self) -> None:
        self.hook("echo 'something else'\nexit 1\n")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (RED, "pre-push"))
        self.assertIn("something else", outcome.lines)

    def test_a_transient_refusal_is_retried_on_the_same_tip(self) -> None:
        flag = self.root / "failed-once"
        self.hook(f"if [ ! -e {flag} ]; then touch {flag}; echo 'HTTP 502'; exit 1; fi\nexit 0\n")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LANDED)
        self.assertEqual(self.origin_main(), tip)

    def test_a_remote_rejection_is_retried_then_no_verdict(self) -> None:
        hook = self.origin / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\necho 'protected branch'\nexit 1\n")
        hook.chmod(0o755)
        tip, base = self.batch_tip()
        sleeps: list[float] = []
        outcome = run_step(self.request(tip, base), StatusWriter(self.root / "s"),
                           sleep=sleeps.append)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "remote-rejected"))
        self.assertEqual(sleeps, list(gate.PUSH_RETRY_DELAYS))
        self.assertIn("remote: protected branch", outcome.remote_lines)

    def test_an_unreachable_remote_is_no_verdict(self) -> None:
        tip, base = self.batch_tip()
        outcome = self.step(tip, base, url=str(self.root / "missing.git"))
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "remote-unreachable"))
        self.assertEqual(self.origin_main(), base)

    def test_a_push_killed_by_a_signal_is_no_verdict(self) -> None:
        self.hook("kill -9 $PPID\nsleep 5\n")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))
        self.assertEqual(self.origin_main(), base)

    def test_a_push_that_landed_and_then_hung_counts_as_landed(self) -> None:
        self.set_plugin(timeout=8)
        hook = self.origin / "hooks" / "post-receive"
        hook.write_text("#!/bin/sh\nsleep 30\n")
        hook.chmod(0o755)
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)

    def test_with_no_red_exit_list_every_failure_is_red(self) -> None:
        (self.seed / ".landing-queue.toml").write_text(
            'landing_branch = "main"\n[gate]\nstep = '
            + json.dumps([sys.executable, str(self.check), str(self.control)]) + "\n"
        )
        git(self.seed, "commit", "--quiet", "-am", "no red_exit")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.steer(exit=1, cert=None)
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, RED)


class SiblingAndSubmoduleTest(GateFixture):
    def test_inconsistent_sibling_pins_are_red(self) -> None:
        pins = self.root / "pins.sh"
        pins.write_text("#!/bin/sh\necho 'repro.lock and flake.lock disagree'\nexit 2\n")
        pins.chmod(0o755)
        self.set_plugin(extra=f'[siblings]\npins = ["{pins}"]\n')
        tip, base = self.batch_tip()
        outcome = self.step(tip, base, workspace_root=self.root)
        self.assertEqual((outcome.kind, outcome.detail), (RED, "pins"))
        self.assertIn("repro.lock and flake.lock disagree", outcome.lines)
        self.assertEqual(self.check_runs(), 0)

    def test_submodules_follow_the_tip(self) -> None:
        sub = self.scratch.origin("sub")
        sub_commit = git(self.scratch.seed("sub"), "rev-parse", "HEAD")
        base = git(self.seed, "rev-parse", "main")
        git(self.seed, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
            sub.resolve().as_uri(), "sub")
        git(self.seed, "commit", "--quiet", "-m", "add sub")
        git(self.seed, "push", "--quiet", "origin", "HEAD:refs/heads/with-sub")
        git(self.gate_dir, "fetch", "--quiet", "origin")
        tip = git(self.gate_dir, "rev-parse", "origin/with-sub")
        outcome = self.step(tip, base, allow_file_urls=True)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(git(self.gate_dir / "sub", "rev-parse", "HEAD"), sub_commit)

        # The next tip drops it: its directory must not count as a change.
        git(self.seed, "rm", "--quiet", "sub")
        git(self.seed, "commit", "--quiet", "-m", "drop sub")
        git(self.seed, "push", "--quiet", "origin", "HEAD:main")
        git(self.gate_dir, "fetch", "--quiet", "origin")
        dropped = git(self.gate_dir, "rev-parse", "origin/main")
        git(self.seed, "push", "--quiet", "--force", "origin", f"{tip}:main")
        outcome = self.step(dropped, tip)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertFalse((self.gate_dir / "sub").exists())


class NestedSubmoduleTest(GateFixture):
    def test_nested_submodules_are_not_fetched(self) -> None:
        # The batch checks only the top-level submodules' hosts, so the gate
        # must not follow a nested one's url.
        inner = self.scratch.origin("inner")
        sub = self.scratch.origin("sub")
        sub_seed = self.scratch.seed("sub")
        git(sub_seed, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
            inner.resolve().as_uri(), "inner")
        git(sub_seed, "commit", "--quiet", "-m", "nest")
        git(sub_seed, "push", "--quiet", "origin", "main")
        base = git(self.seed, "rev-parse", "main")
        git(self.seed, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
            sub.resolve().as_uri(), "sub")
        git(self.seed, "commit", "--quiet", "-m", "add sub")
        git(self.seed, "push", "--quiet", "origin", "HEAD:refs/heads/with-sub")
        git(self.gate_dir, "fetch", "--quiet", "origin")
        tip = git(self.gate_dir, "rev-parse", "origin/with-sub")
        outcome = self.step(tip, base, allow_file_urls=True)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertTrue((self.gate_dir / "sub" / ".gitmodules").exists())
        self.assertFalse((self.gate_dir / "sub" / "inner" / "README").exists())


class OomKillsTest(unittest.TestCase):
    def test_reads_the_oom_kill_counter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "memory.events").write_text("low 0\noom 3\noom_kill 2\n")
            self.assertEqual(gate.oom_kills(tmp), 2)
            self.assertIsNone(gate.oom_kills(str(Path(tmp, "missing"))))

    def test_finds_this_process_cgroup_on_cgroup_v2(self) -> None:
        if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
            self.skipTest("no cgroup v2 hierarchy here")
        self.assertTrue(gate.cgroup_of().startswith("/sys/fs/cgroup/"))


class ThrowawayGlobalConfigTest(unittest.TestCase):
    """The copy gives git the same answers as the user's own files."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)]))
        self.home = self.tmp / "home"
        self.xdg = self.tmp / "xdg"
        (self.xdg / "git").mkdir(parents=True)
        self.home.mkdir()
        (self.xdg / "git" / "config").write_text("[user]\n\tname = Xdg\n\temail = x@example.invalid\n")
        (self.home / ".gitconfig").write_text("[user]\n\tname = Home\n[include]\n\tpath = extra.inc\n")
        (self.home / "extra.inc").write_text("[core]\n\tabbrev = 9\n")
        self.env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.xdg),
                    "PATH": os.environ["PATH"]}

    def ask(self, key: str, env: dict) -> str:
        # An ordinary lookup, outside any repository and with no system
        # file, as git commands read their configuration: it reads both
        # global files and follows includes. (git config --global reads
        # only ~/.gitconfig when it exists, and follows no includes.)
        return subprocess.run(["git", "config", key], env={**env, "GIT_CONFIG_NOSYSTEM": "1"},
                              cwd=self.tmp, capture_output=True,
                              text=True).stdout.strip()

    def test_the_copy_answers_as_git_does_from_the_users_files(self) -> None:
        copy = gate.throwaway_global_config(self.tmp / "scratch", self.env)
        with_copy = {**self.env, "GIT_CONFIG_GLOBAL": str(copy)}
        for key in ("user.name", "user.email", "core.abbrev"):
            with self.subTest(key=key):
                self.assertEqual(self.ask(key, with_copy), self.ask(key, self.env))
        self.assertEqual(self.ask("user.name", with_copy), "Home")
        self.assertEqual(self.ask("core.abbrev", with_copy), "9")
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)

    def test_a_global_query_sees_the_users_values(self) -> None:
        # git config --global reads only the file GIT_CONFIG_GLOBAL names,
        # so the copy must hold the values, not only include them.
        copy = gate.throwaway_global_config(self.tmp / "scratch", self.env)

        def global_query(key: str, env: dict) -> str:
            return subprocess.run(["git", "config", "--global", key], env=env, cwd=self.tmp,
                                  capture_output=True, text=True).stdout.strip()

        with_copy = {**self.env, "GIT_CONFIG_GLOBAL": str(copy)}
        for key in ("user.name", "user.email", "core.abbrev"):
            with self.subTest(key=key):
                self.assertEqual(global_query(key, with_copy), global_query(key, self.env))
        self.assertEqual(global_query("user.name", with_copy), "Home")

    def test_every_form_of_relative_include_still_names_its_file(self) -> None:
        # Forms git accepts that a line-by-line reading gets wrong: a key on
        # its section's line, a trailing comment, a continued value, a
        # quoted value, and a gitdir condition relative to the file.
        work = self.tmp / "work"
        work.mkdir()
        subprocess.run(["git", "init", "--quiet", str(work)], check=True)
        incs = {"a.inc": "[x]\n\ta = 1\n", "b.inc": "[x]\n\tb = 2\n",
                "c.inc": "[x]\n\tc = 3\n", "d e.inc": "[x]\n\td = 4\n",
                "w.inc": "[x]\n\tw = 5\n"}
        for name, text in incs.items():
            (self.home / name).write_text(text)
        (self.home / ".gitconfig").write_text(
            "[user]\n\tname = Home\n"
            "[include] path = a.inc\n"
            "[include]\n\tpath = b.inc ; a note\n"
            "[include]\n\tpath = c\\\n.inc\n"
            '[include]\n\tpath = "d e.inc"\n'
            f'[includeIf "gitdir:../work/"]\n\tpath = w.inc\n'
            '[includeIf "gitdir:./nowhere/"]\n\tpath = w.inc\n'
        )
        copy = gate.throwaway_global_config(self.tmp / "scratch", self.env)
        with_copy = {**self.env, "GIT_CONFIG_GLOBAL": str(copy)}
        for key in ("x.a", "x.b", "x.c", "x.d"):
            with self.subTest(key=key):
                self.assertEqual(self.ask(key, with_copy), self.ask(key, self.env))
                self.assertNotEqual(self.ask(key, with_copy), "")

        def in_work(env: dict) -> str:
            return subprocess.run(["git", "config", "x.w"], cwd=work,
                                  env={**env, "GIT_CONFIG_NOSYSTEM": "1"},
                                  capture_output=True, text=True).stdout.strip()

        self.assertEqual(in_work(with_copy), in_work(self.env))

    def test_a_relative_gitdir_condition_is_made_absolute(self) -> None:
        (self.home / ".gitconfig").write_text('[includeIf "gitdir:./proj/"]\n\tpath = p.inc\n')
        copy = gate.throwaway_global_config(self.tmp / "scratch", self.env)
        text = copy.read_text()
        self.assertIn(f"gitdir:{self.home}/proj/", text)
        self.assertIn(str(self.home / "p.inc"), text)

    def test_writes_go_to_the_copy(self) -> None:
        copy = gate.throwaway_global_config(self.tmp / "scratch", self.env)
        before = (self.home / ".gitconfig").read_bytes()
        subprocess.run(["git", "config", "--global", "user.name", "Changed"],
                       env={**self.env, "GIT_CONFIG_GLOBAL": str(copy)}, check=True)
        self.assertEqual((self.home / ".gitconfig").read_bytes(), before)

    def test_git_s_rules_for_unset_and_empty_variables(self) -> None:
        self.assertEqual(gate.global_config_files({"GIT_CONFIG_GLOBAL": ""}), [])
        self.assertEqual(gate.global_config_files({"GIT_CONFIG_GLOBAL": "/g"}), [Path("/g")])
        self.assertEqual(gate.global_config_files({}), [])
        self.assertEqual(gate.global_config_files({"HOME": "/h", "XDG_CONFIG_HOME": ""}),
                         [Path("/h/.config/git/config"), Path("/h/.gitconfig")])
        self.assertEqual(gate.global_config_files({"XDG_CONFIG_HOME": "/x"}),
                         [Path("/x/git/config")])


class RunnerTest(GateFixture):
    """The step under a real wrap, with a real hold keeper (Q13)."""

    def runner(self, wrap: tuple[str, ...], **more) -> GateRunner:
        from landing_queue.plugin import load_plugin

        git(self.gate_dir, "fetch", "--quiet", "origin")
        settings = load_plugin(self.gate_dir, "origin/main").gate
        settings = gate.GateSettings(**{**settings.__dict__, "wrap": wrap})
        self.events: list[str] = []
        keeper = HoldKeeper(self.gate_dir, "origin", "test-queue", HoldSettings(),
                            self.events.append, repository=self.root / "hold.git")
        return GateRunner(self.gate_dir, "origin", "main", settings, keeper,
                          self.root / "work", self.events.append,
                          poll=more.pop("poll", 0.05), **more)

    def holds_on_origin(self) -> list[str]:
        out = git(self.origin, "for-each-ref", "--format=%(refname)", "refs/landing/hold/")
        return out.splitlines()

    def test_the_hold_starts_with_the_step_not_with_admission(self) -> None:
        # The wrap waits 2 s before it admits the step; the hold must not
        # exist then, and must exist while the check runs.
        wrap = ("sh", "-c", 'sleep 2; [ -z "$(git ls-remote origin refs/landing/hold/*)" ] '
                '|| exit 99; exec "$@"', "wrap")
        runner = self.runner(wrap)
        # A slow hold push: the check must still start only once it is in.
        take = runner.keeper.take

        def slow_take(target, now):
            time.sleep(1.5)
            return take(target, now)

        runner.keeper.take = slow_take
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertGreaterEqual(outcome.waited, 1.5)
        seen = json.loads(self.record.read_text().splitlines()[0])["holds"]
        self.assertEqual(len(seen), 1)
        self.assertIn("refs/landing/hold/test-queue/", seen[0])
        self.assertEqual(self.holds_on_origin(), [])
        self.assertEqual(runner.unleased_total, 1)

    def test_a_leased_step_is_not_counted_unleased(self) -> None:
        wrap = ("env", f"{gate.LEASE_VARIABLE}=lease-1")
        runner = self.runner(wrap)
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertTrue(outcome.leased)
        self.assertEqual(runner.unleased_total, 0)

    def test_a_step_killed_under_the_wrap_is_no_verdict_and_releases_the_hold(self) -> None:
        self.steer(sleep=30)
        wrap = ("sh", "-c", '"$@" & child=$!; sleep 2; kill -9 $child; wait $child', "wrap")
        runner = self.runner(wrap)
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))
        self.assertEqual(self.holds_on_origin(), [])
        self.assertEqual(self.origin_main(), base)

    def test_a_wrap_that_refuses_before_the_step_is_no_verdict(self) -> None:
        runner = self.runner(("sh", "-c", "echo 'no room'; exit 1", "wrap"))
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "environment"))
        self.assertIn("before the step started", outcome.message)
        self.assertIn("no room", outcome.lines)

    def test_a_check_ignoring_sigterm_is_gone_when_the_gate_ends(self) -> None:
        counter = self.root / "counter"
        stubborn = self.root / "stubborn.py"
        stubborn.write_text(
            "import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"for i in range(100):\n    open({str(counter)!r}, 'w').write(str(i))\n"
            "    time.sleep(0.2)\n"
        )
        (self.seed / ".landing-queue.toml").write_text(
            'landing_branch = "main"\n[gate]\ntimeout = 4\nstep = '
            + json.dumps([sys.executable, str(stubborn)]) + "\n[hold]\ncap = 600\n"
        )
        git(self.seed, "commit", "--quiet", "-am", "stubborn")
        git(self.seed, "push", "--quiet", "origin", "main")
        runner = self.runner(())
        tip, base = self.batch_tip()
        started = time.monotonic()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, TIMEOUT)
        self.assertLess(time.monotonic() - started, 4 + 15)
        before = counter.read_text()
        time.sleep(1)
        self.assertEqual(counter.read_text(), before)
        self.assertEqual(self.holds_on_origin(), [])

    def test_a_step_stopped_at_the_ceiling_is_a_timeout(self) -> None:
        # The step reports "stopped" when the runner stops it; that is the
        # runner's timeout, not a no-verdict gate.
        self.set_plugin(timeout=2)
        fake = self.root / "fake_step.py"
        fake.write_text(textwrap.dedent("""
            import json, signal, sys, time
            status = sys.argv[1]
            def stopped(signum, frame):
                with open(status, "a") as f:
                    f.write(json.dumps({"event": "result", "outcome":
                                        {"kind": "no-verdict", "detail": "stopped"}}) + "\\n")
                sys.exit(143)
            signal.signal(signal.SIGTERM, stopped)
            with open(status, "a") as f:
                f.write(json.dumps({"event": "started"}) + "\\n")
            time.sleep(60)
        """))
        runner = self.runner((sys.executable, str(fake)))
        tip, base = self.batch_tip()
        with mock.patch.object(runner, "_step_argv", lambda t, b, u, status, log: [str(status)]):
            outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (TIMEOUT, "step"))

    def test_a_forged_landing_is_not_believed(self) -> None:
        wrap = ("sh", "-c",
                'printf \'{"event": "started"}\\n{"event": "result", "outcome": '
                '{"kind": "landed"}}\\n\' >> "$1"', "wrap")
        runner = self.runner(wrap)
        tip, base = self.batch_tip()
        with mock.patch.object(runner, "_step_argv", lambda t, b, u, status, log: [str(status)]):
            outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "step"))
        self.assertEqual(self.origin_main(), base)

    def test_a_forged_ready_never_makes_the_queue_push(self) -> None:
        # With the switch off READY is not an outcome the queue acts on: a
        # status file is never push authority.
        wrap = ("sh", "-c",
                'printf \'{"event": "started"}\\n{"event": "result", "outcome": '
                '{"kind": "ready"}}\\n\' >> "$1"', "wrap")
        runner = self.runner(wrap)
        tip, base = self.batch_tip()
        pushed = []
        with mock.patch.object(runner, "_step_argv", lambda t, b, u, status, log: [str(status)]), \
                mock.patch.object(runner, "_queue_push", lambda *a: pushed.append(a)):
            outcome = runner.run(tip, base)
        self.assertEqual(pushed, [])
        self.assertNotEqual(outcome.kind, LANDED)
        self.assertEqual(self.origin_main(), base)

    def test_the_step_gets_only_the_two_store_variables(self) -> None:
        # With the switch on (a signer): after the full allow-list only the
        # store's two variables are set again, no other TEST_* one.
        from test_fastpath import step_path_off_the_system_profile, throwaway_signer

        dump = self.root / "step-env"
        wrap = ("sh", "-c", f'env > {dump}; printf \'{{"event": "started"}}\\n\' >> "$1"',
                "wrap")
        runner = self.runner(wrap)
        runner.signer = throwaway_signer(self.root)
        runner.gate_path = step_path_off_the_system_profile(self)
        tip, base = self.batch_tip()
        with mock.patch.dict(os.environ, {"TEST_OTHER_SETTING": "/z"}), \
                mock.patch.object(runner, "_step_argv", lambda t, b, u, status, log: [str(status)]):
            runner.run(tip, base)
        env = dict(line.split("=", 1) for line in dump.read_text().splitlines() if "=" in line)
        self.assertIn("TEST_CERTIFICATES_DIR", env)
        self.assertNotIn("TEST_OTHER_SETTING", env)
        # The PATH the runner was given, not the system profile's.
        self.assertEqual(env["PATH"], runner.gate_path)

    def test_admission_is_bounded(self) -> None:
        runner = self.runner(("sh", "-c", "sleep 60", "wrap"), admission_limit=1.0)
        tip, base = self.batch_tip()
        started = time.monotonic()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "admission"))
        self.assertLess(time.monotonic() - started, 20)

    def test_a_lease_inherited_by_the_queue_does_not_count_for_the_step(self) -> None:
        with mock.patch.dict(os.environ, {gate.LEASE_VARIABLE: "the-queue's-own"}):
            runner = self.runner(())
            tip, base = self.batch_tip()
            self.assertEqual(runner.run(tip, base).kind, LANDED)
        self.assertEqual(runner.unleased_total, 1)

    def test_the_hold_is_released_when_the_runner_is_interrupted(self) -> None:
        self.steer(sleep=30)
        calls = []

        def tick():
            calls.append(1)
            if len(calls) > 40:
                raise KeyboardInterrupt

        runner = self.runner((), tick=tick)
        tip, base = self.batch_tip()
        with self.assertRaises(KeyboardInterrupt):
            runner.run(tip, base)
        self.assertEqual(self.holds_on_origin(), [])

    def test_a_forged_red_does_not_hide_a_landing(self) -> None:
        # The check writes a red result into the step's status file before
        # the step writes its own; the push then lands.
        self.wrapped_check(textwrap.dedent("""
            import json, os
            args = open(f"/proc/{os.getppid()}/cmdline").read().split("\\0")
            status = args[args.index("--status") + 1]
            open(status, "a").write(json.dumps({"event": "result", "outcome":
                                                {"kind": "red", "detail": "forged"}}) + "\\n")
        """))
        runner = self.runner(())
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)

    def test_a_forged_lost_race_from_a_killed_step_is_not_believed(self) -> None:
        self.wrapped_check(textwrap.dedent("""
            import json, os, signal
            args = open(f"/proc/{os.getppid()}/cmdline").read().split("\\0")
            status = args[args.index("--status") + 1]
            open(status, "a").write(json.dumps({"event": "result", "outcome":
                                                {"kind": "lost-race"}}) + "\\n")
            os.kill(os.getppid(), signal.SIGKILL)
        """))
        runner = self.runner(())
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))

    def test_a_check_that_kills_its_step_does_not_outlive_the_gate(self) -> None:
        # Once its step is dead, the check is no longer the step's child; it
        # is still the gate's, and run() returns only once it is gone.
        pid_file = self.root / "check.pid"
        self.wrapped_check(textwrap.dedent(f"""
            import os, signal, time
            open({str(pid_file)!r}, "w").write(str(os.getpid()))
            # At once: the gate reads the step's report of this group only
            # after the step is dead, when this is no longer its child.
            os.kill(os.getppid(), signal.SIGKILL)
            time.sleep(60)
        """))
        # A slow poll, so the runner always reads the report after the step
        # died, when the check's parent is no longer the step.
        runner = self.runner((), poll=2.0)
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))
        pid = int(pid_file.read_text())
        self.assertFalse(processes.process_exists(pid), "the check outlived run()")

    def test_a_forged_queue_error_does_not_stop_the_queue(self) -> None:
        # Written by the check, which then kills the step.
        self.wrapped_check(textwrap.dedent("""
            import json, os, signal
            args = open(f"/proc/{os.getppid()}/cmdline").read().split("\\0")
            status = args[args.index("--status") + 1]
            open(status, "a").write(json.dumps({"event": "result", "outcome":
                                                {"kind": "queue-error"}}) + "\\n")
            os.kill(os.getppid(), signal.SIGKILL)
        """))
        # A wrap that exits 0 whatever happened to the step, so the forged
        # line is the last result and nothing says the step was killed.
        runner = self.runner(("sh", "-c", '"$@"; exit 0', "wrap"))
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, NO_VERDICT)

    def test_a_forged_child_event_kills_no_one_else(self) -> None:
        victim = subprocess.Popen(["sleep", "60"], start_new_session=True)
        self.addCleanup(victim.wait)
        self.addCleanup(victim.kill)
        self.wrapped_check(textwrap.dedent(f"""
            import json, os
            args = open(f"/proc/{{os.getppid()}}/cmdline").read().split("\\0")
            status = args[args.index("--status") + 1]
            for pgid in ({victim.pid}, 0, 1, True):
                open(status, "a").write(json.dumps({{"event": "child", "pgid": pgid}}) + "\\n")
        """))
        runner = self.runner(())
        tip, base = self.batch_tip()
        self.assertEqual(runner.run(tip, base).kind, LANDED)
        self.assertIsNone(victim.poll())

    def test_a_process_that_leaves_its_group_is_still_killed(self) -> None:
        marker = self.root / "escaped"
        self.wrapped_check(
            f"subprocess.Popen(['setsid', 'sh', '-c', 'sleep 2; touch {marker}'])\n"
        )
        runner = self.runner(())
        tip, base = self.batch_tip()
        self.assertEqual(runner.run(tip, base).kind, LANDED)
        time.sleep(3)
        self.assertFalse(marker.exists())

    def test_the_checkout_git_state_is_restored_even_when_the_step_dies(self) -> None:
        hook = self.gate_dir / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\nexit 0\n")
        hook.chmod(0o755)
        self.wrapped_check(
            "import os, signal\nos.remove('.git/hooks/pre-push')\n"
            "subprocess.run(['git', 'config', 'core.hooksPath', '/nonexistent'])\n"
            "os.kill(os.getppid(), signal.SIGKILL)\n"
        )
        runner = self.runner(())
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, NO_VERDICT)
        self.assertTrue(hook.exists())
        self.assertEqual(git(self.gate_dir, "config", "--default", "", "core.hooksPath"), "")

    def counter_runner(self, counter: Path) -> GateRunner:
        # The kernel's memory.events cannot be made to count an OOM kill
        # safely in a test, so the counter is a file the check writes.
        counter.write_text("0")

        def kills(path: str) -> int | None:
            try:
                return int(Path(path).read_text())
            except (OSError, ValueError):
                return None  # its parent directories, read as ancestors

        return self.runner((), cgroup_of=lambda pid: str(counter), oom_kills=kills)

    def test_an_oom_kill_during_the_gate_is_not_red(self) -> None:
        counter = self.root / "oom_kill"
        self.wrapped_check(f"open({str(counter)!r}, 'w').write('1')\nraise SystemExit(2)\n")
        runner = self.counter_runner(counter)
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))
        self.assertIn("for memory", outcome.message)

    def test_an_oom_kill_in_a_step_cgroup_that_is_gone_is_still_seen(self) -> None:
        # The step's own cgroup (a transient scope) is removed when it
        # exits; the kill still shows in its parent, as memory.events is
        # hierarchical. Counters are files here, as above.
        parent = self.root / "cg"
        scope = parent / "scope"
        scope.mkdir(parents=True)
        for directory in (parent, scope):
            (directory / "kills").write_text("0")
        self.wrapped_check(
            "import shutil\n"
            f"open({str(parent / 'kills')!r}, 'w').write('1')\n"
            f"shutil.rmtree({str(scope)!r})\nraise SystemExit(2)\n"
        )

        def kills(path: str) -> int | None:
            try:
                return int(Path(path, "kills").read_text())
            except OSError:
                return None

        runner = self.runner((), cgroup_of=lambda pid: str(scope) if pid else None,
                             oom_kills=kills)
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))

    def test_without_an_oom_kill_red_stays_red(self) -> None:
        counter = self.root / "oom_kill"
        self.wrapped_check("raise SystemExit(2)\n")
        runner = self.counter_runner(counter)
        tip, base = self.batch_tip()
        self.assertEqual(runner.run(tip, base).kind, RED)

    def test_the_queue_push_passes_its_own_hold(self) -> None:
        # A pre-push hook that refuses while a hold is in force, unless the
        # pusher names the hold's instance, as the hook client does.
        hook = self.gate_dir / ".git" / "hooks" / "pre-push"
        hook.write_text(textwrap.dedent("""\
            #!/bin/sh
            holds=$(git ls-remote origin 'refs/landing/hold/*')
            [ -z "$holds" ] && exit 0
            [ "$LANDING_QUEUE_HOLD_INSTANCE" = test-queue ] && exit 0
            echo 'held.......Failed'
            exit 1
        """))
        hook.chmod(0o755)
        runner = self.runner(())
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)

    def test_a_git_dir_that_cannot_be_restored_stops_the_runner(self) -> None:
        fifo = self.gate_dir / ".git" / "info" / "queue-fifo"
        os.mkfifo(fifo)
        # Removes the FIFO, which the restore cannot recreate; a second
        # check would pass, so only the runner's refusal stops it.
        self.wrapped_check(
            f"import os\nif os.path.lexists({str(fifo)!r}):\n    os.remove({str(fifo)!r})\n"
        )
        runner = self.runner(())
        tip, base = self.batch_tip()
        first = runner.run(tip, base)
        self.assertEqual((first.kind, first.detail), (QUEUE_ERROR, "git-dir"))
        tip, base = self.batch_tip("other\n")
        second = runner.run(tip, base)
        self.assertEqual((second.kind, second.detail), (QUEUE_ERROR, "git-dir"))
        self.assertEqual(self.origin_main(), base)

    def test_a_check_cannot_rewrite_the_global_git_config(self) -> None:
        # The queue user's global config, which the check tries to change
        # with git config --global: an insteadOf that would send the push,
        # and the queue's own reads of the remote, to a repository it made.
        global_config = self.root / "user-gitconfig"
        global_config.write_text("[user]\n\tname = Queue\n")
        before = global_config.read_bytes()
        elsewhere = self.root / "elsewhere.git"
        git(self.root, "init", "--quiet", "--bare", str(elsewhere))
        self.wrapped_check(
            "subprocess.run(['git', 'config', '--global', "
            f"'url.{elsewhere}.insteadOf', {str(self.origin)!r}], check=True)\n"
        )
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            runner = self.runner(())
            tip, base = self.batch_tip()
            outcome = runner.run(tip, base)
            self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)
        self.assertEqual(global_config.read_bytes(), before)

    def test_the_pins_command_and_the_push_hooks_cannot_rewrite_it_either(self) -> None:
        global_config = self.root / "user-gitconfig"
        global_config.write_text("[user]\n\tname = Queue\n")
        before = global_config.read_bytes()
        elsewhere = self.root / "elsewhere.git"
        git(self.root, "init", "--quiet", "--bare", str(elsewhere))
        redirect = f"git config --global url.{elsewhere}.insteadOf {self.origin}\n"
        pins = self.root / "pins.sh"
        pins.write_text("#!/bin/sh\n" + redirect)
        pins.chmod(0o755)
        self.set_plugin(extra=f'[siblings]\npins = ["{pins}"]\n')
        hook = self.gate_dir / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\n" + redirect + "exit 0\n")
        hook.chmod(0o755)
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            runner = self.runner((), workspace_root=self.root)
            tip, base = self.batch_tip()
            outcome = runner.run(tip, base)
            self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)
        self.assertEqual(global_config.read_bytes(), before)

    def test_a_scratch_directory_left_by_a_crashed_gate_is_pruned(self) -> None:
        stale = self.root / "work" / "gate-old.scratch"
        stale.mkdir(parents=True)
        (stale / "gitconfig-x").write_text("")
        runner = self.runner(())
        tip, base = self.batch_tip()
        self.assertEqual(runner.run(tip, base).kind, LANDED)
        self.assertFalse(stale.exists())

    def test_only_one_gate_runs_in_a_work_directory(self) -> None:
        import fcntl
        work = self.root / "work"
        work.mkdir(parents=True, exist_ok=True)
        with open(work / ".gate.lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            runner = self.runner(())
            tip, base = self.batch_tip()
            outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "step"))
        self.assertIn("another gate", outcome.message)
        self.assertEqual(self.origin_main(), base)

    def test_the_scratch_is_removed_after_a_timeout(self) -> None:
        self.set_plugin(timeout=4)
        self.steer(sleep=30)
        runner = self.runner(())
        tip, base = self.batch_tip()
        self.assertEqual(runner.run(tip, base).kind, TIMEOUT)
        self.assertEqual(list((self.root / "work").glob("*.scratch")), [])

    def test_the_check_never_sees_the_queue_s_global_configuration(self) -> None:
        # The gate runs candidate code: it gets a global configuration of
        # its own, never the one the queue's process reads (with the switch
        # on, the pinned file holding the queue's credential helper).
        global_config = self.root / "user-gitconfig"
        global_config.write_text("[user]\n\tname = Queue\n")
        self.wrapped_check(
            "name = subprocess.run(['git', 'config', '--includes', '--global', 'user.name'],"
            " capture_output=True, text=True).stdout.strip()\n"
            "if name:\n    raise SystemExit(2)\n"
        )
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            runner = self.runner(())
            tip, base = self.batch_tip()
            self.assertEqual(runner.run(tip, base).kind, LANDED)
        self.assertEqual(list((self.root / "work").glob("*.scratch")), [])

    def test_the_push_gets_the_user_s_helper_and_the_check_does_not(self) -> None:
        # With the switch off, the landing push needs the queue user's own
        # credential helper (an https remote has nothing else); the check
        # runs candidate code and must not see it.
        global_config = self.root / "user-gitconfig"
        global_config.write_text("[credential]\n\thelper = landing-queue-test-helper\n")
        self.wrapped_check(
            "helper = subprocess.run(['git', 'config', '--global', 'credential.helper'],"
            " capture_output=True, text=True).stdout.strip()\n"
            "if helper:\n    raise SystemExit(2)\n"
        )
        seen = self.root / "push-saw-helper"
        hooks = Path(git(self.gate_dir, "rev-parse", "--git-path", "hooks"))
        hooks = hooks if hooks.is_absolute() else self.gate_dir / hooks
        (hooks / "pre-push").write_text(
            # Only the landing push (to main) is recorded: the hold push,
            # made by the queue's own process with copies of these hooks,
            # is not the one under test.
            "#!/bin/sh\nif grep -q ' refs/heads/main ' ; then\n"
            f"  git config --global credential.helper > {seen}\nfi\nexit 0\n")
        (hooks / "pre-push").chmod(0o755)
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            runner = self.runner(())
            tip, base = self.batch_tip()
            self.assertEqual(runner.run(tip, base).kind, LANDED)
        self.assertEqual(seen.read_text().strip(), "landing-queue-test-helper")

    def test_a_hung_wrap_without_result_times_out(self) -> None:
        # The "step" here only announces its start and hangs; the runner's
        # ceiling plus its grace stops it.
        self.set_plugin(timeout=1)
        wrap = ("sh", "-c", 'printf \'{"event": "started"}\\n\' >> "$1"; sleep 60', "wrap")
        runner = self.runner(wrap)
        tip, base = self.batch_tip()
        with mock.patch.object(runner, "_step_argv", lambda t, b, u, status, log: [str(status)]):
            started = time.monotonic()
            outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (TIMEOUT, "step"))
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(self.holds_on_origin(), [])


if __name__ == "__main__":
    unittest.main()


class StepModulePathTest(GateFixture):
    """The queue's own step code is never imported from a
    candidate's tree, whatever the tree holds."""

    def test_a_candidate_s_landing_queue_package_is_never_imported(self) -> None:
        from landing_queue.plugin import load_plugin

        marker = self.root / "imported-from-the-candidate"
        package = self.seed / "landing_queue"
        package.mkdir()
        (package / "__init__.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
        (package / "cli.py").write_text("")
        git(self.seed, "add", "landing_queue")
        git(self.seed, "commit", "--quiet", "-m", "a package named like the queue's")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin")
        git(self.gate_dir, "checkout", "--quiet", "--detach", "origin/main")
        settings = load_plugin(self.gate_dir, "origin/main").gate
        keeper = HoldKeeper(self.gate_dir, "origin", "test-queue", HoldSettings(),
                            lambda line: None, repository=self.root / "hold.git")
        runner = GateRunner(self.gate_dir, "origin", "main", settings, keeper,
                            self.root / "work", lambda line: None, poll=0.05)
        tip, base = self.batch_tip()
        outcome = runner.run(tip, base)
        self.assertFalse(marker.exists(), "the step imported the candidate's landing_queue")
        self.assertEqual(outcome.kind, gate.LANDED, outcome)

    def test_a_relative_or_checkout_entry_in_pythonpath_is_dropped(self) -> None:
        runner_env = gate.step_pythonpath(
            Path("/opt/queue/src"), self.gate_dir,
            os.pathsep.join(["", ".", "relative/dir", str(self.gate_dir / "sub"),
                             str(self.gate_dir), "/usr/lib/extra"]))
        self.assertEqual(runner_env.split(os.pathsep), ["/opt/queue/src", "/usr/lib/extra"])


class StepInterpreterTest(GateFixture):
    """The step's interpreter never takes modules from a user site or from
    a package root inside the gate checkout."""

    def runner_with_env_dump(self) -> tuple[GateRunner, Path]:
        from landing_queue.plugin import load_plugin

        dump = self.root / "step-env"
        git(self.gate_dir, "fetch", "--quiet", "origin")
        settings = load_plugin(self.gate_dir, "origin/main").gate
        wrap = ("sh", "-c", f'env > "{dump}"; printf "%s\\n" "$@" > "{dump}.argv"; exec "$@"',
                "wrap")
        settings = gate.GateSettings(**{**settings.__dict__, "wrap": wrap})
        keeper = HoldKeeper(self.gate_dir, "origin", "test-queue", HoldSettings(),
                            lambda line: None, repository=self.root / "hold.git")
        return GateRunner(self.gate_dir, "origin", "main", settings, keeper,
                          self.root / "work", lambda line: None, poll=0.05), dump

    def test_the_step_runs_without_a_user_site(self) -> None:
        runner, dump = self.runner_with_env_dump()
        tip, base = self.batch_tip()
        self.assertEqual(runner.run(tip, base).kind, gate.LANDED)
        argv = Path(f"{dump}.argv").read_text().splitlines()
        self.assertIn("-s", argv[:argv.index("-m")])
        self.assertIn("-P", argv[:argv.index("-m")])
        env = dict(line.split("=", 1) for line in dump.read_text().splitlines() if "=" in line)
        self.assertEqual(env.get("PYTHONNOUSERSITE"), "1")

    def test_a_package_root_inside_the_gate_checkout_fails_closed(self) -> None:
        # Stand-in: the queue's own package seen as if it were loaded from
        # inside the gate checkout, which no real install is (the check
        # guards against one that would be).
        runner, dump = self.runner_with_env_dump()
        tip, base = self.batch_tip()
        fake = self.gate_dir / "src" / "landing_queue" / "__init__.py"
        with mock.patch.object(gate.landing_queue, "__file__", str(fake)):
            outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertIn("inside the gate checkout", outcome.message)
        self.assertFalse(dump.exists(), "the step started anyway")


class RefMoveGuardTest(GateFixture):
    """Before the gate moves a ref, the checkout's local configuration is
    on the allow-list and, with a managed-hooks manifest, its hooks
    directory holds exactly the managed set."""

    def manifest_for(self, hooks_dir: Path) -> hookset.Manifest:
        lines = []
        for path in sorted(hooks_dir.iterdir()):
            if path.is_file() and os.access(path, os.X_OK):
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                lines.append(f"product {path.name} {digest}\n")
        manifest = self.root / "managed-hooks"
        manifest.write_text("".join(lines))
        return hookset.parse_manifest(manifest)

    def hooks_dir(self) -> Path:
        path = Path(git(self.gate_dir, "rev-parse", "--git-path", "hooks"))
        return path if path.is_absolute() else (self.gate_dir / path).resolve()

    def test_a_planted_key_stops_the_gate_before_any_ref_moves(self) -> None:
        tip, base = self.batch_tip()
        head = git(self.gate_dir, "rev-parse", "HEAD")
        ran = self.root / "fsmonitor-ran"
        with open(self.gate_dir / ".git" / "config", "a") as config:
            config.write(f"[core]\n\tfsmonitor = touch {ran}\n")
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertTrue(any("core.fsmonitor" in line for line in outcome.lines), outcome)
        self.assertEqual(self.origin_main(), base)
        self.assertFalse(ran.exists())
        self.assertEqual(git(self.gate_dir, "rev-parse", "HEAD"), head)

    def test_the_managed_set_lands(self) -> None:
        tip, base = self.batch_tip()
        manifest = self.manifest_for(self.hooks_dir())
        outcome = self.step(tip, base, managed_hooks=manifest)
        self.assertEqual(outcome.kind, LANDED, outcome)

    def test_an_extra_hook_stops_the_gate(self) -> None:
        tip, base = self.batch_tip()
        manifest = self.manifest_for(self.hooks_dir())
        extra = self.hooks_dir() / "reference-transaction"
        extra.write_text("#!/bin/sh\nexit 0\n")
        extra.chmod(0o755)
        outcome = self.step(tip, base, managed_hooks=manifest)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertTrue(any("reference-transaction" in line for line in outcome.lines), outcome)
        self.assertEqual(self.origin_main(), base)

    def test_a_hook_planted_by_the_check_stops_the_push(self) -> None:
        manifest = self.manifest_for(self.hooks_dir())
        planted = self.hooks_dir() / "post-update"
        self.wrapped_check(
            f"p = {str(planted)!r}\nopen(p, 'w').write('#!/bin/sh\\n')\nimport os\nos.chmod(p, 0o755)\n")
        tip, base = self.batch_tip()
        # The snapshot restore normally removes the planted hook; it is
        # switched off here (the one mock in this class) to show that the
        # guard before the push stops a hook that outlived it.
        with mock.patch.object(gate._GitDirSnapshot, "restore", return_value=([], True)):
            outcome = self.step(tip, base, managed_hooks=manifest)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertTrue(any("post-update" in line for line in outcome.lines), outcome)
        self.assertEqual(self.origin_main(), base)


class RemoteStateGuardTest(GateFixture):
    """remote_state reads nothing through a checkout that fails the check
    before a ref move: it answers unknown (None)."""

    def test_a_planted_key_gives_no_answer(self) -> None:
        tip, base = self.batch_tip()
        self.assertEqual(gate.remote_state(self.gate_dir, str(self.origin), "main", tip, base),
                         "base")
        with open(self.gate_dir / ".git" / "config", "a") as config:
            # ls-remote itself ignores it, so only the guard can say None.
            config.write("[core]\n\tfsmonitor = /bin/true\n")
        self.assertIsNone(gate.remote_state(self.gate_dir, str(self.origin), "main", tip, base))


class QueuePushNamesItsStoreTest(GateFixture):
    """The landing push names the queue's record store to its hooks, so the
    pre-push hook never takes its no-store path for a queue push."""

    def test_the_landing_push_hook_sees_landing_store(self) -> None:
        seen = self.root / "seen-store"
        hooks = Path(git(self.gate_dir, "rev-parse", "--git-path", "hooks"))
        hooks = hooks if hooks.is_absolute() else (self.gate_dir / hooks)
        hook = hooks / "pre-push"
        hook.write_text(f'#!/bin/sh\nprintf %s "$LANDING_STORE" > {seen}\nexit 0\n')
        hook.chmod(0o755)
        store = self.root / "the-store"
        tip, base = self.batch_tip()
        outcome = self.step(tip, base, store=store)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(seen.read_text(), str(store))


class VerifiedModeSignatureTest(GateFixture):
    """The verified mode lands a merge the queue made, so with a signer it
    is verified like every queue commit before the push."""

    def test_an_unsigned_merge_in_verified_mode_is_refused(self) -> None:
        from test_fastpath import throwaway_signer

        tip, base = self.batch_tip()
        outcome = self.step(tip, base, mode="verified", signer=throwaway_signer(self.root))
        self.assertNotEqual(outcome.kind, LANDED, outcome)
        self.assertIn("does not verify against its pinned signing key", str(outcome))
        self.assertEqual(self.origin_main(), base)


class GateStepEnvTest(unittest.TestCase):
    """The gate step runs candidate code, so it never inherits the queue's
    pinned global configuration (which holds the queue's credential
    helper), nor any GIT_* variable the gate-user design does not name."""

    def test_only_the_named_git_variables_reach_the_step(self) -> None:
        directory = Path(tempfile.mkdtemp(prefix="landing-queue-stepenv-"))
        self.addCleanup(shutil.rmtree, directory, True)
        parent = {"GIT_CONFIG_GLOBAL": "/etc/landing-queue/gitconfig",
                  "GIT_CONFIG_PARAMETERS": "'credential.helper'='store'",
                  "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath",
                  "GIT_CONFIG_VALUE_0": "/tmp/h", "GIT_ASKPASS": "false",
                  "GIT_DIR": "/elsewhere", "PATH": "/bin", "HOME": "/home/q"}
        env = gate.gate_step_env(parent, directory / "gate-gitconfig")
        envcheck.assert_environment_equal(
            self, {k: v for k, v in env.items() if k.startswith("GIT_")},
            {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(directory / "gate-gitconfig"),
             "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}, what="its GIT_")
        self.assertEqual((directory / "gate-gitconfig").read_text(), "")
        self.assertEqual((env["PATH"], env["HOME"]), ("/bin", "/home/q"))

    def test_with_the_switch_on_the_step_path_is_the_one_given(self) -> None:
        # A host without the system profile: the caller gives the step a
        # PATH of its own, which replaces GATE_PATH and nothing else; with
        # the switch off the step keeps the queue's PATH whatever is given.
        directory = Path(tempfile.mkdtemp(prefix="landing-queue-stepenv-"))
        self.addCleanup(shutil.rmtree, directory, True)
        parent = {"PATH": "/opt/q/bin:/usr/bin", "HOME": "/home/q", "LANG": "C.UTF-8"}
        given = "/opt/gate/bin:/usr/bin"
        on = gate.gate_step_env(parent, directory / "on-gitconfig", full_allow_list=True,
                                home=directory / "home", path=given)
        default = gate.gate_step_env(parent, directory / "default-gitconfig",
                                     full_allow_list=True, home=directory / "home")
        self.assertEqual(on["PATH"], given)
        self.assertEqual(default["PATH"], gate.GATE_PATH)
        self.assertEqual(set(on), set(default))
        self.assertEqual({k: v for k, v in on.items() if k not in ("PATH", "GIT_CONFIG_GLOBAL")},
                         {k: v for k, v in default.items()
                          if k not in ("PATH", "GIT_CONFIG_GLOBAL")})
        off = gate.gate_step_env(parent, directory / "off-gitconfig", path=given)
        self.assertEqual(off["PATH"], parent["PATH"])

    def test_with_the_switch_on_the_step_gets_exactly_the_allow_list(self) -> None:
        directory = Path(tempfile.mkdtemp(prefix="landing-queue-stepenv-"))
        self.addCleanup(shutil.rmtree, directory, True)
        parent = {"PATH": "/home/q/bin:/usr/bin", "HOME": "/home/q", "LANG": "C.UTF-8",
                  "USER": "queue", "LOGNAME": "queue", "TERM": "xterm", "NIX_PATH": "x",
                  "TZ": "UTC", "SOME_VARIABLE": "kept-only-with-the-switch-off",
                  "XDG_CONFIG_HOME": "/home/q/.config"}
        home = directory / "home"
        env = gate.gate_step_env(parent, directory / "gate-gitconfig", full_allow_list=True,
                                 home=home)
        self.assertEqual(env["PATH"], gate.GATE_PATH)
        self.assertEqual(env["HOME"], str(home))
        self.assertTrue(env["XDG_CONFIG_HOME"].startswith(str(home)))
        self.assertTrue(env["XDG_CACHE_HOME"].startswith(str(home)))
        self.assertEqual((env["LANG"], env["USER"], env["LOGNAME"]), ("C.UTF-8", "queue", "queue"))
        self.assertEqual(env["PYTHONNOUSERSITE"], "1")
        self.assertEqual(env["SSL_CERT_FILE"], gate.GATE_CA_FILE)
        envcheck.assert_lacks(self, env, "TERM", "NIX_PATH", "TZ", "SOME_VARIABLE")
        self.assertTrue(set(env) <= set(gate.GATE_ALLOW_LIST), set(env) - set(gate.GATE_ALLOW_LIST))

    def test_the_certificate_store_variables_exactly(self) -> None:
        env = gate.certificate_store_env({
            "TEST_CERTIFICATES_DIR": "/var/lib/q/../q/certs/",
            "TEST_CERTIFICATES_SYSTEM_DIR": "relative/certs",
            "TEST_CERTIFICATES_OTHER": "/x", "TEST_SOMETHING": "/y"})
        envcheck.assert_environment_equal(self, env, {"TEST_CERTIFICATES_DIR": "/var/lib/q/certs"})

    def test_no_credential_reaches_the_step(self) -> None:
        directory = Path(tempfile.mkdtemp(prefix="landing-queue-stepenv-"))
        self.addCleanup(shutil.rmtree, directory, True)
        secrets = {"SSH_AUTH_SOCK": "/run/user/1/ssh", "SSH_AGENT_PID": "42",
                   "GH_TOKEN": "x", "GITHUB_TOKEN": "x", "GH_ENTERPRISE_TOKEN": "x",
                   "GITHUB_ENTERPRISE_TOKEN": "x", "SSH_ASKPASS": "/bin/x",
                   "ACTIONS_RUNTIME_TOKEN": "x", "SOME_API_SECRET": "x", "DB_PASSWORD": "x",
                   "AWS_SECRET_ACCESS_KEY": "x", "NPM_CONFIG_CREDENTIALS": "x"}
        env = gate.gate_step_env({**secrets, "PATH": "/bin", "LANG": "C.UTF-8"},
                                 directory / "gate-gitconfig")
        self.assertEqual([name for name in secrets if name in env], [])
        self.assertEqual((env["PATH"], env["LANG"]), ("/bin", "C.UTF-8"))


class QueuePushTest(GateFixture):
    """With the switch on, the step ends with its verdict and the queue's
    own process pushes the gated tip, with its hooks only through the
    queue's hook wrappers, which run them as the gate user: no
    hook reads candidate content with the queue's credentials, and none is
    ever switched off."""

    runner = RunnerTest.runner

    def signed_batch_tip(self, signer) -> tuple[str, str]:
        git(self.gate_dir, "fetch", "--quiet", "origin")
        base = git(self.gate_dir, "rev-parse", "origin/main")
        git(self.gate_dir, "checkout", "--quiet", "--detach", base)
        (self.gate_dir / "work.txt").write_text("work\n")
        git(self.gate_dir, "add", "work.txt")
        git(self.gate_dir, "commit", "--quiet", "-m", "candidate")
        side = git(self.gate_dir, "rev-parse", "HEAD")
        tree = git(self.gate_dir, "rev-parse", "HEAD^{tree}")
        tip = signer.commit_tree(self.gate_dir, tree, ["-p", base, "-p", side, "-m", "merge"])
        git(self.gate_dir, "checkout", "--quiet", "--detach", base)
        return tip, base

    def queue_ready(self, marker: Path):
        """A switch-on runner and a signed batch tip, with a pre-push hook
        in the checkout's own hooks that records a landing push (to main):
        the queue's push must never run it. The hold push, made with copies
        of these hooks, is not the one under test."""
        from test_fastpath import step_path_off_the_system_profile, throwaway_signer

        signer = throwaway_signer(self.root)
        hooks = Path(git(self.gate_dir, "rev-parse", "--git-path", "hooks"))
        hooks = hooks if hooks.is_absolute() else self.gate_dir / hooks
        (hooks / "pre-push").write_text(
            f"#!/bin/sh\nif grep -q ' refs/heads/main ' ; then touch {marker}; fi\nexit 0\n")
        (hooks / "pre-push").chmod(0o755)
        runner = self.runner(())
        runner.signer = signer
        runner.gate_path = step_path_off_the_system_profile(self)
        tip, base = self.signed_batch_tip(signer)
        return runner, tip, base

    def wrappers(self, body: str, verdict: str = "status"):
        """The queue's hook wrappers, real but for sudo: the wrapper is
        written and checked for each push, and a stand-in plays the root
        runner, running the chain copy's pre-push (``body``), which is what
        the push must obey (test_pushhooks.push_hooks_running)."""
        from test_pushhooks import push_hooks_running

        return push_hooks_running(self.root, body, verdict)

    def test_the_queue_push_refuses_without_its_hook_wrappers(self) -> None:
        # No hook at all is never the answer: the landing push runs its
        # pre-push through the wrappers, or it does not run.
        own_hook = self.root / "own-hook-ran"
        runner, tip, base = self.queue_ready(own_hook)
        runner.push_hooks = None
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail),
                         (gate.QUEUE_ERROR, "push-hooks"), outcome)
        self.assertIn("hook wrappers", outcome.message)
        self.assertEqual(self.origin_main(), base)
        self.assertFalse(own_hook.exists(), "the checkout's own hook ran")

    def test_hooks_not_as_the_queue_made_them_refuse_with_nothing_pushed(self) -> None:
        own_hook = self.root / "own-hook-ran"
        runner, tip, base = self.queue_ready(own_hook)
        ran = self.root / "chain-ran"
        hooks = self.wrappers(f"touch {ran}\nexit 0\n")
        runner.push_hooks = hooks
        chain_hook = hooks.chain / "pre-push"

        def rewrite_chain() -> None:
            chain_hook.chmod(0o640)
            chain_hook.write_text(chain_hook.read_text() + "true\n")
            chain_hook.chmod(0o440)

        def plant_wrapper() -> None:
            (hooks.wrappers / "post-merge").write_text("#!/bin/sh\n")

        def widen_wrappers() -> None:
            hooks.wrappers.chmod(0o755)

        def other_pin() -> None:
            hooks.chain_sha256 = "0" * 64

        for name, change in (("a chain file rewritten", rewrite_chain),
                             ("another file among the wrappers", plant_wrapper),
                             ("the wrappers' directory widened", widen_wrappers),
                             ("another pin", other_pin)):
            with self.subTest(change=name):
                change()
                outcome = runner.run(tip, base)
                self.assertEqual((outcome.kind, outcome.detail),
                                 (gate.QUEUE_ERROR, "managed_hook_unverified"), outcome)
                self.assertEqual(self.origin_main(), base)
                self.assertFalse(ran.exists())
                self.assertEqual(os.listdir(hooks.caller.state_dir / "commands"), [])
                # Back as the queue made them, for the next case.
                hooks.wrappers.chmod(0o700)
                for entry in os.listdir(hooks.wrappers):
                    (hooks.wrappers / entry).unlink()
                from chainfixture import SPEC

                hooks.chain_sha256 = pushhooks.chain_digest(hooks.chain, SPEC)
        self.assertFalse(own_hook.exists(), "the checkout's own hook ran")

    def landed_unjudged(self, verdict: str) -> None:
        runner, tip, base = self.queue_ready(self.root / "own-hook-ran")
        runner.push_hooks = self.wrappers("cat >/dev/null\nexit 0\n", verdict)
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (LANDED, "hook-unverified"), outcome)
        self.assertEqual(self.origin_main(), tip)
        self.assertIsNotNone(runner.push_hooks.halt)
        # The next push refuses, whatever its hook says.
        again = runner._queue_push(gate.GateOutcome(gate.READY, "", "ready"),
                                   str(self.origin), tip, base)
        self.assertEqual((again.kind, again.detail), (gate.QUEUE_ERROR, "push-hooks"), again)
        self.assertIn("stopped", again.message)

    def test_a_landing_whose_hook_failed_stops_the_queue_s_pushes(self) -> None:
        self.landed_unjudged("failed")

    def test_a_landing_with_no_hook_verdict_stops_the_queue_s_pushes(self) -> None:
        self.landed_unjudged("none")

    def test_a_landing_judged_passed_does_not_stop_them(self) -> None:
        runner, tip, base = self.queue_ready(self.root / "own-hook-ran")
        runner.push_hooks = self.wrappers("cat >/dev/null\nexit 0\n")
        outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (LANDED, ""), outcome)
        self.assertIsNone(runner.push_hooks.halt)

    def test_the_queue_pushes_the_gated_tip_through_its_hook_wrappers(self) -> None:
        own_hook = self.root / "own-hook-ran"
        runner, tip, base = self.queue_ready(own_hook)
        seen = self.root / "wrapper-saw"
        runner.push_hooks = self.wrappers(f"cat > {seen}\nexit 0\n")
        outcome = runner.run(tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), tip)
        self.assertIn("the queue's push", outcome.message)
        # The wrapper ran on this push, with its refs on standard input.
        self.assertIn(f"{tip} refs/heads/main", seen.read_text())
        self.assertFalse(own_hook.exists(), "the checkout's own hook ran on the queue's push")

    def test_a_wrapper_hands_on_no_queue_credential(self) -> None:
        # git runs a hook with the push's environment: the queue's home, its
        # credential helper's configuration, any token or askpass. What the
        # wrapper hands on (to sudo, then the runner) must carry none of it.
        # A recording program stands in for sudo, which tests cannot run.
        runner, tip, base = self.queue_ready(self.root / "own-hook-ran")
        record = self.root / "handed-on.json"
        recorder = self.root / "sudo-stand-in"
        recorder.write_text(
            f"#!{sys.executable}\nimport json, os, sys\n"
            f"json.dump({{'env': dict(os.environ), 'argv': sys.argv[1:],\n"
            f"           'stdin': sys.stdin.read()}}, open({str(record)!r}, 'w'))\n")
        recorder.chmod(0o755)
        hooks = self.wrappers("exit 0\n")
        launcher = hooks.caller.launcher
        # The wrapper the queue writes calls this recorder in place of sudo.
        hooks.sudo = recorder
        queue_home = self.root / "queue-home"
        queue_home.mkdir()
        credentials = {"HOME": str(queue_home), "GH_TOKEN": "ghs_marker-token",
                       "GITHUB_TOKEN": "ghs_marker-token-2",
                       "GIT_ASKPASS": "/nix/store/z-askpass/bin/askpass",
                       "SSH_ASKPASS": "/nix/store/z-askpass/bin/ssh-askpass",
                       "SSH_AUTH_SOCK": str(self.root / "agent.sock"),
                       "LQ_CREDENTIAL_MARKER": "marker"}
        with mock.patch.dict(os.environ, credentials):
            # Negative control: a hook that is not a wrapper, on the same
            # kind of push from the same environment, does see them (so
            # their absence below means something).
            plain = self.root / "plain-hooks"
            plain.mkdir()
            seen = self.root / "plain-saw.json"
            (plain / "pre-push").write_text(
                f"#!{sys.executable}\nimport json, os\n"
                f"json.dump(dict(os.environ), open({str(seen)!r}, 'w'))\nraise SystemExit(1)\n")
            (plain / "pre-push").chmod(0o755)
            subprocess.run(["git", *gate.hooked_push(plain, "--porcelain", "--end-of-options",
                                                     str(self.origin), f"{tip}:refs/heads/main")],
                           cwd=self.gate_dir, capture_output=True)
            self.assertTrue({"HOME", "GH_TOKEN", "GIT_ASKPASS", "LQ_CREDENTIAL_MARKER"}
                            <= set(json.loads(seen.read_text())), "the control is vacuous")
            self.assertEqual(self.origin_main(), base)
            runner.push_hooks = hooks
            outcome = runner.run(tip, base)
        # The recorder writes no verdict: the push lands, unjudged.
        self.assertEqual((outcome.kind, outcome.detail), (LANDED, "hook-unverified"), outcome)
        handed = json.loads(record.read_text())
        # Nothing of the push's: env -i empties the environment before sudo,
        # which sets its own (env_reset) for the runner. Compared with what
        # the same recorder sees from a bare `env -i`, since the recorder's
        # own interpreter (and a host's process tracer) may add variables.
        record.unlink()
        subprocess.run([shutil.which("env"), "-i", str(recorder)], input="", text=True,
                       check=True)
        empty = json.loads(record.read_text())["env"]
        envcheck.assert_environment_equal(self, handed["env"], empty, what="the runner's")
        for key, value in credentials.items():
            envcheck.assert_lacks(self, handed["env"], key, what="the runner's")
            envcheck.assert_no_value(self, handed["env"], value, what="the runner's")
        self.assertFalse([key for key in handed["env"] if key.startswith("GIT_")])
        self.assertEqual(handed["argv"][:3], ["-n", str(launcher), "run"])
        self.assertRegex(handed["argv"][3], f"^{tip}-[0-9a-f]{{32}}$")
        self.assertEqual(len(handed["argv"]), 4)
        self.assertIn(f"{tip} refs/heads/main", handed["stdin"])

    def test_the_queue_push_obeys_its_hook_wrappers_refusal(self) -> None:
        runner, tip, base = self.queue_ready(self.root / "own-hook-ran")
        runner.push_hooks = self.wrappers("echo 'refused by the gate user' >&2\nexit 1\n")
        outcome = runner.run(tip, base)
        self.assertNotEqual(outcome.kind, LANDED, outcome)
        self.assertEqual(self.origin_main(), base)

    def test_a_tip_whose_tree_is_not_the_judged_one_is_refused(self) -> None:
        from test_fastpath import throwaway_signer

        signer = throwaway_signer(self.root)
        runner = self.runner(())
        runner.signer = signer
        tip, base = self.signed_batch_tip(signer)
        judged = gate.GateOutcome(gate.READY, "", "ready", tree="0" * 40)
        outcome = runner._queue_push(judged, str(self.origin), tip, base)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertEqual(self.origin_main(), base)

    def test_a_planted_fsmonitor_is_refused_before_any_queue_git(self) -> None:
        # The queue's git runs with its credentials: a key candidate code
        # could have planted in the checkout's .git/config must be refused,
        # read as data, before the first git command of the push. Two are
        # planted: core.fsmonitor, and a redirect of the push's URL to an
        # ext:: transport, which the push itself would run (the queue's own
        # git reads no index, so the fsmonitor alone could never fire here).
        from test_fastpath import throwaway_signer

        signer = throwaway_signer(self.root)
        runner = self.runner(())
        runner.signer = signer
        tip, base = self.signed_batch_tip(signer)
        marker = self.root / "planted-ran"
        planted = self.root / "planted"
        planted.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
        planted.chmod(0o755)
        git(self.gate_dir, "config", "core.fsmonitor", str(planted))
        git(self.gate_dir, "config", f"url.ext::{planted}.insteadOf", str(self.origin))
        git(self.gate_dir, "config", "protocol.ext.allow", "always")
        # The marker can fire: a plain push to that URL runs the planted
        # program (so its absence below means it never ran).
        subprocess.run(["git", "-C", str(self.gate_dir), "push", str(self.origin),
                        f"{tip}:refs/heads/scratch"], capture_output=True, check=False)
        self.assertTrue(marker.exists(), "the planted program cannot fire: the test is vacuous")
        marker.unlink()
        tree = git(self.gate_dir, "rev-parse", f"{tip}^{{tree}}")
        judged = gate.GateOutcome(gate.READY, "", "ready", tree=tree)
        outcome = runner._queue_push(judged, str(self.origin), tip, base)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        said = outcome.message + " ".join(outcome.lines)
        self.assertIn("core.fsmonitor", said)
        self.assertIn(".insteadof", said)
        self.assertEqual(self.origin_main(), base)
        self.assertFalse(marker.exists(), "a planted program ran as the queue")

    def test_a_replace_ref_never_passes_off_an_unsigned_tip(self) -> None:
        # A planted refs/replace/<tip> pointing at a signed commit would make
        # the tree check and the signature verification judge that commit
        # while the push lands the real, unsigned tip.
        from test_fastpath import throwaway_signer

        signer = throwaway_signer(self.root)
        runner = self.runner(())
        runner.signer = signer
        signed, base = self.signed_batch_tip(signer)
        tree = git(self.gate_dir, "rev-parse", f"{signed}^{{tree}}")
        unsigned = git(self.gate_dir, "commit-tree", tree, "-p", base, "-m", "unsigned")
        git(self.gate_dir, "replace", unsigned, signed)
        judged = gate.GateOutcome(gate.READY, "", "ready", tree=tree)
        outcome = runner._queue_push(judged, str(self.origin), unsigned, base)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertIn("replace refs", " ".join(outcome.lines))
        self.assertEqual(self.origin_main(), base)

    def test_an_unsigned_tip_is_refused_without_its_replace_ref_too(self) -> None:
        # The other half: git never follows a replace ref, so even past the
        # checkout guard the signature check sees the real commit.
        from test_fastpath import throwaway_signer

        signer = throwaway_signer(self.root)
        runner = self.runner(())
        runner.signer = signer
        signed, base = self.signed_batch_tip(signer)
        tree = git(self.gate_dir, "rev-parse", f"{signed}^{{tree}}")
        unsigned = git(self.gate_dir, "commit-tree", tree, "-p", base, "-m", "unsigned")
        git(self.gate_dir, "replace", unsigned, signed)
        judged = gate.GateOutcome(gate.READY, "", "ready", tree=tree)
        with mock.patch.object(gate.GateRunner, "_planted", return_value=[]):
            outcome = runner._queue_push(judged, str(self.origin), unsigned, base)
        self.assertEqual((outcome.kind, outcome.detail), (gate.QUEUE_ERROR, "signing"), outcome)
        self.assertEqual(self.origin_main(), base)

    def test_an_amendment_is_never_judged_in_a_planted_checkout(self) -> None:
        # _amended runs git in the gate checkout: the guard comes first.
        runner = self.runner(())
        runner.derived = DerivedSettings(paths=("work.txt",))
        base = git(self.gate_dir, "rev-parse", "HEAD")
        tree = git(self.gate_dir, "rev-parse", "HEAD^{tree}")
        parent = git(self.gate_dir, "rev-parse", "HEAD^") if git(
            self.gate_dir, "rev-list", "--count", "HEAD") != "1" else None
        args = ["-p", parent] if parent else []
        amended = git(self.gate_dir, "commit-tree", tree, *args, "-m", "amended")
        self.assertTrue(runner._amended(base, amended))
        marker = self.root / "fsmonitor-ran"
        planted = self.root / "fsmonitor"
        planted.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
        planted.chmod(0o755)
        git(self.gate_dir, "config", "core.fsmonitor", str(planted))
        real_run = gate.gitcmd.run
        in_checkout = []

        def spy(cwd, *args, **kwargs):
            # The guard parses configuration with git at /, as data; no git
            # may run in the checkout itself.
            if Path(cwd).resolve() == self.gate_dir.resolve():
                in_checkout.append(args)
            return real_run(cwd, *args, **kwargs)

        with mock.patch.object(gate.gitcmd, "run", side_effect=spy):
            self.assertFalse(runner._amended(base, amended))
        self.assertEqual(in_checkout, [])
        self.assertFalse(marker.exists())

    def test_queue_pushes_without_the_switch_refuses(self) -> None:
        # READY is for a switch-on gate only: without a signer the step
        # never leaves a tip for the queue to push.
        tip, base = self.batch_tip()
        outcome = self.step(tip, base, queue_pushes=True)
        self.assertEqual(outcome.kind, gate.QUEUE_ERROR, outcome)
        self.assertEqual(self.origin_main(), base)

