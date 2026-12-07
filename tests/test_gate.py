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

import json
import os
import sys
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from gitfixture import Scratch, git, pin_git_environment

from landing_queue import gate
from landing_queue.gate import (
    LANDED, LOST_RACE, NO_VERDICT, QUEUE_ERROR, RED, TIMEOUT,
    GateRunner, StatusWriter, StepRequest, run_step,
)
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

    def request(self, tip: str, base: str, **more) -> StepRequest:
        return StepRequest(checkout=self.gate_dir, tip=tip, base=base, branch="main",
                           remote="origin", log=self.root / "step.log", **more)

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
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "environment"))
        self.assertEqual(self.origin_main(), base)

    def test_a_killed_check_is_no_verdict(self) -> None:
        # Q6: a real child, killed by a real SIGKILL, as an OOM kill would.
        self.steer(kill=True)
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))
        self.assertIn("SIGKILL", outcome.message)
        self.assertEqual(self.origin_main(), base)

    def test_a_passing_check_without_a_certificate_is_a_queue_error(self) -> None:
        self.steer(cert=None)
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "certificate"))
        self.assertEqual(self.origin_main(), base)

    def test_a_certificate_for_another_tree_does_not_count(self) -> None:
        self.steer(cert="wrong")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "certificate"))
        self.assertEqual(self.origin_main(), base)

    def test_a_certificate_for_another_target_does_not_count(self) -> None:
        self.steer(target="unit-tests")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, QUEUE_ERROR)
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
        git(self.gate_dir, "config", "core.excludesFile", str(self.root / "ignore"))
        (self.root / "ignore").write_text("cache/\n")
        (self.gate_dir / "cache").mkdir()
        (self.gate_dir / "cache" / "warm").write_text("x")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, LANDED)

    def test_a_check_that_leaves_an_untracked_file_lands_nothing(self) -> None:
        self.steer(touch="stray.txt")
        tip, base = self.batch_tip()
        outcome = self.step(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (QUEUE_ERROR, "checkout"))
        self.assertEqual(self.origin_main(), base)

    def test_a_check_that_rewrites_a_tracked_file_lands_nothing(self) -> None:
        self.steer(modify="README")
        tip, base = self.batch_tip()
        self.assertEqual(self.step(tip, base).kind, QUEUE_ERROR)
        self.assertEqual(self.origin_main(), base)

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
        git(self.gate_dir, "remote", "set-url", "--push", "origin", str(self.root / "missing.git"))
        outcome = self.step(tip, base)
        self.assertEqual(outcome.kind, NO_VERDICT)
        self.assertEqual(self.origin_main(), base)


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
            str(sub), "sub")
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


class RunnerTest(GateFixture):
    """The step under a real wrap, with a real hold keeper (Q13)."""

    def runner(self, wrap: tuple[str, ...], **more) -> GateRunner:
        from landing_queue.plugin import load_plugin

        git(self.gate_dir, "fetch", "--quiet", "origin")
        settings = load_plugin(self.gate_dir, "origin/main").gate
        settings = gate.GateSettings(**{**settings.__dict__, "wrap": wrap})
        self.events: list[str] = []
        keeper = HoldKeeper(self.gate_dir, "origin", "test-queue", HoldSettings(),
                            self.events.append)
        return GateRunner(self.gate_dir, "origin", "main", settings, keeper,
                          self.root / "work", self.events.append, poll=0.05, **more)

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

    def test_the_runner_stops_a_step_that_outlives_its_ceiling(self) -> None:
        # A step that ignores SIGTERM and whose own deadline cannot fire
        # (the wrap swallows it): the runner's backstop stops the group.
        self.set_plugin(timeout=1)
        wrap = ("sh", "-c", 'trap "" TERM; "$@"; sleep 60', "wrap")
        runner = self.runner(wrap, grace=1.0)
        self.steer(sleep=0)
        tip, base = self.batch_tip()
        started = time.monotonic()
        outcome = runner.run(tip, base)
        self.assertLess(time.monotonic() - started, 40)
        # The step itself finished (landed) before the wrap hung; its
        # result still counts.
        self.assertEqual(outcome.kind, LANDED)
        self.assertEqual(self.holds_on_origin(), [])

    def test_a_hung_wrap_without_result_times_out(self) -> None:
        # The "step" here only announces its start and hangs; the runner's
        # ceiling plus its grace stops it.
        self.set_plugin(timeout=1)
        wrap = ("sh", "-c", 'printf \'{"event": "started"}\\n\' >> "$1"; sleep 60', "wrap")
        runner = self.runner(wrap, grace=1.0)
        tip, base = self.batch_tip()
        with mock.patch.object(runner, "_step_argv", lambda t, b, status, log: [str(status)]):
            started = time.monotonic()
            outcome = runner.run(tip, base)
        self.assertEqual((outcome.kind, outcome.detail), (TIMEOUT, "step"))
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(self.holds_on_origin(), [])


if __name__ == "__main__":
    unittest.main()
