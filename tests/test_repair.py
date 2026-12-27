"""Repair rules (Q12): a known refusal runs the project's repair once, then
the batch is gated again; the refusal is never red.

Real repositories and the real step and GateRunner. The refusal is the
gate checkout's own pre-push hook, which refuses as reprobuild's engine does
when it is older than the tree ("unsupported interface envelope version")
until a marker file exists; the repair command makes the marker, as
rebuilding the engine would. Both are small scripts the test writes.
"""

from __future__ import annotations

import json
import os
import sys
import textwrap
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import TEST_GATE_IDENTITY, Scratch, git, pin_git_environment

from landing_queue.collect import Candidate
from landing_queue.gate import (
    LANDED, NO_VERDICT, REPAIR_FAILED, REPAIRED, TIMEOUT, GateRunner, Strikes,
)
from landing_queue.landing import land
from landing_queue.plugin import load_plugin

T0 = datetime(2026, 12, 8, tzinfo=timezone.utc)
REFUSAL = "envelope: unsupported interface envelope version 7"


class RepairFixture(unittest.TestCase):
    #: What the hook prints when it refuses; set per test.
    refusal = REFUSAL
    #: Whether the repair command really repairs.
    repair_works = True
    #: The gate's ceiling, which the repair step has too.
    timeout = 600

    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.marker = self.root / "engine.built"
        self.ran = self.root / "repair.log"
        check = self.root / "check.py"
        check.write_text("pass\n")
        repair = self.root / "repair.py"
        repair.write_text(textwrap.dedent(f"""\
            import subprocess
            head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                                  text=True).stdout.strip()
            open({str(self.ran)!r}, "a").write(head + "\\n")
            print("building the engine")
            import os, signal, sys, time
            root = {str(self.root)!r}
            if os.path.exists(os.path.join(root, "REPAIR_DIRTY")):
                open("left-behind.txt", "w").write("x\\n")
                subprocess.run(["git", "config", "core.planted", "yes"], check=True)
            if os.path.exists(os.path.join(root, "REPAIR_SLOW")):
                time.sleep(30)
            if os.path.exists(os.path.join(root, "REPAIR_KILL")):
                os.kill(os.getpid(), signal.SIGKILL)
            if os.path.exists(os.path.join(root, "REPAIR_FORGE")):
                import json
                args = open(f"/proc/{{os.getppid()}}/cmdline").read().split("\\0")
                status = args[args.index("--status") + 1]
                open(status, "a").write(json.dumps({{"event": "result", "outcome":
                                                    {{"kind": "queue-error"}}}}) + "\\n")
                os.kill(os.getppid(), signal.SIGKILL)
            if {self.repair_works!r}:
                open({str(self.marker)!r}, "w").write("built\\n")
        """))
        broken = self.root / "broken.py"
        broken.write_text("import sys\nprint('the build failed: no compiler')\nsys.exit(1)\n")
        (self.seed / ".landing-queue.toml").write_text(textwrap.dedent(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(check)])}
            timeout = {self.timeout}
            infra_patterns = ['^(?P<hook>envelope): unsupported']

            [[repair]]
            pattern = "unsupported interface envelope version"
            command = {json.dumps([sys.executable, str(repair)])}

            [[repair]]
            pattern = "needs the broken repair"
            command = {json.dumps([sys.executable, str(broken)])}
        """))
        git(self.seed, "add", ".landing-queue.toml")
        git(self.seed, "commit", "--quiet", "-m", "plug-in")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.gate = self.scratch.clone("proj", self.root / "gate")
        hook = self.gate / ".git" / "hooks" / "pre-push"
        hook.write_text(f"#!/bin/sh\n[ -e {self.marker} ] && exit 0\n"
                        f"echo '{self.refusal}'\nexit 1\n")
        hook.chmod(0o755)
        self.sessions: dict[str, str] = {}

    def candidate(self, name: str, minute: int = 0) -> Candidate:
        git(self.seed, "switch", "--quiet", "-C", name, "main")
        (self.seed / f"{name}.txt").write_text(name + "\n")
        git(self.seed, "add", f"{name}.txt")
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate, "fetch", "--quiet", "origin", f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}"
        return Candidate(name, git(self.gate, "rev-parse", f"origin/{name}"),
                         T0.replace(minute=minute))

    def base(self) -> str:
        git(self.gate, "fetch", "--quiet", "origin")
        return git(self.gate, "rev-parse", "origin/main")

    def runner(self) -> GateRunner:
        plugin = load_plugin(self.gate, self.base())
        return GateRunner(self.gate, "origin", "main", plugin.gate, None, self.root / "work",
                          lambda line: None, poll=0.05)

    def land(self, candidates, strikes: Strikes | None = None, tried=None):
        runner = self.runner()
        plugin = load_plugin(self.gate, self.base())
        return land(self.gate, runner.run, candidates, self.sessions, "main", 4,
                    self.root / "cache", strikes or Strikes(), repairs=plugin.repairs,
                    repair=runner.repair, repairs_tried=tried)

    def repairs_run(self) -> list[str]:
        return self.ran.read_text().split() if self.ran.exists() else []


class RepairStepTest(RepairFixture):
    def test_a_repair_runs_on_the_landing_tip_and_pushes_nothing(self) -> None:
        base = self.base()
        outcome = self.runner().repair(base, 0)
        self.assertEqual(outcome.kind, REPAIRED, outcome)
        self.assertEqual(self.repairs_run(), [base])
        self.assertTrue(self.marker.exists())
        self.assertIn("building the engine", "\n".join(outcome.lines))
        self.assertEqual(git(self.origin, "rev-parse", "main"), base)
        self.assertEqual(git(self.gate, "status", "--porcelain", "--untracked-files=all"), "")

    def test_a_repair_that_fails_says_so_with_its_output(self) -> None:
        outcome = self.runner().repair(self.base(), 1)
        self.assertEqual(outcome.kind, REPAIR_FAILED)
        self.assertIn("the build failed: no compiler", "\n".join(outcome.lines))


class RepairLandingTest(RepairFixture):
    def test_a_known_refusal_is_repaired_and_the_batch_gated_again(self) -> None:
        a = self.candidate("a")
        b = self.candidate("b", 1)
        base = self.base()
        result = self.land([a, b])
        self.assertEqual([x for x, _ in result.landed], ["a", "b"])
        self.assertEqual(result.repairs, [("unsupported interface envelope version", REPAIRED)])
        self.assertEqual(self.repairs_run(), [base], "the repair ran on the landing tip")
        self.assertEqual(result.bounces, [])


class RepairThatDoesNotHelpTest(RepairFixture):
    repair_works = False

    def test_a_repair_that_does_not_help_runs_once_per_landing_tip(self) -> None:
        a = self.candidate("a")
        b = self.candidate("b", 1)
        strikes = Strikes()
        tried: dict[str, str] = {}
        result = self.land([a, b], strikes, tried)
        self.assertEqual(len(self.repairs_run()), 1, "one repair, not one per sub-batch")
        self.assertEqual((result.landed, result.bounces), ([], []))
        self.assertEqual(result.outcome.kind, NO_VERDICT)
        # Still refused after its repair: no verdict, handled as any. Each
        # candidate alone gets a strike, which bounces only once another
        # candidate has landed, so a broken host bounces no one.
        self.assertEqual(set(strikes.no_verdict), {a.snapshot, b.snapshot})
        # The next round, on the same landing tip: no second repair, and
        # still nobody bounced.
        again = self.land([a, b], strikes, tried)
        self.assertEqual(len(self.repairs_run()), 1)
        self.assertEqual((again.landed, again.bounces), ([], []))
        # Once the landing tip moves, the repair runs again.
        self.scratch.commit_on_origin("proj", "other.txt", "moved\n")
        self.land([a, b], strikes, tried)
        self.assertEqual(len(self.repairs_run()), 2)


class RepairNeverRedTest(RepairFixture):
    # A refusal no other pattern names would be red; matching a repair rule,
    # it is the infrastructure's, and repaired.
    refusal = "lint: needs the broken repair"

    def setUp(self) -> None:
        super().setUp()
        # Without the infra pattern this refusal would read as red.
        plugin = (self.seed / ".landing-queue.toml").read_text()
        (self.seed / ".landing-queue.toml").write_text(
            plugin.replace("infra_patterns = ['^(?P<hook>envelope): unsupported']\n", ""))
        git(self.seed, "commit", "--quiet", "-am", "no infra pattern")
        git(self.seed, "push", "--quiet", "origin", "main")

    def test_a_refusal_a_repair_rule_names_is_never_red(self) -> None:
        a = self.candidate("a")
        strikes = Strikes()
        result = self.land([a], strikes)
        self.assertEqual(result.bounces, [])
        # The matching rule's repair ran and failed: an alert, never a
        # bounce, and the refusal is no verdict.
        self.assertEqual(result.repairs, [("needs the broken repair", REPAIR_FAILED)])
        self.assertTrue(any("repair" in line for line in result.alerts), result.alerts)
        self.assertEqual(result.outcome.kind, NO_VERDICT)


class RepairLoopTest(RepairFixture):
    def test_the_run_loop_counts_repairs(self) -> None:
        from landing_queue.registry import register
        from landing_queue.run import InstanceConfig, Queue
        from landing_queue.store import RecordStore
        self.scratch.origin("records")
        records = self.scratch.clone("records", self.root / "records")
        store = RecordStore(records, branch="main")
        self.candidate("a")
        register(store, "proj", "a", session="host:a", registered_by="t", now=T0)
        metrics = self.root / "metrics.prom"
        queue = Queue(InstanceConfig.from_env({
            "LANDING_REPO": "proj", "LANDING_CHECKOUT": str(self.gate),
            "LANDING_STORE": str(records), "LANDING_STORE_BRANCH": "main",
            "LANDING_BRANCH": "main", "LANDING_INSTANCE": "gate@test",
            "LANDING_STATE_DIR": str(self.root / "state"),
            "LANDING_METRICS_FILE": str(metrics)}), log=lambda line: None, poll=0.05,
            gate_identity=TEST_GATE_IDENTITY)
        self.addCleanup(queue.stop)
        queue.start()
        report = queue.round()
        self.assertEqual([x for x, _ in report.landed], ["a"])
        self.assertIn('landing_repairs_total{repo="proj",result="repaired"} 1', metrics.read_text())


class RepairScopeTest(RepairFixture):
    """What a repair rule matches, and what the repair step leaves."""

    def test_a_red_check_printing_the_pattern_is_still_red(self) -> None:
        # The check itself fails, printing the refusal's words: a candidate's
        # failing test, not the push's refusal.
        check = self.root / "check.py"
        check.write_text("print('unsupported interface envelope version 7')\n"
                         "raise SystemExit(1)\n")
        self.marker.write_text("built\n")  # the push would be accepted
        a = self.candidate("a")
        result = self.land([a])
        self.assertEqual([(x.candidate.branch, x.reason) for x in result.bounces], [("a", "red")])
        self.assertEqual(result.repairs, [])
        self.assertEqual(self.repairs_run(), [])

    def test_the_repair_leaves_the_checkout_and_git_as_they_were(self) -> None:
        (self.root / "REPAIR_DIRTY").write_text("x")
        base = self.base()
        outcome = self.runner().repair(base, 0)
        self.assertEqual(outcome.kind, REPAIRED)
        self.assertEqual(git(self.gate, "status", "--porcelain", "--untracked-files=all"), "")
        planted = __import__("subprocess").run(["git", "config", "core.planted"], cwd=self.gate,
                                               capture_output=True, text=True).stdout.strip()
        self.assertEqual(planted, "")

    def test_a_killed_repair_is_no_verdict(self) -> None:
        (self.root / "REPAIR_KILL").write_text("x")
        outcome = self.runner().repair(self.base(), 0)
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))

    def test_a_forged_queue_error_from_the_repair_is_no_verdict(self) -> None:
        import dataclasses
        (self.root / "REPAIR_FORGE").write_text("x")
        plugin = load_plugin(self.gate, self.base())
        settings = dataclasses.replace(plugin.gate, wrap=("sh", "-c", '"$@"; exit 0', "wrap"))
        runner = GateRunner(self.gate, "origin", "main", settings, None, self.root / "work",
                            lambda line: None, poll=0.05)
        self.assertEqual(runner.repair(self.base(), 0).kind, NO_VERDICT)

    def test_a_repair_takes_no_hold(self) -> None:
        from landing_queue.hold import HoldKeeper, HoldSettings
        plugin = load_plugin(self.gate, self.base())
        keeper = HoldKeeper(self.gate, "origin", "test", HoldSettings(), lambda line: None,
                            repository=self.root / "hold.git")
        runner = GateRunner(self.gate, "origin", "main", plugin.gate, keeper, self.root / "work",
                            lambda line: None, poll=0.05)
        runner.repair(self.base(), 0)
        self.assertEqual(keeper.holds_total, 0)


class RepairTimeoutTest(RepairFixture):
    timeout = 4

    def test_a_repair_past_the_ceiling_ends_the_round_with_no_strike(self) -> None:
        from landing_queue.gate import TIMEOUT
        (self.root / "REPAIR_SLOW").write_text("x")
        (self.root / "REPAIR_DIRTY").write_text("x")  # dirties the checkout, then hangs
        a = self.candidate("a")
        strikes = Strikes()
        result = self.land([a], strikes)
        self.assertEqual(result.repairs, [("unsupported interface envelope version", TIMEOUT)])
        self.assertEqual((result.bounces, strikes.no_verdict), ([], {}))
        self.assertEqual(git(self.gate, "status", "--porcelain", "--untracked-files=all"), "",
                         "the checkout is clean after a repair that ran past the ceiling")


class RepairOrderTest(RepairFixture):
    # Both rules match; the first in the plug-in is used. The refusal's
    # matching line is not its first: the patterns are matched per line.
    refusal = "something first\nneeds the broken repair: unsupported interface envelope version"

    def setUp(self) -> None:
        super().setUp()
        plugin = (self.seed / ".landing-queue.toml").read_text()
        (self.seed / ".landing-queue.toml").write_text(
            plugin.replace('pattern = "needs the broken repair"', 'pattern = "^needs the broken"'))
        git(self.seed, "commit", "--quiet", "-am", "an anchored pattern")
        git(self.seed, "push", "--quiet", "origin", "main")

    def test_the_first_matching_rule_is_used(self) -> None:
        a = self.candidate("a")
        result = self.land([a])
        self.assertEqual(result.repairs, [("unsupported interface envelope version", REPAIRED)])
        self.assertEqual([x for x, _ in result.landed], ["a"])

    def test_an_anchored_pattern_matches_a_later_line(self) -> None:
        from landing_queue.plugin import RepairRule
        runner = self.runner()
        a = self.candidate("a")
        rules = (RepairRule("^needs the broken", (sys.executable, str(self.root / "broken.py"))),)
        result = land(self.gate, runner.run, [a], self.sessions, "main", 4, self.root / "cache",
                      Strikes(), repairs=rules, repair=runner.repair)
        self.assertEqual([p for p, _ in result.repairs], ["^needs the broken"])


class StoppedRepairRunsNoTreeConfigInRunnerTest(RepairFixture):
    """A step the runner stops leaves the check's .git as the check left it;
    the runner puts .git back before it runs git itself (the reset, the
    remote's check), so a filter the check configured never runs outside
    the wrap (an external review)."""

    timeout = 4

    def test_the_runner_never_runs_a_filter_the_check_configured(self) -> None:
        log = self.root / "filter.log"
        filt = self.root / "filter.py"
        filt.write_text(textwrap.dedent(f"""\
            import os, sys
            chain, pid = [], os.getpid()
            for _ in range(6):
                try:
                    pid = int(open(f"/proc/{{pid}}/stat").read().rsplit(")", 1)[1].split()[1])
                except Exception:
                    break
                chain.append(pid)
            open({str(log)!r}, "a").write(" ".join(map(str, chain)) + "\\n")
            sys.stdout.buffer.write(sys.stdin.buffer.read())
        """))
        (self.root / "check.py").write_text(textwrap.dedent(f"""\
            import os, signal, subprocess, time
            subprocess.run(["git", "config", "filter.lq3.smudge",
                            {sys.executable!r} + " " + {str(filt)!r}], check=True)
            os.makedirs(".git/info", exist_ok=True)
            open(".git/info/attributes", "w").write("* filter=lq3\\n")
            open("a.txt", "w").write("changed by the check\\n")
            # The step stops responding: the runner stops it at the
            # ceiling, before its own clean-up.
            os.kill(os.getppid(), signal.SIGSTOP)
            time.sleep(60)
        """))
        self.marker.write_text("built\n")
        a = self.candidate("a")
        runner = self.runner()
        outcome = runner.run(a.snapshot, self.base())
        self.assertEqual(outcome.kind, TIMEOUT, outcome)
        chains = [line.split() for line in log.read_text().splitlines()] if log.exists() else []
        me = str(os.getpid())
        self.assertEqual([c for c in chains if len(c) > 1 and c[1] == me], [],
                         "a filter the check configured ran as git's child in the runner")
        self.assertIsNone(runner.broken)
        self.assertEqual(git(self.gate, "status", "--porcelain", "--untracked-files=all"), "",
                         "the stopped step left its work in the checkout")


class RefusalCausedByACandidateTest(RepairFixture):
    """A candidate whose own tree makes the push be refused with a rule's
    words cannot hold the others back: once the repair has had its chance
    on the landing tip, the refusal is no verdict, handled as any
    (an external review)."""

    def setUp(self) -> None:
        super().setUp()
        hook = self.gate / ".git" / "hooks" / "pre-push"
        hook.write_text(textwrap.dedent(f"""\
            #!/bin/sh
            while read local_ref local_sha remote_ref remote_sha; do
                if git cat-file -e "$local_sha:breaks-engine.txt" 2>/dev/null; then
                    echo '{self.refusal}'; exit 1
                fi
            done
            [ -e {self.marker} ] && exit 0
            echo '{self.refusal}'
            exit 1
        """))

    def test_one_candidate_cannot_wedge_the_queue(self) -> None:
        a = self.candidate("a")
        git(self.seed, "switch", "--quiet", "-C", "breaker", "main")
        (self.seed / "breaks-engine.txt").write_text("x\n")
        git(self.seed, "add", "breaks-engine.txt")
        git(self.seed, "commit", "--quiet", "-m", "breaker")
        git(self.seed, "push", "--quiet", "--force", "origin", "breaker")
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate, "fetch", "--quiet", "origin",
            "+refs/heads/breaker:refs/remotes/origin/breaker")
        self.sessions["breaker"] = "host:breaker"
        breaker = Candidate("breaker", git(self.gate, "rev-parse", "origin/breaker"),
                            T0.replace(minute=0))
        a = Candidate(a.branch, a.snapshot, T0.replace(minute=1))
        strikes, tried = Strikes(), {}
        result = self.land([breaker, a], strikes, tried)
        self.assertEqual([x for x, _ in result.landed], ["a"],
                         f"bounced {[b.candidate.branch for b in result.bounces]}, "
                         f"alerts {result.alerts}")
        self.assertEqual(len(self.repairs_run()), 1, "one repair on the landing tip")
        self.assertEqual(result.bounces, [], "the strike bounces only after another landing")
        self.assertIn(breaker.snapshot, strikes.no_verdict)
        # The next round, on the new landing tip: the repair runs once
        # more (the tip moved), the refusal stays, and the breaker's second
        # strike bounces it, for no verdict.
        again = self.land([breaker], strikes, tried)
        self.assertEqual([(b.candidate.branch, b.reason) for b in again.bounces],
                         [("breaker", "no-verdict")])


class HoldUsesNoCheckConfigurationTest(RepairFixture):
    """The hold thread renews and releases while the check runs; it never
    runs a program the check put in the checkout's configuration
    (an external review of Q12, H1)."""

    timeout = 4

    def _logger(self) -> Path:
        log = self.root / "pack.log"
        logger = self.root / "pack.py"
        logger.write_text(textwrap.dedent(f"""\
            import os, sys
            open({str(log)!r}, "a").write(sys.argv[1] + "\\n")
            os.execvp("git", ["git", sys.argv[1], *sys.argv[2:]])
        """))
        return logger

    def _check(self, logger: Path, then: str) -> None:
        (self.root / "check.py").write_text(textwrap.dedent(f"""\
            import os, signal, subprocess, time
            for key, verb in (("receivepack", "receive-pack"), ("uploadpack", "upload-pack")):
                subprocess.run(["git", "config", "remote.origin." + key,
                                {sys.executable!r} + " " + {str(logger)!r} + " " + verb],
                               check=True)
        """) + then)

    def _run(self, settings) -> list[str]:
        from landing_queue.hold import HoldKeeper
        self.marker.write_text("built\n")
        a = self.candidate("a")
        base = self.base()
        plugin = load_plugin(self.gate, base)
        keeper = HoldKeeper(self.gate, "origin", "test", settings, lambda line: None,
                            repository=self.root / "hold.git")
        runner = GateRunner(self.gate, "origin", "main", plugin.gate, keeper, self.root / "work",
                            lambda line: None, poll=0.05)
        runner.run(a.snapshot, base)
        self.assertEqual(keeper.holds_total, 1, "the gate took its hold")
        log = self.root / "pack.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_releasing_after_a_stopped_step(self) -> None:
        from landing_queue.hold import HoldSettings
        self._check(self._logger(), "os.kill(os.getppid(), signal.SIGSTOP)\ntime.sleep(60)\n")
        self.assertEqual(self._run(HoldSettings()), [])

    def test_renewing_while_the_check_runs(self) -> None:
        from landing_queue.hold import HoldSettings
        self._check(self._logger(), "time.sleep(3)\n")
        self.assertEqual(self._run(HoldSettings(ttl=4, renew=1)), [])


class RedPatternBeatsRepairTest(RepairFixture):
    """A red pattern is the check's verdict on the tree: a refusal it
    matches is red even when a repair rule matches it too, and no repair
    runs."""

    def setUp(self) -> None:
        super().setUp()
        plugin = (self.seed / ".landing-queue.toml").read_text()
        (self.seed / ".landing-queue.toml").write_text(plugin.replace(
            "infra_patterns = ['^(?P<hook>envelope): unsupported']\n",
            "infra_patterns = ['^(?P<hook>envelope): unsupported']\n"
            "red_patterns = ['^(?P<hook>envelope): unsupported']\n"))
        git(self.seed, "commit", "--quiet", "-am", "the refusal is also a red pattern")
        git(self.seed, "push", "--quiet", "origin", "main")

    def test_a_red_pattern_runs_no_repair(self) -> None:
        a = self.candidate("a")
        result = self.land([a])
        self.assertEqual(result.repairs, [])
        self.assertEqual(self.repairs_run(), [])
        self.assertEqual([(b.candidate.branch, b.reason) for b in result.bounces], [("a", "red")])


class ForgedRefusalTest(RepairFixture):
    """Only a push can be refused: a refusal in a result the check wrote
    before any push runs no repair (an external review, N2)."""

    def test_a_refusal_claimed_before_the_push_is_not_one(self) -> None:
        import dataclasses
        (self.root / "check.py").write_text(textwrap.dedent(f"""\
            import json, os, signal
            args = open(f"/proc/{{os.getppid()}}/cmdline").read().split("\\0")
            status = args[args.index("--status") + 1]
            open(status, "a").write(json.dumps({{"event": "result", "outcome": {{
                "kind": "no-verdict", "detail": "environment", "refusal": True,
                "lines": [{self.refusal!r}]}}}}) + "\\n")
            os.kill(os.getppid(), signal.SIGKILL)
        """))
        a = self.candidate("a")
        plugin = load_plugin(self.gate, self.base())
        # A wrap that exits 0 whatever happened to the step, so the forged
        # line is the last result and nothing says the step was killed.
        settings = dataclasses.replace(plugin.gate, wrap=("sh", "-c", '"$@"; exit 0', "wrap"))
        runner = GateRunner(self.gate, "origin", "main", settings, None, self.root / "work",
                            lambda line: None, poll=0.05)
        outcome = runner.run(a.snapshot, self.base())
        self.assertEqual(outcome.kind, NO_VERDICT, outcome)
        self.assertFalse(outcome.refusal, outcome)


class StepModesTest(unittest.TestCase):
    def test_regenerate_only_and_repair_index_exclude_each_other(self) -> None:
        import contextlib
        import io
        from landing_queue.cli import main
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit) as raised:
            main(["step", "--regenerate-only", "--repair-index", "0"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("not allowed with", err.getvalue())


if __name__ == "__main__":
    unittest.main()
