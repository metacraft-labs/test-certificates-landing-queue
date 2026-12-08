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
import sys
import textwrap
import unittest
from datetime import datetime, timezone

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.collect import Candidate
from landing_queue.gate import (
    LANDED, NO_VERDICT, REPAIR_FAILED, REPAIRED, GateRunner, Strikes,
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
            if {self.repair_works!r}:
                open({str(self.marker)!r}, "w").write("built\\n")
        """))
        broken = self.root / "broken.py"
        broken.write_text("import sys\nprint('the build failed: no compiler')\nsys.exit(1)\n")
        (self.seed / ".landing-queue.toml").write_text(textwrap.dedent(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(check)])}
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

    def land(self, candidates, strikes: Strikes | None = None):
        runner = self.runner()
        plugin = load_plugin(self.gate, self.base())
        return land(self.gate, runner.run, candidates, self.sessions, "main", 4,
                    self.root / "cache", strikes or Strikes(), repairs=plugin.repairs,
                    repair=runner.repair)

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
        result = self.land([a, b])
        self.assertEqual([x for x, _ in result.landed], ["a", "b"])
        self.assertEqual(result.repairs, [("unsupported interface envelope version", REPAIRED)])
        self.assertEqual(len(self.repairs_run()), 1)
        self.assertEqual(result.bounces, [])


class RepairThatDoesNotHelpTest(RepairFixture):
    repair_works = False

    def test_a_repair_runs_at_most_once_per_batch(self) -> None:
        a = self.candidate("a")
        result = self.land([a])
        self.assertEqual(len(self.repairs_run()), 1, "one repair, not one per gate")
        self.assertEqual(result.landed, [])
        self.assertEqual(result.bounces, [], "an infrastructure refusal bounces no one")
        self.assertEqual(result.outcome.kind, NO_VERDICT)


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
            "LANDING_METRICS_FILE": str(metrics)}), log=lambda line: None, poll=0.05)
        self.addCleanup(queue.stop)
        queue.start()
        report = queue.round()
        self.assertEqual([x for x, _ in report.landed], ["a"])
        self.assertIn('landing_repairs_total{repo="proj",result="repaired"} 1', metrics.read_text())


if __name__ == "__main__":
    unittest.main()
