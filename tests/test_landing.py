"""One landing attempt: lost races retried, no-verdict gates shrunk, strikes.

The batches are built for real, by :func:`build_batch` in a real gate
checkout of a real bare origin. Most tests replace the gate with a
scripted function returning the outcome the test needs. That stand-in is
justified: these tests are about what :func:`land` does with each
outcome, and :mod:`test_gate` already drives every outcome through the
real step. One end-to-end test runs the real :class:`GateRunner` and a
real concurrent push, to show a lost race lands the re-gated tree and no
tree the gate did not pass.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.collect import Candidate
from landing_queue.gate import (
    LANDED, LOST_RACE, NO_VERDICT, QUEUE_ERROR, RED, TIMEOUT, GateOutcome, GateRunner, Strikes,
)
from landing_queue.landing import MAX_LOST_RACES, land
from landing_queue.plugin import load_plugin

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


class LandingFixture(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.gate_dir = self.scratch.clone("proj", self.root / "gate")
        self.sessions: dict[str, str] = {}
        self.strikes = Strikes()

    def candidate(self, name: str, minute: int = 0) -> Candidate:
        base = git(self.seed, "rev-parse", "main")
        git(self.seed, "switch", "--quiet", "-C", name, base)
        (self.seed / f"{name}.txt").write_text(name + "\n")
        git(self.seed, "add", f"{name}.txt")
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin",
            f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}"
        snapshot = git(self.gate_dir, "rev-parse", f"origin/{name}")
        return Candidate(branch=name, snapshot=snapshot, arrived_at=T0.replace(minute=minute))

    def land(self, gate, candidates, batch_max: int = 4, diagnostics=()):
        return land(self.gate_dir, gate, candidates, self.sessions, "main", batch_max,
                    self.root / "cache", self.strikes, diagnostics=diagnostics)

    def red(self, log_text: str) -> GateOutcome:
        """A red outcome whose gate log holds ``log_text``."""
        log = self.root / f"gate-{len(list(self.root.glob('gate-*.log')))}.log"
        log.write_text(log_text)
        return GateOutcome(RED, "check", "the check failed", log=str(log))


class Scripted:
    """A gate that returns scripted outcomes and records what it saw."""

    def __init__(self, *outcomes: GateOutcome, push: Path | None = None) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[tuple[str, str]] = []
        self.push = push

    def __call__(self, tip: str, base: str) -> GateOutcome:
        self.calls.append((tip, base))
        outcome = self.outcomes.pop(0)
        if outcome.kind == LANDED and self.push is not None:
            git(self.push, "push", "--quiet", "origin", f"{tip}:refs/heads/main")
        return outcome


class LandTest(LandingFixture):
    def merged_count(self, gate: Scripted, index: int) -> int:
        """How many candidates the index-th gated tip merged (its first-parent depth)."""
        tip, base = gate.calls[index]
        return int(git(self.gate_dir, "rev-list", "--count", "--first-parent", f"{base}..{tip}"))

    def test_a_landed_batch_reports_its_candidates(self) -> None:
        a, b = self.candidate("a"), self.candidate("b", 1)
        gate = Scripted(GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, [a, b])
        self.assertEqual(result.landed, [("a", a.snapshot), ("b", b.snapshot)])
        self.assertEqual(self.strikes.landings, 1)

    def test_a_carried_candidate_lands_with_its_merge(self) -> None:
        a = self.candidate("a")
        same = Candidate("a-copy", a.snapshot, T0.replace(minute=5))
        self.sessions["a-copy"] = "host:a-copy"
        result = self.land(Scripted(GateOutcome(LANDED)), [a, same])
        self.assertIn(("a-copy", a.snapshot), result.landed)

    def test_a_lost_race_is_rebuilt_on_the_new_tip_and_gated_again(self) -> None:
        a = self.candidate("a")
        interloper = self.scratch.commit_on_origin("proj", "other.txt", "x\n")
        gate = Scripted(GateOutcome(LOST_RACE), GateOutcome(LANDED))
        # The first gate saw the old base; the interloper lands meanwhile.
        old_base = git(self.gate_dir, "rev-parse", "origin/main")
        git(self.seed, "push", "--quiet", "--force", "origin", f"{old_base}:main")
        real = gate.__call__

        def racing(tip: str, base: str) -> GateOutcome:
            outcome = real(tip, base)
            if outcome.kind == LOST_RACE:
                git(self.seed, "push", "--quiet", "--force", "origin", f"{interloper}:main")
            return outcome

        result = self.land(racing, [a])
        self.assertEqual(result.outcome.kind, LANDED)
        self.assertEqual(result.lost_races, 1)
        self.assertEqual(gate.calls[1][1], interloper)
        self.assertNotEqual(gate.calls[0][0], gate.calls[1][0])

    def test_lost_races_are_bounded_per_round(self) -> None:
        a = self.candidate("a")
        gate = Scripted(*[GateOutcome(LOST_RACE)] * (MAX_LOST_RACES + 1))
        result = self.land(gate, [a])
        self.assertEqual(result.outcome.kind, LOST_RACE)
        self.assertEqual(len(gate.calls), MAX_LOST_RACES + 1)
        self.assertEqual(result.landed, [])

    def test_a_killed_gate_halves_the_batch(self) -> None:
        # Q6: shrink, then alert for the last one.
        cands = [self.candidate(name, i) for i, name in enumerate("abcd")]
        killed = GateOutcome(NO_VERDICT, "killed", "killed (SIGKILL)")
        gate = Scripted(*[killed] * 6)
        result = self.land(gate, cands)
        # Halved to one, then each of the others alone.
        self.assertEqual([self.merged_count(gate, i) for i in range(6)], [4, 2, 1, 1, 1, 1])
        self.assertEqual(result.bounces, [])
        self.assertEqual(len(result.alerts), 4)
        self.assertIn("a at", result.alerts[0])

    def test_other_no_verdict_goes_one_candidate_at_a_time(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("abc")]
        env = GateOutcome(NO_VERDICT, "environment", "dev shell failed")
        gate = Scripted(env, env, env, env)
        self.land(gate, cands)
        self.assertEqual([self.merged_count(gate, i) for i in range(4)], [3, 1, 1, 1])

    def test_a_single_no_verdict_bounces_only_after_a_landing_in_between(self) -> None:
        a = self.candidate("a")
        env = GateOutcome(NO_VERDICT, "environment", "lock pins a stale sibling")
        first = self.land(Scripted(env), [a])
        self.assertEqual((first.bounces, len(first.alerts)), ([], 1))
        again = self.land(Scripted(env), [a])
        self.assertEqual(again.bounces, [], "no landing in between: still the host's word")
        self.strikes.landed(["someone-else"])
        third = self.land(Scripted(env), [a])
        # Its own reason: no check failed (the owner, 2026-12-08).
        self.assertEqual([(b.candidate.branch, b.reason) for b in third.bounces],
                         [("a", "no-verdict")])
        self.assertIs(third.bounces[0].outcome, third.outcome)

    def test_a_candidate_with_no_verdict_does_not_hold_the_others_back(self) -> None:
        a, b = self.candidate("a"), self.candidate("b", 1)

        def gate(tip: str, base: str) -> GateOutcome:
            names = git(self.gate_dir, "ls-tree", "--name-only", tip).split()
            if "a.txt" in names:
                return GateOutcome(NO_VERDICT, "checkout-changed", "a dirties the tree")
            git(self.gate_dir, "push", "--quiet", "origin", f"{tip}:refs/heads/main")
            return GateOutcome(LANDED)

        first = self.land(gate, [a, b])
        self.assertEqual(first.landed, [("b", b.snapshot)])
        self.assertEqual(len(first.alerts), 1)
        second = self.land(gate, [a])
        self.assertEqual([(x.candidate.branch, x.reason) for x in second.bounces], [("a", "no-verdict")])

    def test_a_struck_candidate_waits_alone_then_is_gated_alone_first(self) -> None:
        a = self.candidate("a")
        env = GateOutcome(NO_VERDICT, "environment", "a's own trouble")
        self.land(Scripted(env), [a])  # first strike
        b = self.candidate("b", 1)
        gate = Scripted(GateOutcome(LANDED), push=self.gate_dir)
        second = self.land(gate, [a, b])
        # Not batched with b: b alone lands.
        self.assertEqual(second.landed, [("b", b.snapshot)])
        self.assertEqual(self.merged_count(gate, 0), 1)
        self.assertNotIn("a.txt", git(self.gate_dir, "ls-tree", "--name-only", gate.calls[0][0]))
        c = self.candidate("c", 2)
        gate = Scripted(env)
        third = self.land(gate, [a, c])
        # A landing happened since a's strike: a goes alone, first, and bounces.
        self.assertIn("a.txt", git(self.gate_dir, "ls-tree", "--name-only", gate.calls[0][0]))
        self.assertEqual([(x.candidate.branch, x.reason) for x in third.bounces], [("a", "no-verdict")])

    def test_with_only_struck_candidates_one_is_tried_again(self) -> None:
        a, b = self.candidate("a"), self.candidate("b", 1)
        env = GateOutcome(NO_VERDICT, "environment", "host trouble")
        self.land(Scripted(env, env, env), [a, b])  # both struck, nothing landed
        gate = Scripted(env, env)
        self.land(gate, [a, b])
        self.assertEqual(len(gate.calls), 1)

    def test_a_round_ends_when_every_candidate_had_its_turn(self) -> None:
        a, b = self.candidate("a"), self.candidate("b", 1)
        env = GateOutcome(NO_VERDICT, "environment", "host trouble")
        gate = Scripted(env, env, env)
        result = self.land(gate, [a, b])
        self.assertEqual(len(gate.calls), 3)  # the pair, then each alone once
        self.assertEqual(len(result.alerts), 2)
        self.assertEqual(result.bounces, [])

    def test_a_round_gates_at_most_batch_max_candidates_alone(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("abcde")]
        env = GateOutcome(NO_VERDICT, "environment", "host trouble")
        gate = Scripted(*[env] * 10)
        self.land(gate, cands, batch_max=2)
        self.assertEqual(len(gate.calls), 3)  # the pair, then two alone

    def test_two_timeouts_bounce_as_gate_timeout(self) -> None:
        a = self.candidate("a")
        timeout = GateOutcome(TIMEOUT, "check")
        self.assertEqual(self.land(Scripted(timeout), [a]).bounces, [])
        gate = Scripted(timeout)
        second = self.land(gate, [a])
        self.assertEqual([(b.candidate.branch, b.reason) for b in second.bounces],
                         [("a", "gate-timeout")])
        self.assertEqual((second.bounces[0].tip, second.bounces[0].base), gate.calls[0])

    def test_red_alone_bounces(self) -> None:
        a = self.candidate("a")
        red = GateOutcome(RED, "check", lines=("a.txt: bad",))
        gate = Scripted(red)
        alone = self.land(gate, [a])
        self.assertEqual([(b.candidate.branch, b.reason) for b in alone.bounces], [("a", RED)])
        # Q5: the bounce names the tree the gate ran on, and the tip under it.
        self.assertEqual((alone.bounces[0].tip, alone.bounces[0].base), gate.calls[0])

    def test_a_queue_error_alerts_and_bounces_no_one(self) -> None:
        a = self.candidate("a")
        result = self.land(Scripted(GateOutcome(QUEUE_ERROR, "certificate", "no cert")), [a])
        self.assertEqual(result.bounces, [])
        self.assertIn("no cert", result.alerts[0])

    def test_nothing_to_merge_runs_no_gate(self) -> None:
        gate = Scripted()
        result = self.land(gate, [])
        self.assertEqual((gate.calls, result.outcome), ([], None))


NIM = r"^(?P<path>[^\s(]+\.nim)\(\d+, \d+\) Error:"


class RedBatchTest(LandingFixture):
    """T3: a red batch is attributed by diagnostics, else landed in order."""

    def candidate(self, name: str, minute: int = 0, path: str | None = None) -> Candidate:
        base = git(self.seed, "rev-parse", "main")
        git(self.seed, "switch", "--quiet", "-C", name, base)
        target = self.seed / (path or f"src/{name}.nim")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(name + "\n")
        git(self.seed, "add", str(target.relative_to(self.seed)))
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin",
            f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}"
        snapshot = git(self.gate_dir, "rev-parse", f"origin/{name}")
        return Candidate(branch=name, snapshot=snapshot, arrived_at=T0.replace(minute=minute))

    def names_in(self, tip: str, base: str) -> list[str]:
        """The candidates a gated tip merged, by the files they added."""
        out = git(self.gate_dir, "diff", "--name-only", base, tip)
        return sorted(Path(line).stem for line in out.splitlines())

    def test_one_candidate_named_by_the_diagnostics_is_bounced_and_the_rest_land(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("abcd")]
        gate = Scripted(self.red("src/c.nim(3, 1) Error: undeclared identifier\n"),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([(b.candidate.branch, b.reason) for b in result.bounces], [("c", RED)])
        self.assertEqual(result.bounces[0].paths, ("src/c.nim",))
        self.assertEqual(len(gate.calls), 2)  # the batch, then one re-gate
        # Its evidence is the red batch's gate: that tree, on that tip.
        self.assertEqual((result.bounces[0].tip, result.bounces[0].base), gate.calls[0])
        self.assertEqual(self.names_in(*gate.calls[1]), ["a", "b", "d"])
        self.assertEqual(sorted(b for b, _ in result.landed), ["a", "b", "d"])

    def test_an_interaction_lands_the_batch_in_order(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("abcd")]
        gate = Scripted(self.red("src/z.nim(1, 1) Error: nobody's file\n"),
                        GateOutcome(LANDED), self.red("src/b.nim(1, 1) Error: x\n"),
                        GateOutcome(LANDED), GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(len(gate.calls), 5)
        self.assertEqual([self.names_in(*call) for call in gate.calls[1:]],
                         [["a"], ["b"], ["c"], ["d"]])
        self.assertEqual([(b.candidate.branch, b.reason) for b in result.bounces], [("b", RED)])
        self.assertEqual((result.bounces[0].tip, result.bounces[0].base), gate.calls[2])
        self.assertEqual([b for b, _ in result.landed], ["a", "c", "d"])
        # Each lands on the one before: c's gate was built on a's landing.
        self.assertEqual(gate.calls[3][1], gate.calls[1][0])

    def test_each_merge_phase_has_its_own_budget(self) -> None:
        # A gate longer than the merge budget must not starve the re-gate's
        # merge: the budget counts from each phase's own start.
        import time as time_module
        cands = [self.candidate(name, i) for i, name in enumerate("abcd")]
        inner = Scripted(self.red("src/c.nim(3, 1) Error: undeclared identifier\n"),
                         GateOutcome(LANDED), push=self.gate_dir)

        def slow(tip, base):
            time_module.sleep(6.0)
            return inner(tip, base)

        ticks = []
        result = land(self.gate_dir, slow, cands, self.sessions, "main", 4, self.root / "cache",
                      self.strikes, diagnostics=(NIM,), merge_budget=5.0,
                      tick=lambda: ticks.append(1))
        self.assertEqual([(b.candidate.branch, b.reason) for b in result.bounces], [("c", RED)])
        self.assertEqual(sorted(b for b, _ in result.landed), ["a", "b", "d"])
        self.assertGreaterEqual(len(ticks), 4, "before each merge phase and after each gate")

    def test_a_red_re_gate_puts_the_blamed_candidate_back_and_lands_in_order(self) -> None:
        # c is blamed (a compiler stopped at c's file, which imports what a
        # broke), but the re-gate without c is red too: the blame is not
        # confirmed, so c is not bounced, and goes in order with the rest.
        cands = [self.candidate(name, i) for i, name in enumerate("abc")]
        gate = Scripted(self.red("src/c.nim(1, 1) Error: x\n"),
                        self.red("src/other.nim(1, 1) Error: also\n"),
                        self.red("src/a.nim(1, 1) Error: also\n"), GateOutcome(LANDED),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([self.names_in(*call) for call in gate.calls],
                         [["a", "b", "c"], ["a", "b"], ["a"], ["b"], ["c"]])
        self.assertEqual([b.candidate.branch for b in result.bounces], ["a"])
        self.assertEqual([b for b, _ in result.landed], ["b", "c"])

    def test_a_no_verdict_re_gate_confirms_no_blame(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("abc")]
        gate = Scripted(self.red("src/c.nim(1, 1) Error: x\n"),
                        GateOutcome(NO_VERDICT, "environment", "host trouble"),
                        GateOutcome(LANDED), GateOutcome(LANDED), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(result.bounces, [])
        self.assertEqual([b for b, _ in result.landed], ["a", "b", "c"])

    def test_a_blame_the_round_never_confirmed_bounces_no_one(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("ab")]
        gate = Scripted(self.red("src/b.nim(1, 1) Error: x\n"),
                        *[GateOutcome(LOST_RACE)] * (MAX_LOST_RACES + 1))
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(result.bounces, [])
        self.assertEqual(result.landed, [])

    def test_a_timed_out_batch_is_not_attributed_by_its_log(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("ab")]
        log = self.root / "timeout.log"
        log.write_text("src/b.nim(1, 1) Error: looks like an error\n")
        gate = Scripted(GateOutcome(TIMEOUT, "check", log=str(log)), GateOutcome(LANDED),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(result.bounces, [])
        self.assertEqual([b for b, _ in result.landed], ["a", "b"])

    def test_a_timed_out_batch_lands_in_order(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("ab")]
        gate = Scripted(GateOutcome(TIMEOUT, "check"), GateOutcome(LANDED), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([self.names_in(*call) for call in gate.calls], [["a", "b"], ["a"], ["b"]])
        self.assertEqual([b for b, _ in result.landed], ["a", "b"])
        self.assertEqual(self.strikes.timeouts, {})

    def test_without_diagnostics_a_red_batch_lands_in_order(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("ab")]
        gate = Scripted(self.red("src/a.nim(1, 1) Error: x\n"), self.red("x\n"),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands)
        self.assertEqual(len(gate.calls), 3)
        self.assertEqual([b.candidate.branch for b in result.bounces], ["a"])

    def test_in_order_a_no_verdict_single_is_struck_and_the_rest_go_on(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("ab")]
        gate = Scripted(self.red("x\n"), GateOutcome(NO_VERDICT, "environment", "trouble"),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([b for b, _ in result.landed], ["b"])
        self.assertIn(cands[0].snapshot, self.strikes.no_verdict)
        self.assertEqual(len(result.alerts), 1)

    def test_in_order_a_queue_error_stops_the_round(self) -> None:
        cands = [self.candidate(name, i) for i, name in enumerate("ab")]
        gate = Scripted(self.red("x\n"), GateOutcome(QUEUE_ERROR, "git-dir", "broken"))
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(len(gate.calls), 2)
        self.assertIn("broken", result.alerts[0])


class OneVerdictTest(LandingFixture):
    """A round may build several batches; each candidate gets one verdict."""

    def commit_on(self, branch: str, start: str, files: dict[str, str]) -> str:
        git(self.seed, "switch", "--quiet", "-C", branch, start)
        for path, text in files.items():
            (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
            (self.seed / path).write_text(text)
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", branch)
        sha = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "push", "--quiet", "--force", "origin", branch)
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin",
            f"+refs/heads/{branch}:refs/remotes/origin/{branch}")
        self.sessions[branch] = f"host:{branch}"
        return sha

    def red(self, text: str) -> GateOutcome:
        log = self.root / f"gate-{len(list(self.root.glob('gate-*.log')))}.log"
        log.write_text(text)
        return GateOutcome(RED, "check", "red", log=str(log))

    def test_left_out_on_one_tip_and_landed_on_the_next_is_landed(self) -> None:
        base = self.commit_on("main", git(self.seed, "rev-parse", "main"), {"conf.txt": "v1\n"})
        git(self.seed, "reset", "--quiet", "--hard", base)
        x = self.commit_on("x", base, {"conf.txt": "x\n"})
        a = self.commit_on("a", base, {"a.txt": "a\n"})
        v2 = self.commit_on("main", base, {"conf.txt": "v2\n"})
        git(self.seed, "reset", "--quiet", "--hard", v2)
        cands = [Candidate("a", a, T0), Candidate("x", x, T0.replace(minute=1))]
        inner = Scripted(GateOutcome(LOST_RACE), GateOutcome(LANDED), push=self.gate_dir)

        def gate(tip: str, base_: str) -> GateOutcome:
            outcome = inner(tip, base_)
            if outcome.kind == LOST_RACE:
                self.commit_on("main", v2, {"conf.txt": "v1\n"})  # someone reverts it
            return outcome

        result = self.land(gate, cands)
        self.assertEqual(sorted(b for b, _ in result.landed), ["a", "x"])
        self.assertEqual(result.left_out, [])

    def test_left_out_on_one_tip_and_red_on_the_next_is_bounced_once(self) -> None:
        base = self.commit_on("main", git(self.seed, "rev-parse", "main"), {"conf.txt": "v1\n"})
        git(self.seed, "reset", "--quiet", "--hard", base)
        x = self.commit_on("x", base, {"conf.txt": "x\n"})
        a = self.commit_on("a", base, {"a.txt": "a\n"})
        v2 = self.commit_on("main", base, {"conf.txt": "v2\n"})
        git(self.seed, "reset", "--quiet", "--hard", v2)
        cands = [Candidate("a", a, T0), Candidate("x", x, T0.replace(minute=1))]
        inner = Scripted(GateOutcome(LOST_RACE), self.red("?\n"), GateOutcome(LANDED),
                         self.red("?\n"), push=self.gate_dir)

        def gate(tip: str, base_: str) -> GateOutcome:
            outcome = inner(tip, base_)
            if outcome.kind == LOST_RACE:
                self.commit_on("main", v2, {"conf.txt": "v1\n"})
            return outcome

        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([x.candidate.branch for x in result.bounces], ["x"])
        self.assertEqual(result.left_out, [])

    def test_a_conflict_with_a_candidate_that_landed_is_bounced(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"x.txt": "from a\n"})
        b = self.commit_on("b", base, {"x.txt": "from b\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1))]
        result = self.land(Scripted(GateOutcome(LANDED), push=self.gate_dir), cands)
        self.assertEqual([b for b, _ in result.landed], ["a"])
        # Bounced against what landed: the conflict is now with main.
        self.assertEqual([(o.branch, o.tip) for o in result.left_out],
                         [("b", result.landed_tip)])
        self.assertEqual(result.deferred, [])

    def test_a_conflict_with_a_candidate_that_did_not_land_is_deferred(self) -> None:
        # b conflicts only with a. The batch [a] is red, so a is bounced and
        # never reaches main: b is not bounced for a conflict main does not
        # have, and waits for the next round.
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"x.txt": "from a\n"})
        b = self.commit_on("b", base, {"x.txt": "from b\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1))]
        result = self.land(Scripted(self.red("?\n")), cands)
        self.assertEqual([x.candidate.branch for x in result.bounces], ["a"])
        self.assertEqual(result.left_out, [])
        self.assertEqual([o.branch for o in result.deferred], ["b"])

    def test_a_conflict_with_a_candidate_that_landed_in_order_is_bounced(self) -> None:
        # The red batch [a, c] lands in order, each on a merge of its own.
        # b conflicted with a's merge in that batch; a is now on main, so b
        # conflicts with main and is bounced, against the tip that landed.
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"x.txt": "from a\n"})
        b = self.commit_on("b", base, {"x.txt": "from b\n"})
        c = self.commit_on("c", base, {"c.txt": "c\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1)),
                 Candidate("c", c, T0.replace(minute=2))]
        gate = Scripted(self.red("?\n"), GateOutcome(LANDED), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(sorted(x for x, _ in result.landed), ["a", "c"])
        self.assertEqual(result.deferred, [])
        self.assertEqual([o.branch for o in result.left_out], ["b"])
        out = result.left_out[0]
        self.assertEqual(out.tip, result.landed_tip)
        self.assertEqual(out.with_candidates, ())
        self.assertIn("from a", "\n".join(out.hunks))
        self.assertEqual(out.merge_base, base)

    def test_a_conflict_with_a_candidate_bounced_in_order_is_deferred(self) -> None:
        # Same, but a is red on its own: what landed is c alone, onto which
        # b merges cleanly, so b is deferred, whatever the clock said.
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"x.txt": "from a\n"})
        b = self.commit_on("b", base, {"x.txt": "from b\n"})
        c = self.commit_on("c", base, {"c.txt": "c\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1)),
                 Candidate("c", c, T0.replace(minute=2))]
        gate = Scripted(self.red("?\n"), self.red("?\n"), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([x for x, _ in result.landed], ["c"])
        self.assertEqual([x.candidate.branch for x in result.bounces], ["a"])
        self.assertEqual(result.left_out, [])
        self.assertEqual([o.branch for o in result.deferred], ["b"])

    def test_a_git_failure_judging_a_conflict_defers_it(self) -> None:
        # As test_a_conflict_with_a_candidate_that_landed_in_order_is_bounced,
        # but the merge onto the landed tip fails. A git that fails on
        # demand at exactly that step cannot be arranged with real
        # repositories, so judge_against (the conflict, then the
        # candidate checks) alone is replaced, for that call only: a
        # failure there must not bounce anyone.
        from landing_queue import gitcmd, landing as landing_module
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"x.txt": "from a\n"})
        b = self.commit_on("b", base, {"x.txt": "from b\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1))]

        def failing(*args, **kwargs):
            raise gitcmd.GitError("git merge-tree timed out")

        with mock.patch.object(landing_module, "judge_against", failing):
            result = self.land(Scripted(GateOutcome(LANDED), push=self.gate_dir), cands)
        self.assertEqual([x for x, _ in result.landed], ["a"])
        self.assertEqual(result.left_out, [])
        self.assertEqual([o.branch for o in result.deferred], ["b"])

    def test_a_deferred_candidate_that_landed_inside_another_is_landed_only(self) -> None:
        # b conflicts with a; c contains both, with the conflict resolved,
        # and lands. b's commits are on main: it is landed, not deferred.
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"x.txt": "from a\n"})
        b = self.commit_on("b", base, {"x.txt": "from b\n"})
        git(self.seed, "switch", "--quiet", "-C", "c", b)
        subprocess.run(["git", "merge", "--quiet", "--no-edit", a], cwd=self.seed,
                       capture_output=True)
        (self.seed / "x.txt").write_text("resolved\n")
        git(self.seed, "add", "x.txt")
        git(self.seed, "commit", "--quiet", "--no-edit")
        c = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "push", "--quiet", "--force", "origin", "c")
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin", "+refs/heads/c:refs/remotes/origin/c")
        self.sessions["c"] = "host:c"
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1)),
                 Candidate("c", c, T0.replace(minute=2))]
        result = self.land(Scripted(GateOutcome(LANDED), push=self.gate_dir), cands)
        self.assertEqual(sorted(x for x, _ in result.landed), ["a", "b", "c"])
        self.assertEqual((result.left_out, result.deferred), ([], []))

    def test_a_carried_candidate_lands_with_its_carrier_in_order(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        small = self.commit_on("small", base, {"src/small.nim": "s\n"})
        big = self.commit_on("big", small, {"src/big.nim": "b\n"})
        c = self.commit_on("c", base, {"src/c.nim": "c\n"})
        cands = [Candidate("big", big, T0), Candidate("small", small, T0.replace(minute=1)),
                 Candidate("c", c, T0.replace(minute=2))]
        gate = Scripted(self.red("x\n"), GateOutcome(LANDED), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertIn(("small", small), result.landed)
        self.assertEqual(sorted(b for b, _ in result.landed), ["big", "c", "small"])

    def test_a_bounced_candidate_whose_commits_landed_inside_another_counts_as_landed(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"src/a.nim": "a\n"})
        b = self.commit_on("b", a, {"src/b.nim": "b\n"})
        c = self.commit_on("c", base, {"src/c.nim": "c\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1)),
                 Candidate("c", c, T0.replace(minute=2))]
        gate = Scripted(self.red("x\n"), self.red("x\n"), GateOutcome(LANDED),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(result.bounces, [])
        self.assertIn(("a", a), result.landed)

    def test_a_candidate_containing_the_culprit_waits_for_the_next_round(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"src/a.nim": "a\n"})
        b = self.commit_on("b", a, {"src/b.nim": "b\n"})
        c = self.commit_on("c", base, {"src/c.nim": "c\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1)),
                 Candidate("c", c, T0.replace(minute=2))]
        gate = Scripted(self.red("src/a.nim(1, 1) Error: x\n"), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([x.candidate.branch for x in result.bounces], ["a"])
        self.assertEqual([x for x, _ in result.landed], ["c"])
        self.assertEqual(len(gate.calls), 2)

    def test_the_re_gate_has_room_for_what_the_culprit_carried(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        c = self.commit_on("c", base, {"src/c.nim": "c\n"})
        x = self.commit_on("x", c, {"src/x.nim": "x\n"})
        d = self.commit_on("d", base, {"src/d.nim": "d\n"})
        cands = [Candidate("x", x, T0), Candidate("c", c, T0.replace(minute=1)),
                 Candidate("d", d, T0.replace(minute=2))]
        gate = Scripted(self.red("src/x.nim(1, 1) Error: x\n"), GateOutcome(LANDED),
                        push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([b.candidate.branch for b in result.bounces], ["x"])
        self.assertEqual(sorted(b for b, _ in result.landed), ["c", "d"])

    def test_a_re_gate_never_exceeds_batch_max(self) -> None:
        # x merges c1 and c2, so the batch carries both; with x blamed,
        # both merge on their own and would make a re-gate of three.
        base = git(self.seed, "rev-parse", "main")
        c1 = self.commit_on("c1", base, {"src/c1.nim": "1\n"})
        c2 = self.commit_on("c2", base, {"src/c2.nim": "2\n"})
        git(self.seed, "switch", "--quiet", "-C", "x", c1)
        git(self.seed, "merge", "--quiet", "--no-ff", "-m", "both", c2)
        (self.seed / "src" / "x.nim").write_text("x\n")
        git(self.seed, "add", "src/x.nim")
        git(self.seed, "commit", "--quiet", "-m", "x")
        git(self.seed, "push", "--quiet", "--force", "origin", "x")
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin", "+refs/heads/x:refs/remotes/origin/x")
        self.sessions["x"] = "host:x"
        x = git(self.gate_dir, "rev-parse", "origin/x")
        d = self.commit_on("d", base, {"src/d.nim": "d\n"})
        cands = [Candidate("x", x, T0), Candidate("c1", c1, T0.replace(minute=1)),
                 Candidate("c2", c2, T0.replace(minute=2)), Candidate("d", d, T0.replace(minute=3))]
        gate = Scripted(self.red("src/x.nim(1, 1) Error: x\n"), GateOutcome(LANDED),
                        push=self.gate_dir)
        self.land(gate, cands, batch_max=2, diagnostics=(NIM,))
        regate_tip, regate_base = gate.calls[1]
        merges = git(self.gate_dir, "rev-list", "--count", "--first-parent",
                     f"{regate_base}..{regate_tip}")
        self.assertLessEqual(int(merges), 2)

    def test_when_every_other_candidate_contains_the_culprit_the_batch_lands_in_order(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"src/a.nim": "a\n"})
        b = self.commit_on("b", a, {"src/b.nim": "b\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1))]
        gate = Scripted(self.red("src/a.nim(1, 1) Error: x\n"), self.red("x\n"),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual(len(gate.calls), 3)  # the batch, then a and b alone
        # b, containing a, landed: a's commits are on the branch, so a counts
        # as landed and is not bounced.
        self.assertEqual(sorted(x for x, _ in result.landed), ["a", "b"])
        self.assertEqual(result.bounces, [])

    def test_a_lost_race_in_order_retries_the_same_candidate(self) -> None:
        base = git(self.seed, "rev-parse", "main")
        a = self.commit_on("a", base, {"src/a.nim": "a\n"})
        b = self.commit_on("b", base, {"src/b.nim": "b\n"})
        cands = [Candidate("a", a, T0), Candidate("b", b, T0.replace(minute=1))]
        gate = Scripted(self.red("x\n"), GateOutcome(LOST_RACE), GateOutcome(LANDED),
                        GateOutcome(LANDED), push=self.gate_dir)
        result = self.land(gate, cands, diagnostics=(NIM,))
        self.assertEqual([x for x, _ in result.landed], ["a", "b"])
        self.assertEqual(result.lost_races, 1)
        # The race is retried with the same candidate, a: both gated merges
        # merge a's snapshot (their ids may differ by the commit time).
        for call in gate.calls[1:3]:
            self.assertEqual(git(self.gate_dir, "rev-parse", f"{call[0]}^2"), a)
        self.assertEqual(len(gate.calls), 4)


class StrikesTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        strikes = Strikes()
        strikes.strike("s1")
        strikes.timed_out("s2")
        strikes.landed([])
        again = Strikes.from_json(json.loads(json.dumps(strikes.to_json())))
        self.assertEqual(again, strikes)
        self.assertTrue(again.strike("s1"))
        self.assertTrue(again.timed_out("s2"))

    def test_landing_forgets_the_landed_snapshots(self) -> None:
        strikes = Strikes()
        strikes.strike("s1")
        strikes.timed_out("s1")
        strikes.landed(["s1"])
        self.assertEqual((strikes.no_verdict, strikes.timeouts), ({}, {}))


class EndToEndTest(LandingFixture):
    """The real gate step, and a real push racing it (policy "Land")."""

    def test_a_lost_race_lands_the_regated_tree(self) -> None:
        check = self.root / "check.py"
        flag = self.root / "raced"
        racer = self.scratch.clone("proj", self.root / "racer")
        seen = self.root / "gated.txt"
        check.write_text(f"""
import os, subprocess
tip = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout
open({str(seen)!r}, "a").write(tip)
if not os.path.exists({str(flag)!r}):
    open({str(flag)!r}, "w").close()
    r = {str(racer)!r}
    open(os.path.join(r, "race.txt"), "w").write("x")
    # The racer names its own identity: the gate step gets no global
    # configuration of the queue's to take one from.
    for args in (["add", "race.txt"],
                 ["-c", "user.name=Racer", "-c", "user.email=racer@example.invalid",
                  "commit", "-q", "-m", "race"],
                 ["push", "-q", "origin", "HEAD:main"]):
        subprocess.run(["git", *args], cwd=r, check=True)
""")
        (self.seed / ".landing-queue.toml").write_text(
            f'landing_branch = "main"\n[gate]\nstep = {json.dumps([sys.executable, str(check)])}\n'
        )
        git(self.seed, "add", ".landing-queue.toml")
        git(self.seed, "commit", "--quiet", "-m", "plug-in")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(racer, "pull", "--quiet", "origin", "main")
        git(self.gate_dir, "fetch", "--quiet", "origin")
        a = self.candidate("a")
        settings = load_plugin(self.gate_dir, "origin/main").gate
        runner = GateRunner(self.gate_dir, "origin", "main", settings, None, self.root / "work",
                            lambda line: None, poll=0.05)
        result = self.land(runner.run, [a])
        self.assertEqual(result.outcome.kind, LANDED, result.outcome)
        self.assertEqual(result.lost_races, 1)
        landed = git(self.origin, "rev-parse", "main")
        gated = seen.read_text().split()
        self.assertEqual(landed, gated[-1], "the landed tip is the last tree the gate passed")
        self.assertIn("race.txt", git(self.origin, "ls-tree", "--name-only", "main"))
        self.assertIn("a.txt", git(self.origin, "ls-tree", "--name-only", "main"))
        # agents only fast-forwarded: the racer's commit is an ancestor.
        git(self.origin, "merge-base", "--is-ancestor", "main~1", "main")


if __name__ == "__main__":
    unittest.main()
