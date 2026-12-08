"""Derived paths (Q2): completed on merge, regenerated once on the batch tip.

Real repositories throughout. The project's generator is a small Python
script, kept outside the tree, that rewrites ``index.txt`` from the files
under ``tests/`` (a pure function of the tree, as a real generator is).
Files in the tree steer it, the way a candidate can break a real generator
it changes: ``BREAK_GEN`` makes it fail, ``GEN_STRAY`` makes it also write
an undeclared path, ``GEN_UNTRACKED`` makes it leave an untracked file
outside the derived paths. The check is a script that always passes.
Gates run through the real step and GateRunner; landing tests that need a
fixed verdict use them too, so nothing here is scripted.
"""

from __future__ import annotations

import json
import sys
import textwrap
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.batch import build_batch
from landing_queue.collect import Candidate
from landing_queue.gate import (
    LANDED, QUEUE_ERROR, REGEN_FAILED, REGENERATED, GateRunner, StatusWriter, StepRequest,
    Strikes, run_step,
)
from landing_queue.landing import land
from landing_queue.plugin import load_plugin

T0 = datetime(2026, 12, 8, tzinfo=timezone.utc)

GENERATOR = textwrap.dedent("""\
    import os, signal, subprocess, sys
    if os.path.exists("BREAK_GEN"):
        print("generator: cannot parse tests/broken"); sys.exit(1)
    if os.path.exists("GEN_KILL"):
        os.kill(os.getpid(), signal.SIGKILL)
    if os.path.exists("GEN_COMMIT"):
        open("README", "a").write("smuggled\\n")
        subprocess.run(["git", "commit", "-qam", "smuggle"], check=True)
    if os.path.exists("GEN_GITCONFIG"):
        subprocess.run(["git", "config", "core.planted", "yes"], check=True)
    if os.path.exists("GEN_SYMLINK"):
        os.makedirs("gen", exist_ok=True)
        os.symlink("../README", "gen/link")
    if os.path.exists("GEN_REPO"):
        os.makedirs("gen/sub", exist_ok=True)
        subprocess.run(["git", "init", "-q", "gen/sub"], check=True)
        open("gen/sub/f", "w").write("x\\n")
        subprocess.run(["git", "-C", "gen/sub", "add", "f"], check=True)
        subprocess.run(["git", "-C", "gen/sub", "commit", "-qm", "s"], check=True)
    names = sorted(os.listdir("tests")) if os.path.isdir("tests") else []
    open("index.txt", "w").write("".join(n + "\\n" for n in names))
    if os.path.exists("GEN_STRAY"):
        open("README", "a").write("touched\\n")
    if os.path.exists("GEN_UNTRACKED"):
        open("stray.log", "w").write("left behind\\n")
    print(f"generator: {len(names)} tests")
""")


class DerivedFixture(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        generator = self.root / "gen.py"
        generator.write_text(GENERATOR)
        self.runs = self.root / "checks.log"
        check = self.root / "check.py"
        check.write_text(f"open({str(self.runs)!r}, 'a').write('check\\n')\n")
        (self.seed / ".landing-queue.toml").write_text(textwrap.dedent(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(check)])}
            [derived]
            paths = ["index.txt", "gen/"]
            regenerate = {json.dumps([sys.executable, str(generator)])}
        """))
        (self.seed / "tests").mkdir()
        (self.seed / "tests" / "base_test").write_text("base\n")
        (self.seed / "index.txt").write_text("base_test\n")
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "plug-in and index")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.gate = self.scratch.clone("proj", self.root / "gate")
        self.sessions: dict[str, str] = {}

    def candidate(self, name: str, files: dict[str, str], minute: int = 0,
                  regenerate_index: bool = True) -> Candidate:
        """A branch adding ``files`` and, like a session would, its own
        regenerated index (which conflicts with any other candidate's)."""
        git(self.seed, "switch", "--quiet", "-C", name, "main")
        for path, text in files.items():
            target = self.seed / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            git(self.seed, "add", path)
        if regenerate_index:
            names = sorted(p.name for p in (self.seed / "tests").iterdir())
            (self.seed / "index.txt").write_text("".join(n + "\n" for n in names))
            git(self.seed, "add", "index.txt")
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

    def plugin(self):
        return load_plugin(self.gate, self.base())

    def build(self, candidates):
        plugin = self.plugin()
        return build_batch(self.gate, self.base(), candidates, self.sessions, "main", 4,
                           self.root / "cache", derived=plugin.derived)

    def runner(self) -> GateRunner:
        plugin = self.plugin()
        return GateRunner(self.gate, "origin", "main", plugin.gate, None,
                          self.root / "work", lambda line: None, poll=0.05,
                          derived=plugin.derived)

    def show(self, rev: str, path: str) -> str:
        git(self.gate, "fetch", "--quiet", "origin")
        return git(self.gate, "show", f"{rev}:{path}")


class MergeTest(DerivedFixture):
    def test_a_conflict_only_in_derived_paths_is_completed_with_the_tip_s_content(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        batch = self.build([a, b])
        self.assertEqual([m.branch for m in batch.merged], ["a", "b"])
        self.assertEqual(batch.left_out, ())
        # The intermediate merge keeps the first parent's (a's) index: stale
        # but coherent, until the tip is regenerated.
        self.assertEqual(self.show(batch.tip, "index.txt"), "a_test\nbase_test")
        self.assertEqual(self.show(batch.tip, "tests/b_test"), "b")

    def test_a_conflict_outside_the_derived_paths_is_still_a_conflict(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n", "shared.txt": "from a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n", "shared.txt": "from b\n"}, 1)
        batch = self.build([a, b])
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out], [("b", "conflict")])
        self.assertIn("shared.txt", batch.left_out[0].paths)

    def test_without_derived_paths_a_derived_only_conflict_bounces(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        batch = build_batch(self.gate, self.base(), [a, b], self.sessions, "main", 4,
                            self.root / "cache")
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out], [("b", "conflict")])


class StepRegenerationTest(DerivedFixture):
    def step(self, tip: str, base: str, **more):
        request = StepRequest(checkout=self.gate, tip=tip, base=base, branch="main",
                              url=str(self.origin), log=self.root / "step.log",
                              state_dir=self.root / "work", **more)
        return run_step(request, StatusWriter(self.root / "step.status"),
                        sleep=lambda s: None)

    def test_the_tip_is_regenerated_amended_and_pushed(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        base = self.base()
        batch = self.build([a, b])
        outcome = self.step(batch.tip, base)
        self.assertEqual(outcome.kind, LANDED, outcome)
        landed = git(self.origin, "rev-parse", "main")
        self.assertEqual(outcome.landed_tip, landed)
        self.assertNotEqual(landed, batch.tip, "the tip was amended")
        self.assertEqual(self.show(landed, "index.txt"), "a_test\nb_test\nbase_test")
        # The amended tip is still the last candidate's merge: same parents.
        self.assertEqual(git(self.gate, "rev-parse", f"{landed}^1", f"{landed}^2").split(),
                         git(self.gate, "rev-parse", f"{batch.tip}^1", f"{batch.tip}^2").split())
        # The check ran on the regenerated tree, once.
        self.assertEqual(self.runs.read_text().count("check"), 1)

    def test_a_regenerated_tip_regenerates_to_itself(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        outcome = self.step(self.build([a, b]).tip, self.base())
        again = self.runner().regenerate(outcome.landed_tip)
        self.assertEqual((again.kind, again.detail), (REGENERATED, "unchanged"))

    def test_an_up_to_date_tip_is_pushed_as_it_is(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        batch = self.build([a])
        outcome = self.step(batch.tip, self.base())
        self.assertEqual((outcome.kind, outcome.landed_tip), (LANDED, batch.tip))

    def test_a_generator_that_fails_lands_nothing(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n", "BREAK_GEN": "x\n"})
        base = self.base()
        outcome = self.step(self.build([a]).tip, base)
        self.assertEqual(outcome.kind, REGEN_FAILED)
        self.assertIn("generator: cannot parse tests/broken", "\n".join(outcome.lines))
        self.assertEqual(git(self.origin, "rev-parse", "main"), base)
        self.assertFalse(self.runs.exists(), "no check runs on a tree that failed to regenerate")

    def test_a_generator_writing_an_undeclared_path_lands_nothing(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n", "GEN_STRAY": "x\n"})
        base = self.base()
        outcome = self.step(self.build([a]).tip, base)
        self.assertEqual(outcome.kind, REGEN_FAILED)
        self.assertIn("README", outcome.message)
        self.assertEqual(git(self.origin, "rev-parse", "main"), base)
        self.assertEqual(git(self.gate, "status", "--porcelain"), "", "the checkout is clean again")

    def test_a_generator_leaving_an_untracked_file_lands_nothing(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n", "GEN_UNTRACKED": "x\n"})
        outcome = self.step(self.build([a]).tip, self.base())
        self.assertEqual(outcome.kind, REGEN_FAILED)
        self.assertIn("stray.log", outcome.message)
        self.assertEqual(git(self.gate, "status", "--porcelain", "--untracked-files=all"), "")

    def test_regenerating_the_landing_tip_alone(self) -> None:
        outcome = self.runner().regenerate(self.base())
        self.assertEqual((outcome.kind, outcome.detail), (REGENERATED, "unchanged"))
        self.assertEqual(git(self.origin, "rev-parse", "main"), self.base(), "nothing pushed")


class LandingTest(DerivedFixture):
    def land(self, candidates):
        runner = self.runner()
        plugin = self.plugin()
        return land(self.gate, runner.run, candidates, self.sessions, "main", 4,
                    self.root / "cache", Strikes(), derived=plugin.derived,
                    regenerate_base=runner.regenerate)

    def test_two_candidates_that_both_add_a_test_land_in_one_batch(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        result = self.land([a, b])
        self.assertEqual([x for x, _ in result.landed], ["a", "b"])
        self.assertEqual(result.landed_tip, git(self.origin, "rev-parse", "main"))
        self.assertEqual(self.show("origin/main", "index.txt"), "a_test\nb_test\nbase_test")

    def test_a_candidate_that_breaks_the_generator_is_bounced_and_the_others_land(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        bad = self.candidate("bad", {"tests/bad_test": "x\n", "BREAK_GEN": "x\n"}, 1)
        c = self.candidate("c", {"tests/c_test": "c\n"}, 2)
        result = self.land([a, bad, c])
        self.assertEqual([(x.candidate.branch, x.reason) for x in result.bounces],
                         [("bad", "regeneration-failed")])
        self.assertIn("generator: cannot parse", "\n".join(result.bounces[0].outcome.lines))
        self.assertEqual(sorted(x for x, _ in result.landed), ["a", "c"])
        self.assertEqual(self.show("origin/main", "index.txt"), "a_test\nbase_test\nc_test")

    def test_a_generator_broken_on_the_landing_tip_alerts_and_bounces_no_one(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "BREAK_GEN").write_text("x\n")
        git(self.seed, "add", "BREAK_GEN")
        git(self.seed, "commit", "--quiet", "-m", "the generator breaks on main")
        git(self.seed, "push", "--quiet", "origin", "main")
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        result = self.land([a, b])
        self.assertEqual((result.bounces, result.landed), ([], []))
        self.assertTrue(any("regenerat" in line for line in result.alerts), result.alerts)
        self.assertEqual(result.outcome.kind, QUEUE_ERROR)


class QueueTest(DerivedFixture):
    """The run loop with a derived path: a round lands two candidates that
    both changed it, and a generator a candidate broke bounces only it,
    with the generator's output in its record."""

    def setUp(self) -> None:
        super().setUp()
        from landing_queue.registry import register
        from landing_queue.store import RecordStore
        self.scratch.origin("records")
        self.records = self.scratch.clone("records", self.root / "records")
        self.store = RecordStore(self.records, branch="main")
        self.register = lambda name: register(self.store, "proj", name, session=f"host:{name}",
                                              registered_by="t", now=T0)

    def queue(self):
        from landing_queue.run import InstanceConfig, Queue
        config = InstanceConfig.from_env({
            "LANDING_REPO": "proj", "LANDING_CHECKOUT": str(self.gate),
            "LANDING_STORE": str(self.records), "LANDING_STORE_BRANCH": "main",
            "LANDING_BRANCH": "main", "LANDING_INSTANCE": "gate@test",
            "LANDING_STATE_DIR": str(self.root / "state")})
        queue = Queue(config, log=lambda line: None, poll=0.05)
        self.addCleanup(queue.stop)
        queue.start()
        return queue

    def test_a_round_lands_both_and_regenerates_the_tip(self) -> None:
        self.candidate("a", {"tests/a_test": "a\n"})
        self.candidate("b", {"tests/b_test": "b\n"})
        self.register("a")
        self.register("b")
        report = self.queue().round()
        self.assertEqual(sorted(x for x, _ in report.landed), ["a", "b"])
        self.assertEqual(self.show("origin/main", "index.txt"), "a_test\nb_test\nbase_test")

    def test_a_candidate_that_breaks_the_generator_is_bounced_with_its_output(self) -> None:
        from landing_queue.bounces import read_records
        self.candidate("a", {"tests/a_test": "a\n"})
        self.candidate("bad", {"tests/bad_test": "x\n", "BREAK_GEN": "x\n"})
        self.register("a")
        self.register("bad")
        report = self.queue().round()
        self.assertEqual([x for x, _ in report.landed], ["a"])
        records = read_records(self.store, "proj", "bad")
        self.assertEqual([r.reason for r in records], ["regeneration-failed"])
        self.assertIn("generator: cannot parse", "\n".join(records[0].output))


class HostileGeneratorTest(StepRegenerationTest):
    """The separate review's findings on the regeneration: the generator is
    candidate code, and nothing it does to the repository is trusted."""

    def test_a_generator_that_commits_cannot_land_what_it_committed(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n", "GEN_COMMIT": "x\n"})
        base = self.base()
        outcome = self.step(self.build([a]).tip, base)
        self.assertEqual(outcome.kind, REGEN_FAILED)
        self.assertIn("moved HEAD", outcome.message)
        self.assertEqual(git(self.origin, "rev-parse", "main"), base)

    def test_a_killed_generator_gives_no_verdict(self) -> None:
        from landing_queue.gate import NO_VERDICT
        a = self.candidate("a", {"tests/a_test": "a\n", "GEN_KILL": "x\n"})
        outcome = self.step(self.build([a]).tip, self.base())
        self.assertEqual((outcome.kind, outcome.detail), (NO_VERDICT, "killed"))

    def test_a_symlink_or_a_repository_in_a_derived_directory_is_refused(self) -> None:
        for trigger in ("GEN_SYMLINK", "GEN_REPO"):
            with self.subTest(trigger=trigger):
                a = self.candidate("a", {"tests/a_test": "a\n", trigger: "x\n"})
                base = self.base()
                outcome = self.step(self.build([a]).tip, base)
                self.assertEqual(outcome.kind, REGEN_FAILED, outcome)
                self.assertIn("regular file", outcome.message)
                self.assertEqual(git(self.origin, "rev-parse", "main"), base)

    def test_git_configuration_the_generator_writes_is_undone(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n", "GEN_GITCONFIG": "x\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        outcome = self.step(self.build([a, b]).tip, self.base())
        self.assertEqual(outcome.kind, LANDED, outcome)
        found = __import__("subprocess").run(["git", "config", "core.planted"], cwd=self.gate,
                                             capture_output=True, text=True)
        self.assertEqual(found.stdout.strip(), "")
        # Undone right after the generator, before anything else runs (a
        # reused certificate skips the check, whose own restore would come
        # too late for the push).
        events = [json.loads(line) for line in
                  (self.root / "step.status").read_text().splitlines()]
        kinds = [(e.get("event"), e.get("name")) for e in events]
        restored = kinds.index(("restored", None))
        self.assertLess(kinds.index(("phase", "regenerate")), restored)
        self.assertLess(restored, kinds.index(("phase", "check")))

    def test_the_amended_tip_keeps_the_tip_s_message_byte_for_byte(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        batch = self.build([a, b])
        outcome = self.step(batch.tip, self.base())

        def body(commit):
            raw = git(self.gate, "cat-file", "commit", commit)
            return raw.split("\n\n", 1)[1]

        self.assertEqual(body(outcome.landed_tip), body(batch.tip))


class RenameIntoDerivedTest(DerivedFixture):
    def test_a_rename_into_a_derived_directory_does_not_hide_a_conflict(self) -> None:
        lines = [f"line {n}\n" for n in range(30)]
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "x.nim").write_text("".join(lines))
        git(self.seed, "add", "x.nim")
        git(self.seed, "commit", "--quiet", "-m", "x")
        git(self.seed, "push", "--quiet", "origin", "main")
        start = git(self.seed, "rev-parse", "main")
        (self.seed / "x.nim").write_text("".join(lines[:15] + ["tip edit\n"] + lines[16:]))
        git(self.seed, "commit", "--quiet", "-am", "tip edit")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.seed, "switch", "--quiet", "-C", "mover", start)
        (self.seed / "gen").mkdir()
        git(self.seed, "mv", "x.nim", "gen/x.nim")
        (self.seed / "gen" / "x.nim").write_text("".join(lines[:15] + ["mover edit\n"]
                                                         + lines[16:]))
        git(self.seed, "add", "gen/x.nim")
        git(self.seed, "commit", "--quiet", "-m", "move and edit")
        git(self.seed, "push", "--quiet", "--force", "origin", "mover")
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/mover:refs/remotes/origin/mover")
        self.sessions["mover"] = "host:mover"
        mover = Candidate("mover", git(self.gate, "rev-parse", "origin/mover"), T0)
        batch = self.build([mover])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out], [("mover", "conflict")])


class ConfirmTest(DerivedFixture):
    """The runner's word on an amended tip: the step's claim is checked."""

    def amend(self, tip: str, path: str, text: str) -> str:
        tree_entries = git(self.gate, "ls-tree", f"{tip}^{{tree}}")
        blob = __import__("subprocess").run(
            ["git", "hash-object", "-w", "--stdin"], cwd=self.gate, input=text,
            capture_output=True, text=True, check=True).stdout.strip()
        lines = [line for line in tree_entries.splitlines() if not line.endswith("\t" + path)]
        lines.append(f"100644 blob {blob}\t{path}")
        tree = __import__("subprocess").run(
            ["git", "mktree"], cwd=self.gate, input="\n".join(lines) + "\n",
            capture_output=True, text=True, check=True).stdout.strip()
        parents = git(self.gate, "rev-parse", f"{tip}^@").split()
        args = ["commit-tree", tree]
        for parent in parents:
            args += ["-p", parent]
        return git(self.gate, *args, "-m", "amended")

    def test_only_a_derived_only_amendment_is_believed(self) -> None:
        from landing_queue.gate import GateOutcome
        a = self.candidate("a", {"tests/a_test": "a\n"})
        base = self.base()
        tip = self.build([a]).tip
        runner = self.runner()
        good = self.amend(tip, "index.txt", "regenerated\n")
        evil = self.amend(tip, "README", "smuggled\n")
        self.assertTrue(runner._amended(tip, good))
        self.assertFalse(runner._amended(tip, evil))
        git(self.gate, "push", "--quiet", "origin", f"{evil}:refs/heads/main")
        events = [{"event": "regenerated", "tip": evil}, {"event": "phase", "name": "push"}]
        confirmed = runner._confirm(GateOutcome(LANDED), events, str(self.origin), tip, base)
        self.assertNotEqual(confirmed.kind, LANDED, "a non-derived amendment is not believed")
        git(self.gate, "push", "--quiet", "--force", "origin", f"{good}:refs/heads/main")
        events = [{"event": "regenerated", "tip": good}, {"event": "phase", "name": "push"}]
        confirmed = runner._confirm(GateOutcome(LANDED), events, str(self.origin), tip, base)
        self.assertEqual((confirmed.kind, confirmed.landed_tip), (LANDED, good))

    def test_a_step_killed_after_pushing_the_amended_tip_counts_as_landed(self) -> None:
        from landing_queue.gate import NO_VERDICT, GateOutcome
        a = self.candidate("a", {"tests/a_test": "a\n"})
        base = self.base()
        tip = self.build([a]).tip
        good = self.amend(tip, "index.txt", "regenerated\n")
        git(self.gate, "push", "--quiet", "origin", f"{good}:refs/heads/main")
        events = [{"event": "regenerated", "tip": good}, {"event": "phase", "name": "push"}]
        confirmed = self.runner()._confirm(GateOutcome(NO_VERDICT, "killed"), events,
                                           str(self.origin), tip, base)
        self.assertEqual((confirmed.kind, confirmed.landed_tip), (LANDED, good))

    def test_regenerating_takes_no_hold(self) -> None:
        from landing_queue.hold import HoldKeeper, HoldSettings
        plugin = self.plugin()
        keeper = HoldKeeper(self.gate, "origin", "test", HoldSettings(), lambda line: None)
        runner = GateRunner(self.gate, "origin", "main", plugin.gate, keeper, self.root / "work",
                            lambda line: None, poll=0.05, derived=plugin.derived)
        runner.regenerate(self.base())
        self.assertEqual(keeper.holds_total, 0)


class LandingFailureTest(LandingTest):
    def test_a_candidate_whose_generator_writes_an_undeclared_path_is_bounced(self) -> None:
        a = self.candidate("a", {"tests/a_test": "a\n"})
        bad = self.candidate("bad", {"tests/bad_test": "x\n", "GEN_STRAY": "x\n"}, 1)
        result = self.land([a, bad])
        self.assertEqual([(x.candidate.branch, x.reason) for x in result.bounces],
                         [("bad", "regeneration-failed")])
        self.assertEqual([x for x, _ in result.landed], ["a"])

    def test_no_answer_from_the_landing_tip_bounces_no_one(self) -> None:
        # Stand-in: the landing tip's regeneration gives no verdict (a kill
        # or no admission), which no fixture tree produces on demand.
        from landing_queue.gate import NO_VERDICT, GateOutcome
        a = self.candidate("a", {"tests/a_test": "a\n"})
        bad = self.candidate("bad", {"tests/bad_test": "x\n", "BREAK_GEN": "x\n"}, 1)
        runner = self.runner()
        calls = []

        def no_answer(commit):
            calls.append(commit)
            return GateOutcome(NO_VERDICT, "admission", "no room")

        result = land(self.gate, runner.run, [a, bad], self.sessions, "main", 4,
                      self.root / "cache", Strikes(), derived=self.plugin().derived,
                      regenerate_base=no_answer)
        self.assertEqual((result.bounces, result.landed), ([], []))
        self.assertTrue(any("gave no answer" in line for line in result.alerts))

    def test_a_batch_that_landed_amended_and_was_not_recorded_is_settled(self) -> None:
        # The queue dies after the push, before the record: the batch in
        # flight names the amended tip, which the restart finds landed.
        from unittest import mock
        from landing_queue import run as run_module
        from landing_queue.registry import entry, register
        from landing_queue.run import InstanceConfig, Queue
        from landing_queue.store import RecordStore
        self.scratch.origin("records")
        records = self.scratch.clone("records", self.root / "records")
        store = RecordStore(records, branch="main")
        a = self.candidate("a", {"tests/a_test": "a\n"})
        b = self.candidate("b", {"tests/b_test": "b\n"}, 1)
        for name in ("a", "b"):
            register(store, "proj", name, session=f"host:{name}", registered_by="t", now=T0)
        env = {"LANDING_REPO": "proj", "LANDING_CHECKOUT": str(self.gate),
               "LANDING_STORE": str(records), "LANDING_STORE_BRANCH": "main",
               "LANDING_BRANCH": "main", "LANDING_INSTANCE": "gate@test",
               "LANDING_STATE_DIR": str(self.root / "state")}
        queue = Queue(InstanceConfig.from_env(env), log=lambda line: None, poll=0.05)
        queue.start()
        with mock.patch.object(run_module, "report_round", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                queue.round()
        landed = git(self.origin, "rev-parse", "main")
        self.assertEqual([batch["tip"] for batch in queue.state.in_flight], [landed])
        queue.stop()
        again = Queue(InstanceConfig.from_env(env), log=lambda line: None, poll=0.05)
        self.addCleanup(again.stop)
        again.start()
        # a's landing merge is its own, the amended tip's first parent; b's
        # is the amended tip itself.
        self.assertEqual(entry(store, "proj", "a").last_landed,
                         (a.snapshot, git(self.origin, "rev-parse", f"{landed}^1")))
        self.assertEqual(entry(store, "proj", "b").last_landed, (b.snapshot, landed))


if __name__ == "__main__":
    unittest.main()
