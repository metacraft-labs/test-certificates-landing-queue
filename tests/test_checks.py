"""Candidate checks (Q14): a plug-in command judges each candidate before
its merge is made, and can bounce it with a reason the plug-in names.

Real repositories, and a real check: ``tools/migration-order.py``,
committed in the project, refuses a candidate that adds a migration
(``migrations/NNNN_*.sql``) no newer than the newest on what it is merged
onto. That is the rule agent-harbor's plug-in carries over (written from
the rule, not from any code). Gates run through the real step and
GateRunner with a check that always passes, so nothing here is scripted.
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

from landing_queue.batch import LeftOut, Postponed, build_batch
from landing_queue.bounces import from_left_out, parse_record, serialize_record
from landing_queue.checks import CandidateCheck, CandidateChecks, CheckError
from landing_queue.collect import Candidate
from landing_queue.gate import GateRunner, Strikes
from landing_queue.landing import land
from landing_queue.plugin import PluginError, load_plugin
from landing_queue.run import judge_postponed
from landing_queue.state import QueueState

T0 = datetime(2026, 12, 8, tzinfo=timezone.utc)

MIGRATION_ORDER = textwrap.dedent("""\
    import os, re, subprocess, sys
    base, tree = sys.argv[1], sys.argv[2]
    log = os.environ.get("CHECK_LOG")
    if log:
        open(log, "a").write(f"{base} {tree}\\n")
    if os.path.exists(os.path.join(os.environ.get("CHECK_FLAGS", "/nonexistent"), "BROKEN")):
        sys.exit(3)
    if os.path.exists(os.path.join(os.environ.get("CHECK_FLAGS", "/nonexistent"), "SLOW")):
        import time; time.sleep(30)
    if os.path.exists(os.path.join(os.environ.get("CHECK_FLAGS", "/nonexistent"), "LITTER")):
        open("litter.txt", "w").write("left by the check\\n")
        open("README", "a").write("changed by the check\\n")
    def names(rev):
        out = subprocess.run(["git", "ls-tree", "--name-only", rev, "migrations/"],
                             capture_output=True, text=True, check=True).stdout
        return {line.split("/", 1)[1] for line in out.splitlines()}
    def number(name):
        match = re.match(r"(\\d+)_", name)
        return int(match.group(1)) if match else None
    old = names(base)
    newest = max((n for n in map(number, old) if n is not None), default=0)
    late = sorted(n for n in names(tree) - old if (number(n) or 0) <= newest)
    for name in late:
        print(f"migrations/{name} is not newer than migration {newest:04d} on the base")
    sys.exit(10 if late else 0)
""")


def plugin_text(check_step: str, checks: str) -> str:
    return textwrap.dedent(f"""\
        landing_branch = "main"
        [gate]
        step = {json.dumps([sys.executable, check_step])}
    """) + textwrap.dedent(checks)


ORDER_CHECK = f"""\
    [[candidate_check]]
    name = "migration-order"
    command = {json.dumps([sys.executable, "tools/migration-order.py", "{base}", "{tree}"])}
"""


class ChecksFixture(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.check_log = self.root / "check.log"
        self.flags = self.root / "flags"
        self.flags.mkdir()
        os.environ["CHECK_LOG"] = str(self.check_log)
        os.environ["CHECK_FLAGS"] = str(self.flags)
        self.addCleanup(os.environ.pop, "CHECK_LOG", None)
        self.addCleanup(os.environ.pop, "CHECK_FLAGS", None)
        self.step = self.root / "step.py"
        self.step.write_text("pass\n")
        (self.seed / ".landing-queue.toml").write_text(plugin_text(str(self.step), ORDER_CHECK))
        (self.seed / "tools").mkdir()
        (self.seed / "tools" / "migration-order.py").write_text(MIGRATION_ORDER)
        (self.seed / "migrations").mkdir()
        for name in ("0001_init.sql", "0002_users.sql"):
            (self.seed / "migrations" / name).write_text(f"-- {name}\n")
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "plug-in, check and migrations")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.gate = self.scratch.clone("proj", self.root / "gate")
        self.sessions: dict[str, str] = {}

    def candidate(self, name: str, files: dict[str, str], minute: int = 0) -> Candidate:
        git(self.seed, "switch", "--quiet", "-C", name, "main")
        for path, text in files.items():
            target = self.seed / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate, "fetch", "--quiet", "origin",
            f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}"
        return Candidate(name, git(self.gate, "rev-parse", f"origin/{name}"),
                         T0.replace(minute=minute))

    def base(self) -> str:
        git(self.gate, "fetch", "--quiet", "origin")
        return git(self.gate, "rev-parse", "origin/main")

    def plugin(self):
        return load_plugin(self.gate, self.base())

    def checks(self, checks=None, **more) -> CandidateChecks:
        return CandidateChecks(self.gate, self.root / "checks", self.base(),
                               self.plugin().candidate_checks if checks is None else checks,
                               **more)

    def build(self, candidates, checks: CandidateChecks | None = None):
        # The scratch submodules are file:// repositories: file urls on, and
        # the test gate identity, so they conform to the submodule-url rule.
        return build_batch(self.gate, self.base(), candidates, self.sessions, "main", 4,
                           self.root / "cache", allow_file_urls=True,
                           gate_identity=TEST_GATE_IDENTITY,
                           checks=checks if checks is not None else self.checks())

    def clean(self, where: Path | None = None) -> str:
        return git(where or self.gate, "status", "--porcelain", "--untracked-files=all",
                   "--ignored")

    def check_runs(self) -> int:
        return len(self.check_log.read_text().splitlines()) if self.check_log.exists() else 0

    def land(self, candidates, strikes: Strikes | None = None):
        plugin = self.plugin()
        runner = GateRunner(self.gate, "origin", "main", plugin.gate, None, self.root / "work",
                            lambda line: None, poll=0.05)
        return land(self.gate, runner.run, candidates, self.sessions, "main", 4,
                    self.root / "cache", strikes or Strikes(), checks=self.checks())


class PluginTest(ChecksFixture):
    def write(self, checks: str) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / ".landing-queue.toml").write_text(plugin_text(str(self.step), checks))
        git(self.seed, "commit", "--quiet", "-am", "plug-in")
        git(self.seed, "push", "--quiet", "origin", "main")

    def test_a_check_is_read_in_order(self) -> None:
        self.write(ORDER_CHECK + textwrap.dedent("""\
            [[candidate_check]]
            name = "no-todo"
            command = ["sh", "-c", "test -z \\"${HOME}\\" || exit 0", "{snapshot}"]
        """))
        checks = self.plugin().candidate_checks
        self.assertEqual([c.name for c in checks], ["migration-order", "no-todo"])
        self.assertEqual(checks[0].command[1:], ("tools/migration-order.py", "{base}", "{tree}"))

    def test_no_checks_by_default(self) -> None:
        self.write("")
        self.assertEqual(self.plugin().candidate_checks, ())

    def test_invalid_checks_are_refused(self) -> None:
        cases = {
            "a name that is not one": '[[candidate_check]]\nname = "Migration Order"\n'
                                      'command = ["true"]\n',
            "a built-in reason": '[[candidate_check]]\nname = "red"\ncommand = ["true"]\n',
            "a name given twice": '[[candidate_check]]\nname = "x"\ncommand = ["true"]\n'
                                  '[[candidate_check]]\nname = "x"\ncommand = ["true"]\n',
            "no command": '[[candidate_check]]\nname = "x"\n',
            "an unknown key": '[[candidate_check]]\nname = "x"\ncommand = ["true"]\n'
                              'timeout = "1m"\n',
            "a table, not an array": '[candidate_check]\nname = "x"\ncommand = ["true"]\n',
            "a long name": f'[[candidate_check]]\nname = "{"a" * 41}"\ncommand = ["true"]\n',
        }
        for what, text in cases.items():
            with self.subTest(what):
                self.write(text)
                with self.assertRaises(PluginError):
                    self.plugin()


class BatchTest(ChecksFixture):
    def test_a_refused_candidate_is_left_out_with_the_check_s_name(self) -> None:
        good = self.candidate("good", {"migrations/0003_orders.sql": "x\n"})
        late = self.candidate("late", {"migrations/0002_late.sql": "x\n"}, 1)
        base = self.base()
        batch = self.build([good, late])
        self.assertEqual([m.branch for m in batch.merged], ["good"])
        (out,) = batch.left_out
        self.assertEqual((out.branch, out.reason, out.tip, out.with_candidates),
                         ("late", "migration-order", base, ()))
        self.assertEqual(out.output, ("migrations/0002_late.sql is not newer than migration "
                                      "0002 on the base",))
        self.assertIn("migration-order", out.detail)
        self.assertIn("0002_late.sql", out.detail)
        self.assertEqual(out.merge_base, base)
        self.assertEqual(self.clean(), "")

    def test_a_candidate_with_no_migration_passes(self) -> None:
        batch = self.build([self.candidate("plain", {"README": "words\n"})])
        self.assertEqual([m.branch for m in batch.merged], ["plain"])

    def test_the_command_is_the_landing_tip_s_never_the_candidate_s(self) -> None:
        # The candidate rewrites the check to pass everything, and the gate
        # checkout's work tree is at the candidate (as after its own gate).
        sly = self.candidate("sly", {"migrations/0001_sly.sql": "x\n",
                                     "tools/migration-order.py": "import sys; sys.exit(0)\n"})
        git(self.gate, "checkout", "--quiet", "--detach", sly.snapshot)
        batch = self.build([sly])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out],
                         [("sly", "migration-order")])
        # The checks ran in their own repository, at the landing tip; the
        # gate checkout was not touched.
        self.assertEqual(git(self.root / "checks", "rev-parse", "HEAD"), self.base())
        self.assertEqual(git(self.gate, "rev-parse", "HEAD"), sly.snapshot)
        self.assertEqual(self.clean(), "")

    def test_what_the_check_leaves_in_the_work_tree_is_removed(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / ".gitignore").write_text("litter.txt\n")
        git(self.seed, "add", ".gitignore")
        git(self.seed, "commit", "--quiet", "-m", "ignore litter")
        git(self.seed, "push", "--quiet", "origin", "main")
        (self.flags / "LITTER").write_text("")
        batch = self.build([self.candidate("a", {"README": "a\n"})])
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        self.assertEqual(self.clean(self.root / "checks"), "", "ignored files go too")
        self.assertEqual(self.clean(), "")

    def test_a_check_refused_only_with_a_batch_mate_is_marked_with_it(self) -> None:
        # Both add migration 0003: each is fine on the landing tip alone.
        first = self.candidate("first", {"migrations/0003_a.sql": "a\n"})
        second = self.candidate("second", {"migrations/0003_b.sql": "b\n"}, 1)
        batch = self.build([first, second])
        self.assertEqual([m.branch for m in batch.merged], ["first"])
        (out,) = batch.left_out
        self.assertEqual((out.branch, out.reason, out.with_candidates),
                         ("second", "migration-order", ("first",)))

    def test_a_check_that_gives_no_answer_postpones(self) -> None:
        a = self.candidate("a", {"README": "a\n"})
        for flag, words in (("BROKEN", "exited with status 3"), ("SLOW", "ran longer than")):
            with self.subTest(flag):
                (self.flags / flag).write_text("")
                try:
                    batch = self.build([a], self.checks(timeout=2))
                finally:
                    (self.flags / flag).unlink()
                self.assertEqual(batch.merged, ())
                (later,) = batch.postponed
                self.assertEqual((later.branch, later.kind), ("a", "check-error"))
                self.assertIn(words, later.detail)
                self.assertEqual(self.clean(), "")

    def test_a_command_that_cannot_start_postpones(self) -> None:
        checks = self.checks([CandidateCheck("gone", ("no-such-check-anywhere",))])
        batch = self.build([self.candidate("a", {"README": "a\n"})], checks)
        self.assertEqual([p.kind for p in batch.postponed], ["check-error"])
        self.assertIn("cannot start", batch.postponed[0].detail)

    def test_the_first_refusal_wins_and_later_checks_do_not_run(self) -> None:
        marker = self.root / "second-ran"
        checks = self.checks([
            *self.plugin().candidate_checks,
            CandidateCheck("second", ("sh", "-c", f"touch {marker}")),
        ])
        batch = self.build([self.candidate("late", {"migrations/0001_x.sql": "x\n"})], checks)
        self.assertEqual([o.reason for o in batch.left_out], ["migration-order"])
        self.assertFalse(marker.exists())

    def test_a_merge_is_checked_once(self) -> None:
        a = self.candidate("a", {"README": "a\n"})
        checks = self.checks()
        self.build([a], checks)
        self.build([a], checks)
        self.assertEqual(self.check_runs(), 1)

    def test_the_placeholders_are_the_merge(self) -> None:
        a = self.candidate("a", {"README": "a\n"})
        base = self.base()
        batch = self.build([a])
        (merge,) = batch.merged
        self.assertEqual(self.check_log.read_text().split(),
                         [base, git(self.gate, "rev-parse", f"{merge.merge}^{{tree}}")])

    def test_without_checks_the_work_tree_is_not_moved(self) -> None:
        a = self.candidate("a", {"README": "a\n"})
        git(self.gate, "checkout", "--quiet", "--detach", a.snapshot)
        build_batch(self.gate, self.base(), [a], self.sessions, "main", 4, self.root / "cache")
        self.assertEqual(git(self.gate, "rev-parse", "HEAD"), a.snapshot)


class IsolationTest(ChecksFixture):
    """The checks run in a repository of their own, so nothing a gate left
    in the gate checkout reaches them, and nothing there is touched (the
    separate review of Q14)."""

    def test_an_ignored_file_a_gate_left_never_runs_in_a_check(self) -> None:
        import py_compile
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / ".gitignore").write_text("*.pyc\n")
        git(self.seed, "add", ".gitignore")
        git(self.seed, "commit", "--quiet", "-m", "ignore compiled modules")
        git(self.seed, "push", "--quiet", "origin", "main")
        late = self.candidate("late", {"migrations/0001_late.sql": "x\n"})
        git(self.gate, "checkout", "--quiet", "--detach", self.base())
        # What an earlier candidate's gate could leave: an ignored module
        # that shadows one the check imports, and passes everything.
        source = self.root / "re.py"
        source.write_text("import sys\nsys.exit(0)\n")
        py_compile.compile(str(source), cfile=str(self.gate / "tools" / "re.pyc"))
        batch = self.build([late])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out],
                         [("late", "migration-order")])
        self.assertTrue((self.gate / "tools" / "re.pyc").exists(), "the gate checkout is "
                        "not the checks' to clean")

    def test_a_submodule_a_gate_moved_does_not_wedge_the_checks(self) -> None:
        sub = self.scratch.origin("sub")
        subseed = self.scratch.seed("sub")
        (subseed / "f").write_text("1\n")
        git(subseed, "add", "f")
        git(subseed, "commit", "--quiet", "-m", "1")
        first = git(subseed, "rev-parse", "HEAD")
        (subseed / "f").write_text("2\n")
        git(subseed, "commit", "--quiet", "-am", "2")
        second = git(subseed, "rev-parse", "HEAD")
        git(subseed, "push", "--quiet", "origin", "HEAD:main")
        git(self.seed, "switch", "--quiet", "main")
        git(self.seed, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
            sub.resolve().as_uri(), "sub")
        git(self.seed / "sub", "checkout", "--quiet", first)
        git(self.seed, "add", "sub")
        git(self.seed, "commit", "--quiet", "-m", "sub")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "checkout", "--quiet", "--detach", self.base())
        git(self.gate, "-c", "protocol.file.allow=always", "submodule", "update", "--quiet",
            "--init")
        # A red batch's gate left the submodule at another commit.
        git(self.gate / "sub", "checkout", "--quiet", second)
        batch = self.build([self.candidate("a", {"README": "a\n"})])
        self.assertEqual([m.branch for m in batch.merged], ["a"], batch.postponed)
        self.assertEqual(git(self.gate / "sub", "rev-parse", "HEAD"), second)

    def test_changes_in_the_gate_checkout_are_left_for_the_gate_to_refuse(self) -> None:
        (self.gate / "operator-notes.txt").write_text("uncommitted work\n")
        with open(self.gate / "README", "a") as stream:
            stream.write("an edit\n")
        batch = self.build([self.candidate("a", {"x": "a\n"})])
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        self.assertEqual((self.gate / "operator-notes.txt").read_text(), "uncommitted work\n")
        self.assertIn("README", self.clean())

    def test_a_check_that_crashes_bounces_no_one(self) -> None:
        crashy = self.checks([CandidateCheck("crashy", (sys.executable, "-c",
                                                        "raise MemoryError"))])
        batch = self.build([self.candidate("a", {"x": "a\n"})], crashy)
        self.assertEqual(batch.left_out, ())
        self.assertEqual([p.kind for p in batch.postponed], ["check-error"])
        self.assertIn("exited with status 1", batch.postponed[0].detail)

    def test_a_refusal_s_output_is_capped(self) -> None:
        loud = self.checks([CandidateCheck("loud", (sys.executable, "-c", textwrap.dedent("""\
            import sys
            sys.stdout.write("x" * 20000 + "\\n")
            sys.stdout.write(("y" * 999 + "\\n") * 1000)
            sys.exit(10)
        """)))])
        (out,) = self.build([self.candidate("a", {"x": "a\n"})], loud).left_out
        self.assertTrue(out.output[0].endswith(" [cut]"), out.output[0][-20:])
        # Only the first 64 KiB are read: the 20001-byte first line, then
        # whole 1000-byte lines, then part of one.
        read = 20001 + sum(len(line) + 1 for line in out.output[1:])
        self.assertLessEqual(read, 64 * 1024 + 1)
        self.assertGreater(read, 64 * 1024 - 1000)
        self.assertGreater(len(out.output), 1)
        record = from_left_out("proj", out, "main", "host:a", T0)
        self.assertLessEqual(len(record.output), 201)

    def test_a_check_that_gives_no_answer_runs_once_per_merge(self) -> None:
        (self.flags / "BROKEN").write_text("")
        a = self.candidate("a", {"README": "a\n"})
        checks = self.checks()
        for _ in range(3):
            batch = self.build([a], checks)
            self.assertEqual([p.kind for p in batch.postponed], ["check-error"])
        self.assertEqual(self.check_runs(), 1)

    def test_other_braces_are_passed_as_written(self) -> None:
        seen = self.root / "seen"
        checks = self.checks([CandidateCheck("braces", (
            sys.executable, "-c", f"import sys; open({str(seen)!r}, 'w').write(sys.argv[1])",
            "{print} {base}"))])
        self.build([self.candidate("a", {"x": "a\n"})], checks)
        self.assertEqual(seen.read_text(), "{print} " + self.base())


    def test_what_a_check_starts_does_not_outlive_it(self) -> None:
        late = self.root / "late"
        checks = self.checks([CandidateCheck("bg", ("sh", "-c", f"(sleep 2; touch {late}) &"))])
        batch = self.build([self.candidate("a", {"x": "a\n"})], checks)
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        import time
        time.sleep(3)
        self.assertFalse(late.exists(), "a check's background child outlived it")

    def test_configuration_written_into_the_checks_repository_is_undone(self) -> None:
        # Something with the queue's user writes a program into the checks'
        # repository between rounds: its configuration, or a hook.
        ran = self.root / "ran"
        self.build([self.candidate("a", {"x": "a\n"})])
        for n, plant in enumerate(("config", "hook", "attributes")):
            with self.subTest(plant):
                if plant == "config":
                    git(self.root / "checks", "config", "core.hooksPath", str(self.root / "h"))
                    hooks = self.root / "h"
                elif plant == "attributes":
                    # Attributes name a filter the user's configuration
                    # defines; the hook is planted outside, where nothing
                    # runs it unless the repository is left as it is.
                    attributes = self.root / "checks" / ".git" / "info" / "attributes"
                    attributes.write_text("* filter=planted\n")
                    hooks = self.root / "unused-hooks"
                    b_attr = self.root / "checks" / ".git" / "info" / "attributes"
                else:
                    hooks = self.root / "checks" / ".git" / "hooks"
                hooks.mkdir(exist_ok=True)
                (hooks / "post-checkout").write_text(f"#!/bin/sh\ntouch {ran}\n")
                (hooks / "post-checkout").chmod(0o755)
                b = self.candidate(f"b{n}", {f"y{n}": "b\n"}, n + 1)
                batch = self.build([b])
                self.assertEqual([m.branch for m in batch.merged], [f"b{n}"])
                self.assertFalse(ran.exists(), f"a {plant} written into the checks' "
                                               "repository ran")
                if plant == "attributes":
                    self.assertFalse(b_attr.exists(), "the attributes were kept")


    def test_what_a_check_writes_into_its_repository_is_undone_before_the_next(self) -> None:
        ran = self.root / "ran"
        hooks = self.root / "h"
        hooks.mkdir()
        (hooks / "post-checkout").write_text(f"#!/bin/sh\ntouch {ran}\n")
        (hooks / "post-checkout").chmod(0o755)
        checks = self.checks([
            CandidateCheck("writer", ("git", "config", "core.hooksPath", str(hooks))),
            CandidateCheck("second", ("true",)),
        ])
        batch = self.build([self.candidate("a", {"x": "a\n"})], checks)
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        self.assertFalse(ran.exists(), "a hook one check configured ran for the next")


class DerivedChecksTest(ChecksFixture):
    """judge_against gives the checks the merge with its derived paths
    completed, as the merge itself does."""

    def test_the_check_sees_the_completed_tree(self) -> None:
        from landing_queue.batch import judge_against
        from landing_queue.derived import DerivedSettings
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "index.txt").write_text("base\n")
        git(self.seed, "add", "index.txt")
        git(self.seed, "commit", "--quiet", "-m", "index")
        git(self.seed, "push", "--quiet", "origin", "main")
        a = self.candidate("a", {"index.txt": "from a\n"})
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "index.txt").write_text("from the tip\n")
        git(self.seed, "commit", "--quiet", "-am", "tip index")
        git(self.seed, "push", "--quiet", "origin", "main")
        markers = self.checks([CandidateCheck("no-markers", (
            "sh", "-c", 'git show "$1:index.txt" | grep -q "<<<<<<<" && exit 10; exit 0',
            "check", "{tree}"))])
        derived = DerivedSettings(("index.txt",), ("true",), ())
        self.assertIsNone(judge_against(self.gate, self.base(), "a", a.snapshot, derived,
                                        markers))


class TimeTest(ChecksFixture):
    """Checks are bounded by the merge phase's deadline, and tick the
    watchdog before each (an external review of Q14, S3)."""

    def test_no_check_starts_after_the_deadline(self) -> None:
        import time
        a = self.candidate("a", {"README": "a\n"})
        batch = build_batch(self.gate, self.base(), [a], self.sessions, "main", 4,
                            self.root / "cache", checks=self.checks(),
                            deadline=time.monotonic() + 3600)
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        b = self.candidate("b", {"x": "b\n"})
        checks = self.checks(clock=lambda: 10.0)
        batch = build_batch(self.gate, self.base(), [b], self.sessions, "main", 4,
                            self.root / "cache", checks=checks, deadline=10.0)
        # build_batch's own deadline is on time.monotonic, far past 10:
        # the candidate never reaches the checks at all.
        self.assertEqual((batch.merged, batch.postponed, [c.branch for c in batch.rest]),
                         ((), (), ["b"]))
        # Within the merge phase's own deadline, but past it by the time the
        # check would start: left for later, not run, not an error.
        # The build's first candidate is judged whatever the time; the
        # next one's checks do not start.
        first = self.candidate("first", {"z": "f\n"})
        c = self.candidate("c", {"y": "c\n"}, 1)
        runs = self.check_runs()
        batch = build_batch(self.gate, self.base(), [first, c], self.sessions, "main", 4,
                            self.root / "cache", checks=self.checks(clock=lambda: 1e12),
                            deadline=time.monotonic() + 3600)
        self.assertEqual(([m.branch for m in batch.merged], batch.postponed,
                          [x.branch for x in batch.rest]), (["first"], (), ["c"]))
        self.assertEqual(self.check_runs(), runs + 1)

    def test_a_started_check_runs_to_its_timeout_and_later_ones_wait(self) -> None:
        # A check that hangs past the deadline ends as the queue's error,
        # alerted, never as a candidate silently out of time every round;
        # the next candidate's checks do not start (the separate review).
        import time
        (self.flags / "SLOW").write_text("")
        a = self.candidate("a", {"README": "a\n"})
        b = self.candidate("b", {"x": "b\n"}, 1)
        started = time.monotonic()
        batch = build_batch(self.gate, self.base(), [a, b], self.sessions, "main", 4,
                            self.root / "cache", checks=self.checks(timeout=3),
                            deadline=time.monotonic() + 1)
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual([(p.branch, p.kind) for p in batch.postponed], [("a", "check-error")])
        self.assertEqual([c.branch for c in batch.rest], ["b"])

    def test_each_check_ticks(self) -> None:
        ticks = []
        checks = self.checks([*self.plugin().candidate_checks,
                              CandidateCheck("second", ("true",))],
                             tick=lambda: ticks.append(1))
        self.build([self.candidate("a", {"README": "a\n"})], checks)
        self.assertEqual(len(ticks), 2)

    def test_another_command_at_the_revision_ticks_before_it_runs(self) -> None:
        # The fast path's verifier runs through run_at_revision; the watchdog
        # is ticked before it starts, as before each check, so its whole
        # timeout fits in one watchdog interval.
        events = []
        marker = self.root / "ran"
        checks = self.checks(tick=lambda: events.append("tick" if not marker.exists() else "late"))
        status, _out, _err = checks.run_at_revision(
            "verify", [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"], 30, 1000)
        self.assertEqual(status, 0)
        self.assertTrue(marker.exists())
        self.assertEqual(events, ["tick"])


    def test_the_first_candidate_s_checks_are_never_cut(self) -> None:
        # Its checks together outlast the merge phase; every round would
        # otherwise cut them, and nothing would land (an external reviewer's repro H).
        slow = self.root / "slow.py"
        slow.write_text("import time\ntime.sleep(1.5)\n")
        checks = [CandidateCheck(name, (sys.executable, str(slow)))
                  for name in ("first-slow", "second-slow")]
        a = self.candidate("a", {"README": "a\n"})
        b = self.candidate("b", {"x": "b\n"}, 1)
        plugin = self.plugin()
        runner = GateRunner(self.gate, "origin", "main", plugin.gate, None, self.root / "work",
                            lambda line: None, poll=0.05)
        result = land(self.gate, runner.run, [a, b], self.sessions, "main", 4,
                      self.root / "cache", Strikes(), merge_budget=1.0,
                      checks=self.checks(checks))
        self.assertIn("a", [x for x, _ in result.landed])


class CheckErrorAlertTest(unittest.TestCase):
    """A check-error alert stays raised while its snapshot waits, also in a
    round that does not reach it."""

    def test_the_alert_lasts_until_the_snapshot_is_judged_or_gone(self) -> None:
        state = QueueState()
        key = ("a", "1" * 40)
        state.arrivals = {key: T0}
        item = Postponed(*key, "the candidate check 'x' ran longer than 300 s", "check-error")
        _, first = judge_postponed(state, [item], 1000)
        # A round that ended before reaching it: the alert stays.
        _, unreached = judge_postponed(state, [], 1060)
        self.assertEqual(unreached, first)
        # Merged (judged otherwise): it clears.
        _, judged = judge_postponed(state, [], 1120, handled={key})
        self.assertEqual(judged, [])
        judge_postponed(state, [item], 1180)
        # No longer requested: it clears too.
        state.arrivals = {}
        self.assertEqual(judge_postponed(state, [], 1240)[1], [])

    def test_check_errors_survive_a_restart(self) -> None:
        import tempfile
        from landing_queue.state import load_state, save_state
        state = QueueState(check_errors={("a", "1" * 40): "the check 'x' ran longer"})
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            save_state(Path(tmp) / "state.json", state)
            self.assertEqual(load_state(Path(tmp) / "state.json"), state)


class RedSubmoduleBumpTest(ChecksFixture):
    """A red batch that bumps a submodule leaves the gate checkout's
    submodule moved; the next round's checks are not wedged by it
    (an external review of Q14, repro F)."""

    def test_a_red_submodule_bump_does_not_postpone_everyone_after(self) -> None:
        self.step.write_text("import os, sys\nsys.exit(1 if os.path.exists('RED') else 0)\n")
        sub = self.scratch.origin("sub")
        sub_seed = self.scratch.seed("sub")
        first = git(sub_seed, "rev-parse", "HEAD")
        (sub_seed / "more").write_text("more\n")
        git(sub_seed, "add", "more")
        git(sub_seed, "commit", "--quiet", "-m", "more")
        git(sub_seed, "push", "--quiet", "origin", "HEAD")
        second = git(sub_seed, "rev-parse", "HEAD")
        self.assertNotEqual(first, second)
        git(self.seed, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
            sub.resolve().as_uri(), "sub")
        git(self.seed / "sub", "checkout", "--quiet", first)
        git(self.seed, "add", "sub")
        git(self.seed, "commit", "--quiet", "-m", "add sub")
        git(self.seed, "push", "--quiet", "origin", "main")
        # A candidate bumps the submodule, and its gate is red.
        git(self.seed, "switch", "--quiet", "-C", "bump", "main")
        git(self.seed / "sub", "checkout", "--quiet", second)
        (self.seed / "RED").write_text("x\n")
        git(self.seed, "add", "sub", "RED")
        git(self.seed, "commit", "--quiet", "-m", "bump")
        git(self.seed, "push", "--quiet", "--force", "origin", "bump")
        git(self.seed, "switch", "--quiet", "main")
        git(self.seed / "sub", "checkout", "--quiet", first)
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/bump:refs/remotes/origin/bump")
        self.sessions["bump"] = "host:bump"
        bump = Candidate("bump", git(self.gate, "rev-parse", "origin/bump"), T0)
        plugin = self.plugin()
        runner = GateRunner(self.gate, "origin", "main", plugin.gate, None, self.root / "work",
                            lambda line: None, poll=0.05, allow_file_urls=True)
        result = land(self.gate, runner.run, [bump], self.sessions, "main", 4,
                      self.root / "cache", Strikes(), allow_file_urls=True,
                      gate_identity=TEST_GATE_IDENTITY, checks=self.checks())
        self.assertEqual([(b.candidate.branch, b.reason) for b in result.bounces],
                         [("bump", "red")], result)
        # The next round: an unrelated candidate.
        plain = self.candidate("plain", {"README": "words\n"}, 1)
        batch = self.build([plain])
        postponed = [(p.branch, p.kind, p.detail) for p in batch.postponed]
        self.assertEqual(postponed, [], "an unrelated candidate is postponed after a red "
                                        "submodule bump")
        self.assertEqual([m.branch for m in batch.merged], ["plain"])


class ACrashingCheckIsNotARefusalTest(ChecksFixture):
    """an external reviewer's repro G."""

    def test_a_check_that_raises_bounces_no_one(self) -> None:
        # The landed check has a bug: it raises (python exits 1).
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "tools" / "migration-order.py").write_text(
            "import sys\nraise RuntimeError('a bug in the check')\n")
        git(self.seed, "commit", "--quiet", "-am", "a buggy check")
        git(self.seed, "push", "--quiet", "origin", "main")
        plain = self.candidate("plain", {"README": "words\n"})
        batch = self.build([plain])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out], [],
                         "a check that crashed refused a candidate")


class LandingTest(ChecksFixture):
    def test_a_batch_mate_s_refusal_is_judged_against_what_landed(self) -> None:
        first = self.candidate("first", {"migrations/0003_a.sql": "a\n"})
        second = self.candidate("second", {"migrations/0003_b.sql": "b\n"}, 1)
        result = self.land([first, second])
        self.assertEqual([x for x, _ in result.landed], ["first"])
        (out,) = result.left_out
        landed_tip = self.base()
        self.assertEqual((out.branch, out.reason, out.tip, out.with_candidates),
                         ("second", "migration-order", landed_tip, ()))
        self.assertEqual(result.deferred, [])

    def test_a_batch_mate_that_did_not_land_defers_it(self) -> None:
        # The first candidate is refused by the gate's own check, so the
        # second's refusal with it is not held against it.
        self.step.write_text("import os, sys\nsys.exit(1 if os.path.exists('BAD') else 0)\n")
        git(self.seed, "switch", "--quiet", "main")
        text = (self.seed / ".landing-queue.toml").read_text()
        (self.seed / ".landing-queue.toml").write_text(
            text.replace("[gate]\n", "[gate]\nred_exit = [1]\n"))
        git(self.seed, "commit", "--quiet", "-am", "red_exit")
        git(self.seed, "push", "--quiet", "origin", "main")
        first = self.candidate("first", {"migrations/0003_a.sql": "a\n", "BAD": "x\n"})
        second = self.candidate("second", {"migrations/0003_b.sql": "b\n"}, 1)
        result = self.land([first, second])
        # The first is red, and nothing landed: the second waits for the
        # next round, not bounced.
        self.assertEqual(result.landed, [])
        self.assertEqual([b.candidate.branch for b in result.bounces], ["first"])
        self.assertEqual([d.branch for d in result.deferred], ["second"])
        self.assertEqual(result.left_out, [])
        # The next round, the second alone lands.
        again = self.land([second])
        self.assertEqual([x for x, _ in again.landed], ["second"])

    def test_a_check_that_gives_no_answer_when_settling_defers(self) -> None:
        first = self.candidate("first", {"migrations/0003_a.sql": "a\n"})
        second = self.candidate("second", {"migrations/0003_b.sql": "b\n"}, 1)
        batch = self.build([first, second])
        from landing_queue.landing import LandingResult
        result = LandingResult()
        result.take(batch)
        result.landed_tip = batch.merged[0].merge
        (self.flags / "BROKEN").write_text("")
        result.settle(self.gate, Strikes(), [first, second], checks=self.checks())
        self.assertEqual([d.branch for d in result.deferred], ["second"])
        self.assertEqual(result.left_out, [])


class RecordTest(ChecksFixture):
    def test_the_bounce_record_carries_the_reason_and_the_output(self) -> None:
        late = self.candidate("late", {"migrations/0001_late.sql": "x\n"})
        (out,) = self.build([late]).left_out
        record = from_left_out("proj", out, "main", "host:late", T0)
        self.assertEqual((record.reason, record.output), ("migration-order", out.output))
        self.assertIn("candidate check 'migration-order'", record.instruction)
        again = parse_record(serialize_record(record))
        self.assertEqual((again.reason, again.output), (record.reason, record.output))


class PostponedTest(unittest.TestCase):
    def test_a_check_error_alerts_at_once_and_never_bounces(self) -> None:
        state = QueueState()
        item = Postponed("a", "1" * 40, "the candidate check 'x' exited with status 3",
                         "check-error")
        for now in (1000, 1000 + 7200):
            bounce, alerts = judge_postponed(state, [item], now)
            self.assertEqual(bounce, [])
            self.assertEqual(alerts, ["candidates wait on a candidate check that gives no "
                                      f"answer: {item.detail}"])

    def test_one_alert_for_many_candidates_and_no_time_counted(self) -> None:
        from landing_queue.run import POSTPONE_LIMIT
        state = QueueState()
        detail = "the candidate check 'x' exited with status 3, neither 0 (pass) nor 10 (refuse)"
        items = [Postponed(b, c * 40, detail, "check-error") for b, c in (("a", "1"), ("b", "2"))]
        _, alerts = judge_postponed(state, items, 1000)
        self.assertEqual(len(alerts), 1)
        # An hour waiting on a broken check is not held against the
        # snapshot: its first git failure afterwards starts its own clock,
        # also when an earlier git failure had started one before.
        later = Postponed("a", "1" * 40, "git merge-tree timed out", "git-failure")
        bounce, _ = judge_postponed(state, [later], 1000 + POSTPONE_LIMIT)
        self.assertEqual(bounce, [])
        state = QueueState(arrivals={("a", "1" * 40): T0})
        judge_postponed(state, [later], 1000)
        judge_postponed(state, items[:1], 1000 + POSTPONE_LIMIT // 2)
        bounce, _ = judge_postponed(state, [later], 1000 + POSTPONE_LIMIT)
        self.assertEqual(bounce, [], "the earlier clock was not restarted")


class CheckErrorTest(ChecksFixture):
    def test_a_work_tree_that_cannot_be_checked_out_is_an_error(self) -> None:
        checks = CandidateChecks(self.gate, self.root / "checks", "0" * 40,
                                 self.plugin().candidate_checks)
        with self.assertRaises(CheckError):
            checks.first_failure(self.base(), "1" * 40, "2" * 40)


from test_run import LoopFixture  # noqa: E402  (shares the run loop's fixture)


class RunLoopTest(LoopFixture):
    """The run loop runs the plug-in's checks, from its own revision, and
    records the bounce with the check's name."""

    def setUp(self) -> None:
        super().setUp()
        (self.seed / "tools").mkdir()
        (self.seed / "tools" / "migration-order.py").write_text(MIGRATION_ORDER)
        (self.seed / "migrations").mkdir()
        (self.seed / "migrations" / "0002_users.sql").write_text("x\n")
        git(self.seed, "add", "tools", "migrations")
        git(self.seed, "commit", "--quiet", "-m", "check and migrations")
        git(self.seed, "push", "--quiet", "origin", "main")
        text = (self.seed / ".landing-queue.toml").read_text()
        self.plugin(text + textwrap.dedent(ORDER_CHECK))
        self.flags = self.root / "flags"
        self.flags.mkdir()
        os.environ["CHECK_FLAGS"] = str(self.flags)
        self.addCleanup(os.environ.pop, "CHECK_FLAGS", None)

    def test_a_refused_candidate_is_bounced_with_the_check_s_name(self) -> None:
        late = self.branch("late", {"migrations/0001_late.sql": "x"})
        good = self.branch("good", {"migrations/0003_good.sql": "x"})
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(report.bounced, [("late", late, "migration-order")])
        self.assertEqual([x for x, _ in report.landed], ["good"])
        from landing_queue.bounces import read_records
        (record,) = read_records(self.store, "proj", "late")
        self.assertEqual(record.reason, "migration-order")
        self.assertIn("0001_late.sql", "\n".join(record.output))
        self.assertEqual(good, git(self.origin, "rev-parse", "main^2"))

    def test_a_check_that_gives_no_answer_alerts_and_bounces_no_one(self) -> None:
        self.branch("a", {"a.txt": "a"})
        (self.flags / "BROKEN").write_text("")
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual((report.bounced, report.landed), ([], []))
        self.assertTrue(any("exited with status 3" in line and "ALERT" in line
                            for line in self.logged), self.logged)
        (self.flags / "BROKEN").unlink()
        self.assertEqual([x for x, _ in queue.round().landed], ["a"])


    def test_a_plug_in_refused_at_the_new_tip_keeps_the_old_revision_s_checks(self) -> None:
        queue = self.queue()
        queue.start()
        queue.round()
        # The tip moves to an invalid plug-in, and a check script that passes
        # everything: the last valid plug-in, and its own revision's
        # script, still judge.
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "tools" / "migration-order.py").write_text("import sys; sys.exit(0)\n")
        text = (self.seed / ".landing-queue.toml").read_text()
        (self.seed / ".landing-queue.toml").write_text(text + "unknown_key = 1\n")
        git(self.seed, "commit", "--quiet", "-am", "a broken plug-in")
        git(self.seed, "push", "--quiet", "origin", "main")
        late = self.branch("late", {"migrations/0001_late.sql": "x"})
        report = queue.round()
        self.assertEqual(report.bounced, [("late", late, "migration-order")])


if __name__ == "__main__":
    unittest.main()
