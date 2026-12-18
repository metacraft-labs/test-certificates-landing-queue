"""The pre-push hook client: holds, queue mode, and R1 for registered branches.

Every test pushes for real: a session's clone of a bare origin, with the
hook installed as git's own ``pre-push`` hook (the launcher in ``hooks/``),
and a real record store. The prek channel is driven the way prek drives a
hook, through the ``PRE_COMMIT_*`` environment (measured with prek 0.5.11:
no arguments, no standard input, and one run for the first ref of a push);
when ``prek`` is on ``PATH`` two tests also run it for real. Holds are real
refs pushed to the origin. One stand-in: FailOpenTest replaces the check
with one that raises, because no real input makes the hook fail in a way
it does not expect, and the test is that such a failure lets the push
through.
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import textwrap
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import Scratch, git, git_env, pin_git_environment

from landing_queue.queueconfig import QueueConfigError, read_mode, set_mode
from landing_queue.registry import record_landing, register
from landing_queue.store import RecordStore

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "hooks" / "landing-pre-push-check"
NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)

PLUGIN = textwrap.dedent("""\
    landing_branch = "main"

    [store]
    hint = "https://example.invalid/records.git"
    {search}

    [hold]
    cap = "90m"
    gap = "30m"
    refuse = {refuse}
""")


class HookFixture(unittest.TestCase):
    refuse = "false"
    #: The plug-in's ``store.search`` line, or nothing.
    search = ""

    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.scratch.commit_on_origin("proj", ".landing-queue.toml",
                                      PLUGIN.format(refuse=self.refuse,
                                                    search=self.search))
        self.scratch.origin("records")
        self.records = self.scratch.clone("records", self.root / "records")
        self.store = RecordStore(self.records, branch="main")
        self.work = self.scratch.clone("proj", self.root / "work")
        hooks = self.root / "hooks"
        hooks.mkdir()
        hook = hooks / "pre-push"
        hook.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{LAUNCHER}" "$@"\n')
        hook.chmod(0o755)
        git(self.work, "config", "core.hooksPath", str(hooks))
        self.env = {"LANDING_STORE": str(self.records), "LANDING_REPO": "proj"}

    def commit(self, name: str, text: str = "x\n") -> str:
        (self.work / name).write_text(text)
        git(self.work, "add", name)
        git(self.work, "commit", "--quiet", "-m", name)
        return git(self.work, "rev-parse", "HEAD")

    def push(self, *refspecs: str, env: dict[str, str] | None = None,
             python: str | None = None) -> subprocess.CompletedProcess:
        full = {**git_env(), **self.env, **(env or {})}
        if python is not None:
            hook = self.root / "hooks" / "pre-push"
            hook.write_text(f'#!/bin/sh\nexec "{python}" "{LAUNCHER}" "$@"\n')
        return subprocess.run(["git", "push", "origin", *refspecs], cwd=self.work,
                              capture_output=True, text=True, env=full, timeout=120)

    def move_store_above(self, relative: str) -> None:
        """Move the store's clone to ``relative`` under a directory that
        also holds the work checkout, set queue mode, and commit once."""
        nested = self.root / "ws"
        nested.mkdir()
        target = nested / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(self.records), str(target))
        shutil.move(str(self.work), str(nested / "work"))
        self.work = nested / "work"
        self.records = target
        self.store = RecordStore(target, branch="main")
        set_mode(self.store, "proj", "queue")
        self.commit("a.txt")

    def hold(self, instance: str, started: int, expires: int) -> None:
        base = git(self.work, "rev-parse", "origin/main")
        git(self.work, "push", "--quiet", "--no-verify", "origin",
            f"{base}:refs/landing/hold/{instance}/{started}-{expires}")

    def register(self, branch: str) -> None:
        register(self.store, "proj", branch, session="host:w", registered_by="t", now=NOW)

    def remote_tip(self, branch: str) -> str:
        return git(self.work, "ls-remote", "origin", f"refs/heads/{branch}").split("\t")[0]


class HoldTest(HookFixture):
    def test_a_direct_push_under_a_hold_is_warned_and_goes_through(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        self.commit("a.txt")
        started = time.monotonic()
        done = self.push("HEAD:main")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("gating on main (held by gate-1", done.stderr)
        self.assertEqual(self.remote_tip("main"), git(self.work, "rev-parse", "HEAD"))

    def test_the_holder_s_own_push_is_not_warned(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_QUEUE_HOLD_INSTANCE": "gate-1"})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("held by", done.stderr)

    def test_an_expired_hold_and_one_past_its_cap_are_not_in_force(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 600, now - 1)
        self.hold("gate-2", now - 5500, now + 120)  # 91 min after its start
        self.hold("gate-3", now, now + 7200)  # a stamp past any cap counts until the cap
        self.commit("a.txt")
        done = self.push("HEAD:main")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("(held by gate-3,", done.stderr)
        self.assertNotIn("gate-1", done.stderr)
        self.assertNotIn("gate-2", done.stderr)

    def test_a_hold_that_does_not_parse_is_ignored_and_others_count(self) -> None:
        now = int(time.time())
        base = git(self.work, "rev-parse", "origin/main")
        git(self.work, "push", "--quiet", "--no-verify", "origin",
            f"{base}:refs/landing/hold/gate-x/not-a-stamp")
        self.commit("a.txt")
        quiet = self.push("HEAD:main")
        self.assertEqual(quiet.returncode, 0, quiet.stderr)
        self.assertNotIn("held by", quiet.stderr)
        self.hold("gate-1", now - 60, now + 120)
        self.commit("b.txt")
        done = self.push("HEAD:main")
        self.assertIn("held by gate-1", done.stderr)

    def test_a_hold_counts_only_against_the_landing_branch(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        self.commit("a.txt")
        done = self.push("HEAD:refs/heads/feature")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("held by", done.stderr)


    def test_a_slow_store_does_not_hold_up_the_hold_warning(self) -> None:
        # The store's remote never answers; the warning comes first, and
        # the push goes through once the store's time is up.
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        git(self.records, "remote", "set-url", "origin", "ssh://store.invalid/records.git")
        self.commit("a.txt")
        started = time.monotonic()
        done = self.push("HEAD:main", env={"GIT_SSH_COMMAND": "sleep 60 #",
                                           "LANDING_STORE_TIMEOUT": "2"})
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertLess(done.stderr.index("held by gate-1"),
                        done.stderr.index("cannot read the record store"))

    def test_the_hold_warning_comes_before_the_store_answers(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        git(self.records, "remote", "set-url", "origin", "ssh://store.invalid/records.git")
        env = {**git_env(), **self.env, "GIT_SSH_COMMAND": "sleep 60 #",
               "LANDING_STORE_TIMEOUT": "12"}
        local = self.commit("a.txt")
        started = time.monotonic()
        hook = subprocess.Popen(
            [sys.executable, str(LAUNCHER), "origin", str(self.origin)], cwd=self.work,
            stdin=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        hook.stdin.write(f"refs/heads/main {local} refs/heads/main {'0' * 40}\n")
        hook.stdin.close()
        first = hook.stderr.readline()
        took = time.monotonic() - started
        hook.stderr.read()
        hook.stderr.close()
        hook.wait(timeout=60)
        self.assertIn("held by gate-1", first)
        self.assertLess(took, 6)

    def test_a_push_to_another_remote_is_not_judged(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        fork = self.root / "fork.git"
        git(self.root, "clone", "--quiet", "--bare", str(self.origin), str(fork))
        git(self.work, "remote", "add", "fork", str(fork))
        self.commit("a.txt")
        done = subprocess.run(["git", "push", "fork", "HEAD:main"], cwd=self.work, text=True,
                              capture_output=True, env={**git_env(), **self.env})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("landing-queue: ", done.stderr)


class RefusingHoldTest(HookFixture):
    refuse = "true"

    def test_a_candidate_cannot_switch_the_checks_off(self) -> None:
        # The pushed commit's plug-in names another landing branch; the
        # plug-in that counts is the landing branch's, as last fetched.
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        before = self.remote_tip("main")
        self.commit(".landing-queue.toml", 'landing_branch = "zzz"\n')
        done = self.push("HEAD:main")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("held by gate-1", done.stderr)
        self.assertEqual(self.remote_tip("main"), before)

    def test_deleting_the_landing_branch_is_not_held(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        git(self.work, "push", "--quiet", "--no-verify", "origin", "HEAD:refs/heads/spare")
        done = self.push(":main")
        self.assertNotIn("held by", done.stderr)

    def test_with_refuse_on_the_push_is_refused(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        before = self.remote_tip("main")
        self.commit("a.txt")
        done = self.push("HEAD:main")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("landing on main (held by gate-1", done.stderr)
        self.assertEqual(self.remote_tip("main"), before)


class ModeTest(HookFixture):
    def test_queue_mode_warns_a_direct_push_and_lets_it_through(self) -> None:
        set_mode(self.store, "proj", "queue")
        self.commit("a.txt")
        done = self.push("HEAD:main")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("in queue mode", done.stderr)
        self.assertIn("register your branch", done.stderr)

    def test_direct_mode_says_nothing(self) -> None:
        set_mode(self.store, "proj", "direct")
        self.commit("a.txt")
        done = self.push("HEAD:main")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr.count("landing-queue: "), 0, done.stderr)

    def test_without_a_store_it_takes_direct_mode_and_warns(self) -> None:
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        self.push("feat")
        git(self.work, "reset", "--quiet", "--hard", "HEAD~1")
        self.commit("g.txt")
        # A rewrite of a registered branch, but no store to say so.
        done = self.push("+feat", env={"LANDING_STORE": str(self.root / "no-store")})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("no record store", done.stderr)
        self.assertIn("https://example.invalid/records.git", done.stderr)

    def test_no_store_is_looked_for_without_a_search_path(self) -> None:
        # The shared code names no store location of its own (T9): with
        # neither LANDING_STORE nor the plug-in's store.search, a clone at
        # reprobuild's .repro/records above the checkout is not used.
        self.move_store_above(".repro/records")
        done = self.push("HEAD:main", env={"LANDING_STORE": ""})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("no record store", done.stderr)
        self.assertNotIn("in queue mode", done.stderr)

    def test_a_store_without_a_recorded_default_branch(self) -> None:
        git(self.records, "remote", "set-head", "origin", "--delete")
        set_mode(self.store, "proj", "queue")
        self.commit("a.txt")
        done = self.push("HEAD:main")
        self.assertIn("in queue mode", done.stderr)

    def test_the_store_clone_s_tracked_branch_comes_first(self) -> None:
        # The store's default branch is main; this clone was made with
        # -b other, where the queue's records are.
        other = RecordStore(self.records, branch="other")
        set_mode(other, "proj", "queue")
        clone = self.root / "records-other"
        git(self.root, "clone", "--quiet", "-b", "other",
            str(self.root / "origins" / "records.git"), str(clone))
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": str(clone)})
        self.assertIn("in queue mode", done.stderr)

    def test_private_refs_an_interrupted_hook_left_are_removed(self) -> None:
        stale = (f"refs/landing-queue/store/unknown-unknown-1-1-{int(time.time()) - 3 * 86400}"
                 f"-{'0' * 32}")
        git(self.records, "update-ref", stale, git(self.records, "rev-parse", "HEAD"))
        self.commit("a.txt")
        self.push("HEAD:main")
        self.assertEqual(git(self.records, "for-each-ref", "refs/landing-queue/store/"), "")

    def test_a_store_that_is_a_linked_worktree(self) -> None:
        set_mode(self.store, "proj", "queue")
        linked = self.root / "records-linked"
        git(self.records, "worktree", "add", "--quiet", "--detach", str(linked))
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": str(linked),
                                           "LANDING_STORE_BRANCH": "main"})
        self.assertIn("in queue mode", done.stderr)

    def test_the_mode_file(self) -> None:
        self.assertEqual(read_mode(self.store, "proj"), "direct")
        set_mode(self.store, "proj", "queue")
        self.assertEqual(read_mode(self.store, "proj"), "queue")
        with self.assertRaises(QueueConfigError):
            set_mode(self.store, "proj", "strict")
        self.store.update("landing/proj/queue.toml",
                          lambda old: old + b'app_id = 7\n', "an App id")
        set_mode(self.store, "proj", "direct")
        self.assertIn(b"app_id = 7", self.store.read("landing/proj/queue.toml"))
        self.store.update("landing/proj/queue.toml", lambda old: b'mode = "loud"\n', "bad")
        with self.assertRaises(QueueConfigError):
            read_mode(self.store, "proj")


class R1Test(HookFixture):
    def setUp(self) -> None:
        super().setUp()
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.first = self.commit("f.txt")
        done = self.push("feat")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_fast_forward_of_a_registered_branch_goes_through(self) -> None:
        self.commit("g.txt")
        done = self.push("feat")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_rewrite_of_a_registered_branch_is_refused(self) -> None:
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("merge, do not rebase", done.stderr)
        self.assertEqual(self.remote_tip("feat"), self.first)

    def test_a_tip_that_drops_the_last_landed_snapshot_is_refused(self) -> None:
        # The branch was deleted on the remote, then pushed again from
        # before its landed snapshot.
        landed = self.commit("landed.txt")
        self.push("feat")
        record_landing(self.store, "proj", "feat", landed, landed, NOW)
        git(self.work, "push", "--quiet", "--no-verify", "origin", ":feat")
        git(self.work, "reset", "--quiet", "--hard", self.first)
        self.commit("other.txt")
        done = self.push("feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("merge, do not rebase", done.stderr)

    def test_an_unregistered_or_closed_branch_may_be_rewritten(self) -> None:
        git(self.work, "switch", "--quiet", "-c", "free")
        self.commit("h.txt")
        self.push("free")
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        self.assertEqual(self.push("+free").returncode, 0)
        from landing_queue.registry import close
        close(self.store, "proj", "feat", self.first)
        git(self.work, "switch", "--quiet", "feat")
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        self.assertEqual(self.push("+feat").returncode, 0)

    def test_every_ref_of_a_push_is_checked(self) -> None:
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("HEAD:refs/heads/other", "+feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("refused: feat is registered", done.stderr)

    def test_an_odd_ref_name_in_the_push_does_not_switch_r1_off(self) -> None:
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("+feat", "HEAD:refs/heads/refs/x")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("refused: feat is registered", done.stderr)
        self.assertEqual(self.remote_tip("feat"), self.first)

    def test_a_remote_tip_this_clone_lacks_is_not_contained(self) -> None:
        # Another clone pushed to the branch; this one never fetched it and
        # force-pushes over it.
        other = self.scratch.clone("proj", self.root / "other")
        git(other, "switch", "--quiet", "feat")
        (other / "o.txt").write_text("o\n")
        git(other, "add", "o.txt")
        git(other, "commit", "--quiet", "-m", "other")
        git(other, "push", "--quiet", "--no-verify", "origin", "feat")
        self.commit("mine.txt")
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("drops its tip on the remote", done.stderr)

    def test_a_shallow_clone_skips_r1_and_says_so(self) -> None:
        shallow = self.root / "shallow"
        git(self.root, "clone", "--quiet", "--depth=1", "--branch=feat",
            f"file://{self.origin}", str(shallow))
        git(shallow, "config", "core.hooksPath", str(self.root / "hooks"))
        git(shallow, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = subprocess.run(["git", "push", "origin", "+feat"], cwd=shallow, text=True,
                              capture_output=True, env={**git_env(), **self.env})
        self.assertIn("shallow, so R1 is not checked for feat", done.stderr)

    def test_deleting_a_registered_branch_is_allowed_with_a_reminder(self) -> None:
        done = self.push(":feat")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("landing-queue close", done.stderr)


def default_branch_without_plugin(fixture: HookFixture) -> None:
    """Make the origin's default branch ``stable``, from before the plug-in."""
    first = git(fixture.work, "rev-parse", "origin/main~1")
    git(fixture.work, "push", "--quiet", "--no-verify", "origin", f"{first}:refs/heads/stable")
    git(fixture.origin, "symbolic-ref", "HEAD", "refs/heads/stable")
    git(fixture.work, "fetch", "--quiet", "origin")
    git(fixture.work, "remote", "set-head", "origin", "stable")


class DefaultBranchWithoutPluginTest(HookFixture):
    """A remote whose default branch is not the landing branch and has no
    plug-in (a product repository defaults to stable and lands on dev):
    land-queue3's repro."""

    def setUp(self) -> None:
        super().setUp()
        default_branch_without_plugin(self)
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat", "origin/main")
        self.first = self.commit("f.txt")
        self.assertEqual(self.push("feat").returncode, 0)

    def test_a_rewrite_of_a_registered_branch_is_still_refused(self) -> None:
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)

    def test_a_hold_on_the_landing_branch_still_warns(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        done = self.push("HEAD:main")
        self.assertIn("held by gate-1", done.stderr)


    def test_a_candidate_naming_its_own_branch_still_gets_r1(self) -> None:
        # Its tracked tip "confirms" feat as the landing branch; feat is
        # registered, so it is a session's branch all the same.
        text = (self.work / ".landing-queue.toml").read_text()
        (self.work / ".landing-queue.toml").write_text(
            text.replace('landing_branch = "main"', 'landing_branch = "feat"'))
        git(self.work, "commit", "--quiet", "-am", "self-named")
        self.assertEqual(self.push("feat").returncode, 0)
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)


class TrustedPluginTest(HookFixture):
    refuse = "true"

    def setUp(self) -> None:
        super().setUp()
        default_branch_without_plugin(self)

    def test_a_tracked_branch_whose_plugin_names_another_is_not_trusted(self) -> None:
        # side's tip holds a plug-in naming main with refuse off; pushed
        # first, side is a candidate name, but its plug-in does not name
        # side, so main's own plug-in (refuse on) is the one used.
        git(self.work, "switch", "--quiet", "-c", "side", "origin/main")
        text = (self.work / ".landing-queue.toml").read_text()
        (self.work / ".landing-queue.toml").write_text(text.replace("refuse = true",
                                                                    "refuse = false"))
        git(self.work, "commit", "--quiet", "-am", "refuse off")
        git(self.work, "push", "--quiet", "--no-verify", "origin", "side")
        git(self.work, "switch", "--quiet", "--detach", "origin/main")
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        self.commit("a.txt")
        done = self.push("side", "HEAD:main")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("landing on main (held by gate-1", done.stderr)

    def test_an_unconfirmed_plugin_is_not_used_and_is_reported(self) -> None:
        # main's plug-in names dev, which is not tracked, so main is not
        # confirmed; the pushed commit's plug-in names main, which is
        # tracked, so the pushed commit's own plug-in is not used either.
        self.seed_plugin('landing_branch = "dev"\n')
        git(self.work, "switch", "--quiet", "-c", "feat", "origin/main")
        (self.work / ".landing-queue.toml").write_text('landing_branch = "main"\n')
        git(self.work, "commit", "--quiet", "-am", "names main")
        done = self.push("feat")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("cannot confirm the landing branch's plug-in", done.stderr)
        self.assertIn("(main)", done.stderr)

    def seed_plugin(self, text: str) -> None:
        """Replace the origin main's plug-in, and fetch it."""
        self.scratch.commit_on_origin("proj", ".landing-queue.toml", text)
        git(self.work, "fetch", "--quiet", "origin")


class NoDefaultBranchTest(HookFixture):
    refuse = "true"

    def test_a_candidate_cannot_switch_the_checks_off_without_origin_head(self) -> None:
        # No origin/HEAD: the pushed branch (main) is tracked and its own
        # plug-in names it, so that one counts, not the candidate's.
        git(self.work, "remote", "set-head", "origin", "--delete")
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        before = self.remote_tip("main")
        self.commit(".landing-queue.toml",
                    'landing_branch = "zzz"\n[hold]\nrefuse = false\n')
        done = self.push("HEAD:main")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("landing on main (held by gate-1", done.stderr)
        self.assertEqual(self.remote_tip("main"), before)


class ProjectRemoteTest(HookFixture):
    def setUp(self) -> None:
        super().setUp()
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        self.assertEqual(self.push("feat").returncode, 0)
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")

    def test_a_push_by_the_project_s_url_is_judged(self) -> None:
        done = subprocess.run(["git", "push", str(self.origin), "+feat"], cwd=self.work,
                              text=True, capture_output=True, env={**git_env(), **self.env})
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)

    def test_landing_remote_names_the_project_s_remote(self) -> None:
        git(self.work, "remote", "rename", "origin", "upstream")
        fork = self.root / "fork.git"
        git(self.root, "clone", "--quiet", "--bare", str(self.origin), str(fork))
        git(self.work, "remote", "add", "origin", str(fork))
        env = {**git_env(), **self.env, "LANDING_REMOTE": "upstream"}
        to_fork = subprocess.run(["git", "push", "origin", "+feat"], cwd=self.work, text=True,
                                 capture_output=True, env=env)
        self.assertEqual(to_fork.returncode, 0, to_fork.stderr)
        to_project = subprocess.run(["git", "push", "upstream", "+feat"], cwd=self.work,
                                    text=True, capture_output=True, env=env)
        self.assertNotEqual(to_project.returncode, 0, to_project.stderr)
        self.assertIn("merge, do not rebase", to_project.stderr)

    def test_the_second_of_two_registered_branches_is_checked(self) -> None:
        git(self.work, "switch", "--quiet", "-c", "good", "origin/main")
        self.register("good")
        self.commit("g.txt")
        self.assertEqual(self.push("good").returncode, 0)
        self.commit("g2.txt")
        done = self.push("good", "+feat")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("refused: feat is registered", done.stderr)
        self.assertNotIn("refused: good", done.stderr)


class PrekChannelTest(HookFixture):
    """The hook as prek runs it: the push in the environment."""

    def run_hook(self, env: dict[str, str], python: str = sys.executable):
        full = {**git_env(), **self.env, **env}
        return subprocess.run([python, str(LAUNCHER)], cwd=self.work, capture_output=True,
                              text=True, env=full, stdin=subprocess.DEVNULL, timeout=120)

    def prek_env(self, branch: str, local: str) -> dict[str, str]:
        return {"PRE_COMMIT": "1", "PRE_COMMIT_REMOTE_BRANCH": f"refs/heads/{branch}",
                "PRE_COMMIT_TO_REF": local, "PRE_COMMIT_LOCAL_BRANCH": "HEAD",
                "PRE_COMMIT_REMOTE_NAME": "origin", "PRE_COMMIT_REMOTE_URL": str(self.origin)}

    def test_a_rewrite_of_a_registered_branch_is_refused(self) -> None:
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        git(self.work, "push", "--quiet", "--no-verify", "origin", "feat")
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.run_hook(self.prek_env("feat", git(self.work, "rev-parse", "HEAD")))
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)

    def test_a_hold_warns(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        done = self.run_hook(self.prek_env("main", self.commit("a.txt")))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("held by gate-1", done.stderr)

    def test_without_a_url_the_remote_s_name_is_used(self) -> None:
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        env = self.prek_env("main", self.commit("a.txt"))
        del env["PRE_COMMIT_REMOTE_URL"]
        done = self.run_hook(env)
        self.assertIn("held by gate-1", done.stderr)

    def test_holds_that_cannot_be_read_mean_not_held(self) -> None:
        # The hook reads holds where the push goes: a url that cannot be
        # read gives no hold, and the push is not refused for it.
        env = self.prek_env("main", self.commit("a.txt"))
        env["PRE_COMMIT_REMOTE_URL"] = str(self.root / "missing.git")
        done = self.run_hook(env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("held by", done.stderr)

    @unittest.skipUnless(shutil.which("prek"), "prek is not on PATH")
    def test_through_prek_itself(self) -> None:
        config = textwrap.dedent(f"""\
            repos:
              - repo: local
                hooks:
                  - id: landing-pre-push-check
                    name: landing queue
                    entry: "{sys.executable} {LAUNCHER}"
                    language: system
                    stages: [pre-push]
                    pass_filenames: false
                    always_run: true
            """)
        (self.work / ".pre-commit-config.yaml").write_text(config)
        git(self.work, "config", "--unset", "core.hooksPath")
        subprocess.run(["prek", "install", "-t", "pre-push"], cwd=self.work, check=True,
                       capture_output=True)
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        self.assertEqual(self.push("feat").returncode, 0)
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("merge, do not rebase", done.stdout + done.stderr)


    @unittest.skipUnless(shutil.which("prek"), "prek is not on PATH")
    def test_the_published_hook_definition(self) -> None:
        # The project as prek fetches it: a repository at a revision, with
        # .pre-commit-hooks.yaml at its top, and the hook run from prek's
        # clone of it (language: script, no install).
        project = self.root / "published"
        shutil.copytree(ROOT / "src", project / "src",
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "hooks", project / "hooks")
        shutil.copy(ROOT / ".pre-commit-hooks.yaml", project)
        git(self.root, "init", "--quiet", "--initial-branch=main", str(project))
        git(project, "add", ".")
        git(project, "commit", "--quiet", "-m", "published")
        rev = git(project, "rev-parse", "HEAD")
        (self.work / ".pre-commit-config.yaml").write_text(textwrap.dedent(f"""\
            repos:
              - repo: {project}
                rev: {rev}
                hooks:
                  - id: landing-pre-push-check
                    fail_fast: true
            """))
        git(self.work, "config", "--unset", "core.hooksPath")
        env = {**git_env(), **self.env, "PREK_HOME": str(self.root / "prek-home")}
        subprocess.run(["prek", "install", "-t", "pre-push"], cwd=self.work, check=True,
                       capture_output=True, env=env)
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        self.assertEqual(self.push("feat", env={"PREK_HOME": env["PREK_HOME"]}).returncode, 0)
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        done = self.push("+feat", env={"PREK_HOME": env["PREK_HOME"]})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("merge, do not rebase", done.stdout + done.stderr)


class StoreSearchTest(HookFixture):
    """The plug-in's ``store.search``: where the hook looks for the store's
    clone, in the checkout and above it, when ``LANDING_STORE`` is unset."""

    search = 'search = "state/records"'

    def test_a_store_found_above_the_checkout(self) -> None:
        self.move_store_above("state/records")
        done = self.push("HEAD:main", env={"LANDING_STORE": ""})
        self.assertIn("in queue mode", done.stderr)

    def test_a_store_in_the_checkout_itself(self) -> None:
        set_mode(self.store, "proj", "queue")
        (self.work / "state").mkdir()
        shutil.move(str(self.records), str(self.work / "state" / "records"))
        (self.work / ".git" / "info" / "exclude").write_text("state/\n")
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": ""})
        self.assertIn("in queue mode", done.stderr)

    def test_the_variable_comes_first(self) -> None:
        self.move_store_above("state/records")
        done = self.push("HEAD:main", env={"LANDING_STORE": str(self.root / "no-store")})
        self.assertIn("no record store", done.stderr)
        self.assertNotIn("in queue mode", done.stderr)

    def test_a_pushed_commit_s_search_path_is_not_used(self) -> None:
        # The landing branch's plug-in looks in state/records, where there
        # is nothing. A candidate's own plug-in points at another clone in
        # queue mode; T9: a plug-in from a candidate branch has no effect.
        self.move_store_above("elsewhere/records")
        git(self.work, "switch", "--quiet", "-c", "feat")
        (self.work / ".landing-queue.toml").write_text(
            PLUGIN.format(refuse="false", search='search = "elsewhere/records"'))
        git(self.work, "commit", "--quiet", "-am", "move the store")
        done = self.push("HEAD:main", env={"LANDING_STORE": ""})
        self.assertIn("no record store", done.stderr)
        self.assertNotIn("in queue mode", done.stderr)

    def test_the_old_path_finds_the_store_through_the_search_path(self) -> None:
        self.move_store_above("state/records")
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        done = self.push("feat", env={"LANDING_STORE": "", "LANDING_QUEUE_TEST_PYTHON": "3.10"})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("run from the dev shell", done.stderr)

    def test_the_old_path_ignores_a_pushed_commit_s_search_path(self) -> None:
        # Registered in a clone only the candidate's own plug-in names: the
        # old path must not find it there, so the push is not refused.
        self.move_store_above("elsewhere/records")
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "feat")
        (self.work / ".landing-queue.toml").write_text(
            PLUGIN.format(refuse="false", search='search = "elsewhere/records"'))
        git(self.work, "commit", "--quiet", "-am", "move the store")
        done = self.push("feat", env={"LANDING_STORE": "", "LANDING_QUEUE_TEST_PYTHON": "3.10"})
        self.assertEqual(done.returncode, 0, done.stderr)


class StoreSearchTrustTest(HookFixture):
    """Where the store's search path may come from, on both paths."""

    def landing_plugin(self, text: str) -> None:
        """Replace the landing branch's plug-in, and bring the work
        checkout up to it."""
        self.scratch.commit_on_origin("proj", ".landing-queue.toml", text)
        git(self.work, "fetch", "--quiet", "origin")
        git(self.work, "reset", "--quiet", "--hard", "origin/main")

    def registered_push(self) -> subprocess.CompletedProcess:
        """Register feat, push it under the old path, and return the push."""
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        return self.push("feat", env={"LANDING_STORE": "", "LANDING_QUEUE_TEST_PYTHON": "3.10"})

    def test_a_pushed_plug_in_used_for_want_of_another_names_no_store(self) -> None:
        # Nothing is tracked, so the full hook falls back to the pushed
        # commit's own plug-in; its store.search is still not used.
        self.move_store_above("state/records")
        for ref in ("refs/remotes/origin/HEAD", "refs/remotes/origin/main"):
            git(self.work, "update-ref", "-d", ref)
        (self.work / ".landing-queue.toml").write_text(
            PLUGIN.format(refuse="false", search='search = "state/records"'))
        git(self.work, "commit", "--quiet", "-am", "a plug-in with a search path")
        done = self.push("HEAD:refs/heads/other", env={"LANDING_STORE": ""})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("no record store", done.stderr)

    def test_the_old_path_refuses_a_search_path_that_climbs(self) -> None:
        # ../records from ws/work is ws/records: never looked in.
        self.move_store_above("records")
        self.landing_plugin(PLUGIN.format(refuse="false", search='search = "../records"'))
        done = self.registered_push()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_old_path_reads_search_only_from_the_store_table(self) -> None:
        self.move_store_above("state/records")
        self.landing_plugin(PLUGIN.format(refuse="false", search="")
                            + '\n[elsewhere]\nsearch = "state/records"\n')
        done = self.registered_push()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_old_path_reads_a_literal_string(self) -> None:
        # Positive control for the two tests above: the same layout with
        # the key in [store] finds the store, and the push is refused.
        self.move_store_above("state/records")
        self.landing_plugin(PLUGIN.format(refuse="false", search="search = 'state/records'"))
        done = self.registered_push()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("run from the dev shell", done.stderr)


class OldPythonTest(HookFixture):
    """Before Python 3.11 the launcher runs only what that interpreter can."""

    def test_the_launcher_parses_on_python_3_6(self) -> None:
        for path in (LAUNCHER, ROOT / "src" / "landing_queue" / "hookenv.py",
                     ROOT / "src" / "landing_queue" / "__init__.py"):
            with self.subTest(path=path.name):
                ast.parse(path.read_text(), str(path), feature_version=(3, 6))

    def old(self) -> dict[str, str]:
        # The launcher's own switch for testing the old path on a current
        # interpreter: it then behaves exactly as under 3.10.
        return {"LANDING_QUEUE_TEST_PYTHON": "3.10"}

    def test_a_registered_branch_is_refused_with_the_remedy(self) -> None:
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        done = self.push("feat", env=self.old())
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("run from the dev shell", done.stderr)

    def test_the_landing_branch_goes_through_with_a_warning(self) -> None:
        self.commit("a.txt")
        done = self.push("HEAD:main", env=self.old())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("checks were skipped", done.stderr)

    def test_a_closed_registration_is_not_refused(self) -> None:
        from landing_queue.registry import close
        self.register("feat")
        close(self.store, "proj", "feat", None)
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        done = self.push("feat", env=self.old())
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_deleting_a_registered_branch_is_not_refused(self) -> None:
        git(self.work, "push", "--quiet", "--no-verify", "origin", "HEAD:refs/heads/feat")
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        done = self.push(":feat", env=self.old())
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_test_variable_cannot_raise_the_version(self) -> None:
        from landing_queue import hookenv
        self.assertEqual(hookenv.interpreter_version({"LANDING_QUEUE_TEST_PYTHON": "9.9"}),
                         tuple(sys.version_info[:2]))

    def test_another_branch_is_never_refused(self) -> None:
        self.commit("a.txt")
        done = self.push("HEAD:refs/heads/other", env=self.old())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr.count("landing-queue: "), 0, done.stderr)


class FailOpenTest(HookFixture):
    def test_an_unexpected_error_lets_the_push_through(self) -> None:
        # An entry the registry cannot parse is a store error; something the
        # hook does not expect at all (a broken plug-in reader here, run in
        # this process) must still let the push through.
        import io
        from landing_queue import prepush
        broken = io.StringIO()
        original = prepush.check_push

        def explode(*args, **kwargs):
            raise RuntimeError("boom")

        prepush.check_push = explode
        try:
            status = prepush.main(["origin", str(self.origin)],
                                  io.StringIO(f"refs/heads/main {'1' * 40} refs/heads/main "
                                              f"{'0' * 40}\n"),
                                  self.env, stderr=broken)
        finally:
            prepush.check_push = original
        self.assertEqual(status, 0)
        self.assertIn("checks failed (RuntimeError: boom)", broken.getvalue())


class NotAdoptedTest(HookFixture):
    def test_a_repository_without_a_plugin_is_left_alone(self) -> None:
        git(self.work, "rm", "--quiet", ".landing-queue.toml")
        git(self.work, "commit", "--quiet", "-m", "drop the plug-in")
        git(self.work, "push", "--quiet", "--no-verify", "origin", "HEAD:main")
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": str(self.root / "no-store")})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr.count("landing-queue: "), 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
