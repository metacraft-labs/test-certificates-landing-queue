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

    [hold]
    cap = "90m"
    gap = "30m"
    refuse = {refuse}
""")


class HookFixture(unittest.TestCase):
    refuse = "false"

    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.scratch.commit_on_origin("proj", ".landing-queue.toml",
                                      PLUGIN.format(refuse=self.refuse))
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
        # once the store's time is up the push is refused: a store that
        # cannot be read is an unknown, not a pass.
        now = int(time.time())
        self.hold("gate-1", now - 60, now + 120)
        git(self.records, "remote", "set-url", "origin", "ssh://store.invalid/records.git")
        self.commit("a.txt")
        started = time.monotonic()
        done = self.push("HEAD:main", env={"GIT_SSH_COMMAND": "sleep 60 #",
                                           "LANDING_STORE_TIMEOUT": "2"})
        self.assertLess(time.monotonic() - started, 20)
        self.assertNotEqual(done.returncode, 0, done.stderr)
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
        # A rewrite of a registered branch, but no store configured to say
        # so (LANDING_STORE unset; one configured but missing refuses).
        done = self.push("+feat", env={"LANDING_STORE": ""})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("no record store", done.stderr)
        self.assertIn("https://example.invalid/records.git", done.stderr)

    def test_no_store_is_looked_for_without_the_variable(self) -> None:
        # The store is named only by the pusher's environment (T9): a clone
        # at a conventional path above the checkout is not used.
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
            (self.root / "origins" / "records.git").resolve().as_uri(), str(clone))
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

    def test_an_absent_store_allows_a_developer_push_with_a_warning(self) -> None:
        # No store configured at all: the queue re-checks at admission, so
        # a developer's push goes through, saying loudly what is missing.
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": ""})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("no record store is configured", done.stderr)

    def test_a_configured_store_that_is_not_a_clone_is_refused(self) -> None:
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": str(self.root / "no-such-store")})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("cannot read the record store", done.stderr)

    def test_a_store_whose_branch_cannot_be_told_is_refused(self) -> None:
        # The store exists, but on no branch and with none named: unreadable.
        git(self.records, "checkout", "--quiet", "--detach")
        git(self.records, "remote", "set-head", "origin", "--delete")
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE_BRANCH": ""})
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("cannot be told", done.stderr)

    def test_the_queue_s_own_push_without_its_store_is_refused(self) -> None:
        # The queue names its instance; it must also name its store.
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": "",
                                           "LANDING_QUEUE_HOLD_INSTANCE": "gate@test"})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("the queue's own push", done.stderr)

    def test_a_store_that_is_a_linked_worktree_is_refused(self) -> None:
        # A linked worktree shares its common directory (objects, refs,
        # configuration, hooks) with another repository, so the store must
        # be a plain clone; the hook cannot read it and says why.
        set_mode(self.store, "proj", "queue")
        linked = self.root / "records-linked"
        git(self.records, "worktree", "add", "--quiet", "--detach", str(linked))
        self.commit("a.txt")
        done = self.push("HEAD:main", env={"LANDING_STORE": str(linked),
                                           "LANDING_STORE_BRANCH": "main"})
        # An unreadable store is an unknown: the push is refused.
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("cannot read the record store", done.stderr)
        self.assertIn("the push is refused", done.stderr)
        self.assertIn("must be a plain clone", done.stderr)
        self.assertNotIn("in queue mode", done.stderr)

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


class QueueRefsTest(HookFixture):
    """A push of the queue's own refs only (holds, the lease) passes,
    recognised by exact name, and says nothing; a push that mixes anything
    else in, or a near miss, is judged in full (the landing policy's "no
    write skips a hook")."""

    def setUp(self) -> None:
        super().setUp()
        self.base = git(self.work, "rev-parse", "origin/main")

    def test_a_hold_only_push_passes_silently(self) -> None:
        for spec in (f"{self.base}:refs/landing/hold/gate-1/100-280",
                     ":refs/landing/hold/gate-1/100-280"):
            done = self.push(spec)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn("landing-queue:", done.stderr)

    def test_a_lease_only_push_passes_silently(self) -> None:
        done = self.push(f"{self.base}:refs/landing/proj/lease")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("landing-queue:", done.stderr)

    def _registered_and_rewritten(self, branch: str) -> str:
        self.register(branch)
        git(self.work, "switch", "--quiet", "-c", branch)
        first = self.commit("f.txt")
        done = self.push(f"HEAD:refs/heads/{branch}")
        self.assertEqual(done.returncode, 0, done.stderr)
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")
        return first

    def test_a_hold_pushed_with_a_branch_is_judged_in_full(self) -> None:
        first = self._registered_and_rewritten("feat")
        done = self.push(f"{self.base}:refs/landing/hold/gate-1/100-280", "+feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("refused: feat is registered", done.stderr)
        self.assertEqual(self.remote_tip("feat"), first)

    def test_a_branch_named_like_a_hold_is_judged_as_a_branch(self) -> None:
        branch = "landing/hold/a/1-2"
        first = self._registered_and_rewritten(branch)
        done = self.push(f"+HEAD:refs/heads/{branch}")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(f"refused: {branch} is registered", done.stderr)
        self.assertEqual(self.remote_tip(branch), first)

    def test_the_client_recognises_only_exact_queue_refs(self) -> None:
        from landing_queue.prepush import queue_refs_only
        zero, oid = "0" * 40, "1" * 40
        self.assertTrue(queue_refs_only([("x", oid, "refs/landing/hold/g/1-2", zero)]))
        self.assertTrue(queue_refs_only([("(delete)", zero, "refs/landing/hold/g/1-2", oid),
                                         ("x", oid, "refs/landing/proj/lease", zero)]))
        for near in ("refs/landing/hold/x", "refs/landing/holdx/a/1-2",
                     "refs/landing/hold/a/1-2/extra", "refs/heads/landing/hold/a/1-2"):
            self.assertFalse(queue_refs_only([("x", oid, near, zero)]), near)
        self.assertFalse(queue_refs_only([("x", oid, "refs/landing/hold/g/1-2", zero),
                                          ("x", oid, "refs/heads/main", zero)]))
        self.assertFalse(queue_refs_only([]))


class RecordPushTest(HookFixture):
    """A push to the queue's namespaces is recognised by its destination
    ref alone, never by a commit message or other property the pusher
    controls, and every commit it brings must change only record paths,
    or it is refused (the landing policy's "no write skips a hook", and
    its rule for recognising them): holds point at a commit the remote has; the
    lease's commits change only ``lease.toml``; the record store's branch,
    seen from the store itself, gets only ``landing/`` paths. Every other
    push gets the full checks."""

    def setUp(self) -> None:
        super().setUp()
        # The same hook, installed in the record store's clone, as a
        # session or the queue would have it: copied into its own hooks
        # directory (a core.hooksPath in the clone's configuration is not on
        # the queue's local-configuration allow-list).
        own = self.records / ".git" / "hooks"
        for hook in (self.root / "hooks").iterdir():
            if hook.is_file():
                shutil.copy2(hook, own / hook.name)
        self.base = git(self.work, "rev-parse", "origin/main")

    def store_push(self, *refspecs: str, env=None) -> subprocess.CompletedProcess:
        full = {**git_env(), **self.env, **(env or {})}
        return subprocess.run(["git", "push", "origin", *refspecs], cwd=self.records,
                              capture_output=True, text=True, env=full, timeout=120)

    def store_commit(self, files: dict[str, str], message: str = "landing: x") -> str:
        git(self.records, "fetch", "--quiet", "origin")
        git(self.records, "reset", "--quiet", "--hard", "origin/main")
        for path, text in files.items():
            target = self.records / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            git(self.records, "add", path)
        git(self.records, "commit", "--quiet", "-m", message)
        return git(self.records, "rev-parse", "HEAD")

    def test_the_queue_s_own_store_writes_pass(self) -> None:
        # Through the real store code: a registration and a lease write.
        self.register("feat")
        from landing_queue.lease import lease_ref
        self.store.update_ref_file(lease_ref("proj"), "lease.toml",
                                   lambda old, message: b"held\n", "lease")
        self.assertIsNotNone(self.store.read("landing/proj/branches/feat.toml"))

    def test_e1_a_record_push_passes(self) -> None:
        self.store_commit({"landing/proj/branches/b.toml": "x = 1\n"})
        done = self.store_push("HEAD:main")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("landing-queue:", done.stderr)

    def test_e1_a_record_namespace_push_touching_a_code_path_is_refused(self) -> None:
        for files in ({"src/run.py": "print(1)\n"},
                      {".github/workflows/x.yml": "on: push\n"},
                      {"landing/proj/b.toml": "x\n", ".pre-commit-config.yaml": "repos: []\n"}):
            commit = self.store_commit(files)
            done = self.store_push(f"{commit}:main")
            self.assertNotEqual(done.returncode, 0, files)
            self.assertIn("only record paths", done.stderr)
            self.assertNotEqual(self.store.read(next(iter(files))), files[next(iter(files))]
                                .encode())

    def test_a_lease_push_touching_anything_else_is_refused(self) -> None:
        commit = self.store_commit({"lease.toml": "held\n", "landing/x.toml": "x\n"})
        done = self.store_push(f"{commit}:refs/landing/proj/lease")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("only record paths", done.stderr)

    def test_a_hold_must_point_at_a_commit_the_remote_already_has(self) -> None:
        new = self.commit("new.txt")
        done = self.push(f"{new}:refs/landing/hold/gate-1/100-280")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("a commit the remote already has", done.stderr)
        self.assertEqual(git(self.work, "ls-remote", "origin", "refs/landing/hold/*"), "")
        # The control: at the landing tip it passes.
        done = self.push(f"{self.base}:refs/landing/hold/gate-1/100-280")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_e1_a_code_branch_push_with_a_record_looking_message_gets_the_full_checks(self) -> None:
        self.register("feat")
        git(self.work, "switch", "--quiet", "-c", "feat")
        first = self.commit("f.txt")
        self.assertEqual(self.push("feat").returncode, 0)
        (self.work / "landing").mkdir()
        (self.work / "landing" / "x.toml").write_text("x\n")
        git(self.work, "add", "landing/x.toml")
        git(self.work, "commit", "--quiet", "--amend", "-m", "landing: proj feat landed")
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("refused: feat is registered", done.stderr)
        self.assertEqual(self.remote_tip("feat"), first)

    def test_the_project_s_own_main_is_not_a_record_namespace(self) -> None:
        # A code repository's branch named like the store's is judged as code:
        # the hook runs in the work checkout, not the store.
        self.commit("landing-only.txt")
        done = self.push("HEAD:main")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("only record paths", done.stderr)


class DefaultBranchWithoutPluginTest(HookFixture):
    """A remote whose default branch is not the landing branch and has no
    plug-in (a product repository defaults to stable and lands on dev):
    an external reviewer's repro."""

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
        # The project's remote URL as the clone has it configured.
        url = git(self.work, "remote", "get-url", "origin")
        done = subprocess.run(["git", "push", url, "+feat"], cwd=self.work,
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


class StoreSourceTest(HookFixture):
    """Only ``LANDING_STORE`` names the store, so nothing a pushed branch
    carries can hide it (T9: a plug-in from a candidate branch has no
    effect)."""

    def rewrite_feat(self, plugin: str | None) -> None:
        """A product repository's layout: the remote's default branch,
        ``stable``, has no plug-in. ``feat`` is registered and pushed once,
        carrying ``plugin`` (or an ordinary change), and is then rewritten.
        After that first push git keeps ``origin/feat`` at the candidate's
        own commit, so a plug-in there naming ``feat`` looks confirmed."""
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "stable", "origin/main")
        git(self.work, "rm", "--quiet", ".landing-queue.toml")
        git(self.work, "commit", "--quiet", "-m", "stable")
        git(self.work, "push", "--quiet", "--no-verify", "origin", "stable")
        git(self.work, "remote", "set-head", "origin", "stable")
        git(self.work, "switch", "--quiet", "-c", "feat", "main")
        if plugin is None:
            self.commit("f.txt")
        else:
            (self.work / ".landing-queue.toml").write_text(plugin)
            git(self.work, "commit", "--quiet", "-am", "a plug-in naming this branch")
        git(self.work, "push", "--quiet", "--no-verify", "origin", "feat")
        git(self.work, "commit", "--quiet", "--amend", "-m", "rewritten")

    SELF_NAMING = PLUGIN.replace('landing_branch = "main"', 'landing_branch = "feat"').format(
        refuse="false")

    def test_a_self_naming_plug_in_cannot_spare_a_rewrite_r1(self) -> None:
        self.rewrite_feat(self.SELF_NAMING)
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)

    def test_nor_on_the_old_path(self) -> None:
        self.rewrite_feat(self.SELF_NAMING)
        done = self.push("+feat", env={"LANDING_QUEUE_TEST_PYTHON": "3.10"})
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("run from the dev shell", done.stderr)

    def test_the_same_rewrite_without_the_plug_in(self) -> None:
        # Control: the layout alone changes nothing either.
        self.rewrite_feat(None)
        done = self.push("+feat")
        self.assertNotEqual(done.returncode, 0, done.stderr)
        self.assertIn("merge, do not rebase", done.stderr)

    def test_the_old_path_looks_nowhere_but_the_variable(self) -> None:
        self.move_store_above(".repro/records")
        self.register("feat")
        git(self.records, "fetch", "--quiet", "origin")
        git(self.work, "switch", "--quiet", "-c", "feat")
        self.commit("f.txt")
        done = self.push("feat", env={"LANDING_STORE": "", "LANDING_QUEUE_TEST_PYTHON": "3.10"})
        self.assertEqual(done.returncode, 0, done.stderr)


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
