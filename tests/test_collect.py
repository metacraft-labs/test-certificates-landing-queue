"""Collecting candidates: landing requests, R1-R3, arrival order.

Uses real git repositories: an origin with a landing branch and author
clones that push registered branches. Nothing is mocked.
"""

from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.collect import Candidate, CollectError, Ineligible, collect, fetch_commits, fetch_tips
from landing_queue.registry import BranchEntry

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
DAY = timedelta(hours=24)


def at(when: datetime) -> dict[str, str]:
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S+0000")
    return {"GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp}


class CollectTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("proj")
        self.author = self.scratch.clone("proj", self.scratch.root / "author")
        self.gate = self.scratch.clone("proj", self.scratch.root / "gate")
        self.when = NOW - timedelta(hours=1)

    def commit(self, repo: Path, name: str) -> str:
        (repo / name).write_text(name + "\n")
        git(repo, "add", name)
        os.environ.update(at(self.when))
        try:
            git(repo, "commit", "--quiet", "-m", name)
        finally:
            os.environ.pop("GIT_AUTHOR_DATE", None)
            os.environ.pop("GIT_COMMITTER_DATE", None)
        return git(repo, "rev-parse", "HEAD")

    def push_branch(self, branch: str, *files: str, base: str = "origin/main") -> str:
        git(self.author, "fetch", "--quiet", "origin")
        git(self.author, "switch", "--quiet", "-C", branch, base)
        for name in files:
            self.commit(self.author, name)
        git(self.author, "push", "--quiet", "--force", "origin", f"{branch}:{branch}")
        return git(self.author, "rev-parse", "HEAD")

    def land(self, branch_tip: str) -> str:
        """Merge a snapshot into origin's main the way the queue would."""
        git(self.gate, "fetch", "--quiet", "origin")
        git(self.gate, "switch", "--quiet", "--detach", "origin/main")
        git(self.gate, "merge", "--quiet", "--no-ff", "-m", "land", branch_tip)
        merge = git(self.gate, "rev-parse", "HEAD")
        git(self.gate, "push", "--quiet", "origin", "HEAD:main")
        return merge

    def entry(self, branch: str, **fields) -> BranchEntry:
        values = dict(
            repo="proj", branch=branch, target="main", session="s",
            registered_at="t", registered_by="m", state="active",
        )
        values.update(fields)
        return BranchEntry(**values)

    def run_collect(self, entries, previous=None, arrivals=None):
        tips = fetch_tips(self.gate, [e.branch for e in entries])
        landing_tip = git(self.gate, "rev-parse", "origin/main")
        return collect(
            self.gate, entries, tips, landing_tip,
            previous=previous or {}, arrivals=arrivals or {},
            now=NOW, max_staleness=DAY,
        )

    def test_a_fresh_branch_is_a_candidate(self) -> None:
        tip = self.push_branch("a", "f1")
        result = self.run_collect([self.entry("a")])
        self.assertEqual(result.candidates, [Candidate("a", tip, NOW)])
        self.assertEqual(result.ineligible, [])

    def test_candidates_come_in_arrival_order(self) -> None:
        a = self.push_branch("a", "fa")
        b = self.push_branch("b", "fb")
        arrivals = {("b", b): NOW - timedelta(minutes=5), ("a", a): NOW - timedelta(minutes=1)}
        result = self.run_collect([self.entry("a"), self.entry("b")], arrivals=arrivals)
        self.assertEqual([c.branch for c in result.candidates], ["b", "a"])
        self.assertEqual(result.arrivals[("a", a)], NOW - timedelta(minutes=1))

    def test_an_unmoved_branch_is_no_request(self) -> None:
        tip = self.push_branch("a", "f1")
        result = self.run_collect([self.entry("a")], previous={("a", "t"): tip})
        self.assertEqual((result.candidates, result.ineligible), ([], []))

    def test_a_snapshot_already_on_the_landing_branch_is_no_request(self) -> None:
        tip = self.push_branch("a", "f1")
        self.land(tip)
        result = self.run_collect([self.entry("a")])
        self.assertEqual(result.candidates, [])
        self.assertEqual(result.already_landed, {"a": tip})

    def test_r1_a_rebased_branch_is_ineligible(self) -> None:
        first = self.push_branch("a", "f1")
        rebased = self.push_branch("a", "f2")  # restarted from main: first is not an ancestor
        result = self.run_collect([self.entry("a")], previous={("a", "t"): first})
        self.assertEqual(result.candidates, [])
        self.assertEqual([(i.branch, i.snapshot, i.rule) for i in result.ineligible], [("a", rebased, "R1")])

    def test_r1_a_fast_forward_is_eligible(self) -> None:
        first = self.push_branch("a", "f1")
        git(self.author, "switch", "--quiet", "a")
        self.commit(self.author, "f2")
        git(self.author, "push", "--quiet", "origin", "a")
        result = self.run_collect([self.entry("a")], previous={("a", "t"): first})
        self.assertEqual([c.branch for c in result.candidates], ["a"])

    def test_r2_the_next_snapshot_must_contain_the_landing_merge(self) -> None:
        first = self.push_branch("a", "f1")
        merge = self.land(first)
        git(self.author, "switch", "--quiet", "a")
        self.commit(self.author, "f2")
        git(self.author, "push", "--quiet", "origin", "a")
        landed = self.entry("a", last_landed=(first, merge))
        result = self.run_collect([landed], previous={("a", "t"): first})
        self.assertEqual([i.rule for i in result.ineligible], ["R2"])
        self.assertIn("merge", result.ineligible[0].reason)
        # After merging the landing branch back, it is eligible.
        git(self.author, "fetch", "--quiet", "origin")
        git(self.author, "merge", "--quiet", "--no-edit", "origin/main")
        git(self.author, "push", "--quiet", "origin", "a")
        result = self.run_collect([landed], previous={("a", "t"): first})
        self.assertEqual([c.branch for c in result.candidates], ["a"])

    def test_r3_a_first_landing_on_a_stale_base_is_ineligible(self) -> None:
        self.when = NOW - DAY - timedelta(hours=2)
        old_base = self.commit(self.gate, "old-main")
        git(self.gate, "push", "--quiet", "origin", "HEAD:main")
        self.push_branch("a", "f1", base=old_base)
        self.when = NOW - timedelta(minutes=10)
        self.commit(self.gate, "new-main")
        git(self.gate, "push", "--quiet", "origin", "HEAD:main")
        result = self.run_collect([self.entry("a")])
        self.assertEqual([i.rule for i in result.ineligible], ["R3"])

    def test_r3_does_not_apply_after_a_first_landing(self) -> None:
        self.when = NOW - DAY - timedelta(hours=2)
        first = self.push_branch("a", "f1")
        merge = self.land(first)
        git(self.author, "fetch", "--quiet", "origin")
        git(self.author, "switch", "--quiet", "a")
        git(self.author, "merge", "--quiet", "--no-edit", "origin/main")
        self.commit(self.author, "f2")
        git(self.author, "push", "--quiet", "origin", "a")
        result = self.run_collect([self.entry("a", last_landed=(first, merge))], previous={("a", "t"): first})
        self.assertEqual([c.branch for c in result.candidates], ["a"])

    def test_a_closed_branch_requests_only_its_closing_tip(self) -> None:
        closing = self.push_branch("a", "f1")
        git(self.author, "switch", "--quiet", "a")
        self.commit(self.author, "after-close")
        git(self.author, "push", "--quiet", "origin", "a")
        result = self.run_collect([self.entry("a", state="closed", closed_tip=closing)])
        self.assertEqual(result.candidates, [Candidate("a", closing, NOW)])

    def test_a_closed_branch_whose_tip_was_handled_is_no_request(self) -> None:
        closing = self.push_branch("a", "f1")
        result = self.run_collect(
            [self.entry("a", state="closed", closed_tip=closing)], previous={("a", "t"): closing}
        )
        self.assertEqual((result.candidates, result.ineligible), ([], []))

    def test_a_deleted_remote_branch_is_no_request(self) -> None:
        self.push_branch("a", "f1")
        git(self.author, "push", "--quiet", "origin", "--delete", "a")
        result = self.run_collect([self.entry("a")])
        self.assertEqual((result.candidates, result.ineligible), ([], []))

    def test_a_closing_tip_the_clone_lacks_is_reported_not_fatal(self) -> None:
        closing = self.push_branch("gone", "fg")
        git(self.author, "push", "--quiet", "origin", "--delete", "gone")
        other = self.push_branch("b", "fb")
        result = self.run_collect(
            [self.entry("gone", state="closed", closed_tip=closing), self.entry("b")],
            previous={("gone", "t"): git(self.gate, "rev-parse", "origin/main")},
        )
        self.assertEqual(result.missing, {"gone": closing})
        self.assertEqual([c.snapshot for c in result.candidates], [other])
        # Fetching it by id brings it back for the next round.
        self.assertEqual(fetch_commits(self.gate, [closing]), [])
        result = self.run_collect([self.entry("gone", state="closed", closed_tip=closing)])
        self.assertEqual([c.snapshot for c in result.candidates], [closing])

    def test_a_stale_tip_ref_does_not_block_a_nested_branch(self) -> None:
        self.push_branch("a", "fa")
        fetch_tips(self.gate, ["a"])
        git(self.author, "push", "--quiet", "origin", "--delete", "a")
        git(self.author, "switch", "--quiet", "--detach")
        git(self.author, "branch", "--quiet", "-D", "a")
        nested = self.push_branch("a/b", "fab")
        self.assertEqual(fetch_tips(self.gate, ["a/b"]), {"a/b": nested})

    def test_a_reregistered_branch_is_not_judged_against_its_earlier_life(self) -> None:
        first = self.push_branch("a", "f1")
        fresh = self.push_branch("a", "f2")  # re-created from main after deletion
        result = self.run_collect(
            [self.entry("a", registered_at="later")], previous={("a", "t"): first}
        )
        self.assertEqual([c.snapshot for c in result.candidates], [fresh])

    def test_a_shallow_clone_is_refused(self) -> None:
        shallow = self.scratch.root / "shallow"
        git(self.scratch.root, "clone", "--quiet", "--depth=1",
            f"file://{self.scratch.root / 'origins' / 'proj.git'}", str(shallow))
        with self.assertRaises(CollectError):
            collect(shallow, [], {}, git(shallow, "rev-parse", "HEAD"), previous={}, arrivals={},
                    now=NOW, max_staleness=DAY)

    def test_fetch_tips_ignores_unregistered_branches(self) -> None:
        a = self.push_branch("a", "fa")
        self.push_branch("other", "fo")
        self.assertEqual(fetch_tips(self.gate, ["a", "missing"]), {"a": a})


if __name__ == "__main__":
    unittest.main()


class CollectGuardTest(unittest.TestCase):
    """The gate checkout is checked before the queue fetches into it."""

    setUp = CollectTest.setUp

    def plant(self) -> Path:
        ran = self.scratch.root / "fsmonitor-ran"
        with open(self.gate / ".git" / "config", "a") as config:
            config.write(f"[core]\n\tfsmonitor = touch {ran}\n")
        return ran

    def test_fetch_tips_refuses_a_planted_key(self) -> None:
        ran = self.plant()
        with self.assertRaises(CollectError) as caught:
            fetch_tips(self.gate, ["main"])
        self.assertIn("core.fsmonitor", str(caught.exception))
        self.assertFalse(ran.exists())

    def test_fetch_commits_refuses_a_planted_key(self) -> None:
        ran = self.plant()
        with self.assertRaises(CollectError) as caught:
            fetch_commits(self.gate, ["e" * 40])
        self.assertIn("core.fsmonitor", str(caught.exception))
        self.assertFalse(ran.exists())
