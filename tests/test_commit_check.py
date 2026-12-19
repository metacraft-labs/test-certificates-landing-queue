"""The check of the commits the queue makes without hooks (the landing
policy's "no write skips a hook").

Batch merge, completion and regeneration commits are made with git's
plumbing (``merge-tree``, ``write-tree``, ``commit-tree``), where no hook
can run. Each is checked against ``git merge-tree`` of its parents, the
previous merge and the snapshot its owner pushed with hooks, and the check
is recorded with the landing. Real repositories throughout (see
``gitfixture``). The wrong commits are made for real, with the same
plumbing and a wrong tree; one test injects a fault into the completion
step (``mock.patch`` of ``_complete_derived``), because no real input makes
the queue build a wrong completion, and the test is that the queue then
refuses its own commit instead of landing it.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import subprocess

from gitfixture import git_env
from test_batch import BatchFixture

from landing_queue import batch as batch_module
from landing_queue.batch import (
    CommitCheckError, build_batch, check_merge_commit, check_regeneration, merge_commit,
)
from landing_queue.derived import DerivedSettings

DERIVED = DerivedSettings(("index.txt",), ("true",), ())


def git(cwd: Path, *args: str, env: dict[str, str] | None = None, input: str | None = None,
        check: bool = True) -> str:
    """Run git in ``cwd``; its stripped standard output. Unlike the
    fixture's, it takes an index file, standard input, and a failing exit
    (``merge-tree`` exits 1 for a conflicted merge, and still prints the
    tree)."""
    done = subprocess.run(["git", *args], cwd=cwd, input=input if input is not None else "",
                          capture_output=True, text=True,
                          env={**git_env(), **(env or {})})
    if check and done.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {done.stderr}")
    return done.stdout.strip()


class CommitCheckFixture(BatchFixture):
    def tree_with(self, commit: str, files: dict[str, str | None]) -> str:
        """``commit``'s tree with ``files`` written (``None`` removes one)."""
        with tempfile.TemporaryDirectory(dir=self.scratch.root) as directory:
            env = {"GIT_INDEX_FILE": str(Path(directory) / "index")}
            git(self.gate, "read-tree", commit, env=env)
            for path, text in files.items():
                if text is None:
                    git(self.gate, "update-index", "--force-remove", "--", path, env=env)
                    continue
                blob = git(self.gate, "hash-object", "-w", "--stdin", input=text)
                git(self.gate, "update-index", "--add", "--cacheinfo",
                    f"100644,{blob},{path}", env=env)
            return git(self.gate, "write-tree", env=env)

    def raw_merge(self, parent: str, snapshot: str, tree: str, message: str = "m\n") -> str:
        return git(self.gate, "commit-tree", "-p", parent, "-p", snapshot, "-m", message, tree)

    def blob(self, commit: str, path: str) -> str:
        return git(self.gate, "rev-parse", f"{commit}:{path}")


class MergeCheckTest(CommitCheckFixture):
    def test_a_batch_of_three_records_a_matching_check_per_commit(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        b = self.branch("b", {"b.txt": "b\n"})
        c = self.branch("c", {"c.txt": "c\n"})
        built = self.build([self.candidate("a", a), self.candidate("b", b, 1),
                            self.candidate("c", c, 2)])
        self.assertEqual(len(built.merged), 3)
        previous = self.base
        for merged in built.merged:
            check = check_merge_commit(self.gate, merged.merge, None)
            self.assertEqual((check.parent, check.snapshot), (previous, merged.snapshot))
            self.assertEqual(check.merge_tree, check.tree)
            self.assertEqual(check.completed, ())
            self.assertIn(f"merge-tree {check.tree}", check.lines())
            previous = merged.merge

    def test_a_completion_commit_names_its_completed_paths(self) -> None:
        a = self.branch("a", {"index.txt": "from a\n", "a.txt": "a\n"})
        b = self.branch("b", {"index.txt": "from b\n", "b.txt": "b\n"})
        built = self.build([self.candidate("a", a), self.candidate("b", b, 1)], derived=DERIVED)
        self.assertEqual(len(built.merged), 2, built.left_out)
        second = built.merged[1].merge
        check = check_merge_commit(self.gate, second, DERIVED)
        self.assertEqual(check.completed, ("index.txt",))
        self.assertNotEqual(check.merge_tree, check.tree)
        self.assertEqual(self.blob(second, "index.txt"), self.blob(built.merged[0].merge,
                                                                    "index.txt"))

    def test_a_tree_one_file_off_is_refused_and_never_returned(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        right = git(self.gate, "merge-tree", "--write-tree", self.base, a).split()[0]
        wrong = self.tree_with(right, {"extra.txt": "slipped in\n"})
        with self.assertRaises(CommitCheckError) as caught:
            merge_commit(self.gate, self.base, a, wrong, "a", "main", "s", DERIVED)
        self.assertIn("extra.txt", str(caught.exception))
        self.assertIn("not a derived path", str(caught.exception))
        merge_commit(self.gate, self.base, a, right, "a", "main", "s", DERIVED)  # control

    def test_a_completion_taking_a_non_derived_path_from_the_first_parent_is_refused(self):
        a = self.branch("a", {"code.txt": "from a\n"})
        b = self.branch("b", {"code.txt": "from b\n"})
        first = self.build([self.candidate("a", a)]).merged[0].merge
        conflicted = git(self.gate, "merge-tree", "--write-tree", first, b, check=False)
        tree = self.tree_with(conflicted.split()[0], {"code.txt": "from a\n"})
        with self.assertRaises(CommitCheckError) as caught:
            check_merge_commit(self.gate, self.raw_merge(first, b, tree), DERIVED)
        self.assertIn("code.txt", str(caught.exception))

    def test_a_completion_whose_derived_path_is_not_the_first_parent_s_is_refused(self):
        a = self.branch("a", {"index.txt": "from a\n"})
        b = self.branch("b", {"index.txt": "from b\n"})
        first = self.build([self.candidate("a", a)]).merged[0].merge
        conflicted = git(self.gate, "merge-tree", "--write-tree", first, b, check=False)
        for content in ("from b\n", "something else\n"):
            tree = self.tree_with(conflicted.split()[0], {"index.txt": content})
            with self.assertRaises(CommitCheckError, msg=content):
                check_merge_commit(self.gate, self.raw_merge(first, b, tree), DERIVED)
        # The batch tip may hold new content there: the regeneration.
        tree = self.tree_with(conflicted.split()[0], {"index.txt": "regenerated\n"})
        check = check_merge_commit(self.gate, self.raw_merge(first, b, tree), DERIVED, tip=True)
        self.assertEqual(check.regenerated, ("index.txt",))

    def test_a_derived_path_that_did_not_conflict_is_not_a_completion(self) -> None:
        a = self.branch("a", {"index.txt": "from a\n"})
        right = git(self.gate, "merge-tree", "--write-tree", self.base, a).split()[0]
        # index.txt merged cleanly; the commit holds the first parent's
        # (none) instead of the merge's: not a completion, since it did not
        # conflict.
        stale = self.tree_with(right, {"index.txt": None})
        with self.assertRaises(CommitCheckError):
            check_merge_commit(self.gate, self.raw_merge(self.base, a, stale), DERIVED)

    def test_a_commit_that_is_not_a_merge_is_refused(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        with self.assertRaises(CommitCheckError):
            check_merge_commit(self.gate, a, DERIVED)

    def test_a_wrong_completion_stops_the_batch_and_bounces_no_one(self) -> None:
        a = self.branch("a", {"index.txt": "from a\n", "a.txt": "a\n"})
        b = self.branch("b", {"index.txt": "from b\n", "b.txt": "b\n"})
        real = batch_module._complete_derived

        def from_the_snapshot(checkout, tip, merged):  # a completion taking the wrong side
            tree = real(checkout, tip, merged)
            return self.tree_with(tree, {"index.txt": "from b\n"}) if tree else tree

        with mock.patch.object(batch_module, "_complete_derived", from_the_snapshot):
            with self.assertRaises(CommitCheckError):
                build_batch(self.gate, self.base, [self.candidate("a", a),
                                                   self.candidate("b", b, 1)],
                            self.sessions, landing_branch="main", batch_max=4,
                            cache_dir=self.cache, derived=DERIVED)


class RegenerationCheckTest(CommitCheckFixture):
    def setUp(self) -> None:
        super().setUp()
        a = self.branch("a", {"a.txt": "a\n"})
        self.tip = self.build([self.candidate("a", a)]).merged[0].merge
        self.parents_of_tip = git(self.gate, "rev-parse", f"{self.tip}^@").split()
        self.message = git(self.gate, "log", "-1", "--format=%B", self.tip) + "\n"

    def amend(self, files, parents=None, message=None) -> str:
        tree = self.tree_with(self.tip, files)
        args = ["commit-tree", tree]
        for parent in parents or self.parents_of_tip:
            args += ["-p", parent]
        return git(self.gate, *args, "-F", "-", input=message or self.message)

    def test_a_regeneration_of_derived_paths_passes(self) -> None:
        amended = self.amend({"index.txt": "regenerated\n"})
        self.assertEqual(check_regeneration(self.gate, self.tip, amended, DERIVED),
                         ("index.txt",))
        self.assertEqual(check_merge_commit(self.gate, amended, DERIVED, tip=True).regenerated,
                         ("index.txt",))

    def test_a_regeneration_that_changes_an_undeclared_path_is_refused(self) -> None:
        amended = self.amend({"index.txt": "regenerated\n", "a.txt": "changed\n"})
        with self.assertRaises(CommitCheckError) as caught:
            check_regeneration(self.gate, self.tip, amended, DERIVED)
        self.assertIn("a.txt", str(caught.exception))

    def test_a_regeneration_that_changes_the_parents_or_message_is_refused(self) -> None:
        for amended in (self.amend({"index.txt": "r\n"}, parents=[self.parents_of_tip[0]]),
                        self.amend({"index.txt": "r\n"}, message="another message\n")):
            with self.assertRaises(CommitCheckError):
                check_regeneration(self.gate, self.tip, amended, DERIVED)


if __name__ == "__main__":
    unittest.main()
