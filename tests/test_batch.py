"""A batch: candidates merged --no-ff onto the landing tip, conflicts left out.

Uses real git repositories (see ``gitfixture``); nothing is mocked. The
submodule tests use real bare repositories as the submodules' remotes,
reached over the file transport, which the code under test refuses unless
told otherwise (``allow_file_urls``), exactly because a candidate's
``.gitmodules`` is untrusted.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.batch import BatchError, build_batch, resolve_submodule_url
from landing_queue.collect import Candidate

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


class BatchTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.gate = self.scratch.clone("proj", self.scratch.root / "gate")
        self.base = git(self.seed, "rev-parse", "main")
        self.cache = self.scratch.root / "cache"
        self.sessions: dict[str, str] = {}

    # --- helpers -------------------------------------------------------------

    def branch(self, name: str, files: dict[str, str], start: str | None = None) -> str:
        """Push branch ``name`` with one commit writing ``files``; return its id."""
        git(self.seed, "switch", "--quiet", "-C", name, start or self.base)
        for path, text in files.items():
            target = self.seed / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", f"work on {name}")
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.gate, "fetch", "--quiet", "origin", f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}@mgr"
        return git(self.seed, "rev-parse", "HEAD")

    def candidate(self, name: str, snapshot: str, minute: int = 0) -> Candidate:
        return Candidate(branch=name, snapshot=snapshot,
                         arrived_at=T0.replace(minute=minute))

    def build(self, candidates, batch_max: int = 4, **kwargs):
        return build_batch(
            self.gate, self.base, candidates, self.sessions, landing_branch="main",
            batch_max=batch_max, cache_dir=self.cache, **kwargs,
        )

    def parents(self, commit: str) -> list[str]:
        return git(self.gate, "rev-list", "--parents", "-n", "1", commit).split()[1:]

    def show(self, commit: str, path: str) -> str:
        return git(self.gate, "show", f"{commit}:{path}")

    # --- tests ---------------------------------------------------------------

    def test_no_candidates_leaves_the_tip(self) -> None:
        batch = self.build([])
        self.assertEqual((batch.base, batch.tip, batch.merged, batch.left_out, batch.rest),
                         (self.base, self.base, (), (), ()))

    def test_one_candidate_is_merged_no_ff(self) -> None:
        snap = self.branch("a", {"a.txt": "a\n"})
        batch = self.build([self.candidate("a", snap)])
        self.assertEqual(len(batch.merged), 1)
        merged = batch.merged[0]
        self.assertEqual((merged.branch, merged.snapshot, merged.merge), ("a", snap, batch.tip))
        # Fast-forwardable, yet a merge commit: base first, the snapshot second,
        # whose own id is kept.
        self.assertEqual(self.parents(batch.tip), [self.base, snap])
        self.assertEqual(self.show(batch.tip, "a.txt"), "a")
        message = git(self.gate, "log", "-1", "--format=%B", batch.tip)
        for part in ("'a'", snap, "host:a@mgr", "main"):
            self.assertIn(part, message)

    def test_first_parent_history_is_the_sequence_of_landings(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        b = self.branch("b", {"b.txt": "b\n"})
        c = self.branch("c", {"c.txt": "c\n"})
        batch = self.build([self.candidate("a", a), self.candidate("b", b), self.candidate("c", c)])
        merges = [m.merge for m in batch.merged]
        self.assertEqual([m.branch for m in batch.merged], ["a", "b", "c"])
        chain = git(self.gate, "rev-list", "--first-parent", f"{self.base}..{batch.tip}").split()
        self.assertEqual(chain, list(reversed(merges)))
        self.assertEqual(self.parents(merges[1]), [merges[0], b])
        for path in ("a.txt", "b.txt", "c.txt"):
            self.assertTrue(self.show(batch.tip, path))

    def test_a_conflict_with_the_tip_is_left_out(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        self.base = self.scratch.commit_on_origin("proj", "shared.txt", "landing\n")
        git(self.gate, "fetch", "--quiet", "origin")
        bad = self.branch("bad", {"shared.txt": "candidate\n"}, start=git(self.seed, "rev-parse", "main~1"))
        good = self.branch("good", {"g.txt": "g\n"})
        batch = self.build([self.candidate("bad", bad), self.candidate("good", good, 1)])
        self.assertEqual([m.branch for m in batch.merged], ["good"])
        self.assertEqual(len(batch.left_out), 1)
        out = batch.left_out[0]
        self.assertEqual((out.branch, out.snapshot, out.reason), ("bad", bad, "conflict"))
        self.assertIn("shared.txt", out.paths)
        self.assertEqual(self.parents(batch.tip), [self.base, good])

    def test_a_conflict_with_an_earlier_candidate_is_left_out(self) -> None:
        a = self.branch("a", {"x.txt": "from a\n"})
        b = self.branch("b", {"x.txt": "from b\n"})
        c = self.branch("c", {"c.txt": "c\n"})
        batch = self.build([self.candidate("a", a), self.candidate("b", b), self.candidate("c", c)])
        self.assertEqual([m.branch for m in batch.merged], ["a", "c"])
        self.assertEqual([(o.branch, o.reason, o.paths) for o in batch.left_out],
                         [("b", "conflict", ("x.txt",))])
        self.assertEqual(self.parents(batch.tip), [batch.merged[0].merge, c])

    def test_batch_max_counts_merged_candidates(self) -> None:
        a = self.branch("a", {"x.txt": "a\n"})
        b = self.branch("b", {"x.txt": "b\n"})  # conflicts with a: takes no slot
        c = self.branch("c", {"c.txt": "c\n"})
        d = self.branch("d", {"d.txt": "d\n"})
        cands = [self.candidate(n, s) for n, s in (("a", a), ("b", b), ("c", c), ("d", d))]
        batch = self.build(cands, batch_max=2)
        self.assertEqual([m.branch for m in batch.merged], ["a", "c"])
        self.assertEqual([o.branch for o in batch.left_out], ["b"])
        self.assertEqual([r.branch for r in batch.rest], ["d"])

    def test_batch_max_must_be_positive(self) -> None:
        with self.assertRaises(BatchError):
            self.build([], batch_max=0)

    def test_the_checkout_is_untouched(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        (self.gate / "local.txt").write_text("untracked\n")
        head = git(self.gate, "rev-parse", "HEAD")
        status = git(self.gate, "status", "--porcelain", "--untracked-files=all")
        hook = self.gate / ".git" / "hooks" / "pre-merge-commit"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        batch = self.build([self.candidate("a", a)])
        self.assertEqual(len(batch.merged), 1)
        self.assertEqual(git(self.gate, "rev-parse", "HEAD"), head)
        self.assertEqual(git(self.gate, "status", "--porcelain", "--untracked-files=all"), status)
        self.assertEqual(git(self.gate, "for-each-ref", "--format=%(refname)", "refs/heads"), "refs/heads/main")

    def test_a_base_that_is_not_a_commit_is_an_error(self) -> None:
        with self.assertRaises(BatchError):
            build_batch(self.gate, "0" * 40, [], {}, landing_branch="main", batch_max=4,
                        cache_dir=self.cache)

    def test_a_snapshot_the_clone_lacks_is_an_error(self) -> None:
        with self.assertRaises(BatchError):
            self.build([self.candidate("a", "1" * 40)])

    def test_the_session_may_be_unknown(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        del self.sessions["a"]
        batch = self.build([self.candidate("a", a)])
        self.assertIn("unknown", git(self.gate, "log", "-1", "--format=%B", batch.tip))


class SubmoduleTest(BatchTest):
    """Policy §3.2: a candidate's submodule pins must already be published."""

    def setUp(self) -> None:
        super().setUp()
        self.sub_origin = self.scratch.origin("sub")
        self.sub_seed = self.scratch.seed("sub")
        self.published = git(self.sub_seed, "rev-parse", "main")
        # The landing branch carries submodule "sub" at a published commit.
        git(self.seed, "switch", "--quiet", "main")
        self.write_gitmodules(self.seed, "../sub.git")
        self.set_gitlink(self.seed, "sub", self.published)
        git(self.seed, "commit", "--quiet", "-m", "add sub")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")

    def write_gitmodules(self, repo: Path, url: str, path: str = "sub") -> None:
        (repo / ".gitmodules").write_text(f'[submodule "{path}"]\n\tpath = {path}\n\turl = {url}\n')
        git(repo, "add", ".gitmodules")

    def set_gitlink(self, repo: Path, path: str, commit: str) -> None:
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{commit},{path}")

    def sub_commit(self, push: bool) -> str:
        git(self.sub_seed, "commit", "--quiet", "--allow-empty", "-m", "sub work")
        commit = git(self.sub_seed, "rev-parse", "HEAD")
        if push:
            git(self.sub_seed, "push", "--quiet", "origin", "main")
        return commit

    def pin_branch(self, name: str, commit: str, url: str | None = None, path: str = "sub") -> str:
        git(self.seed, "switch", "--quiet", "-C", name, self.base)
        if url is not None:
            self.write_gitmodules(self.seed, url, path)
        self.set_gitlink(self.seed, path, commit)
        git(self.seed, "commit", "--quiet", "-m", f"pin {name}")
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.gate, "fetch", "--quiet", "origin", f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}@mgr"
        return git(self.seed, "rev-parse", "HEAD")

    def build(self, candidates, batch_max: int = 4, **kwargs):
        kwargs.setdefault("allow_file_urls", True)
        return super().build(candidates, batch_max, **kwargs)

    def test_a_published_pin_is_merged(self) -> None:
        snap = self.pin_branch("ok", self.sub_commit(push=True))
        batch = self.build([self.candidate("ok", snap)])
        self.assertEqual([m.branch for m in batch.merged], ["ok"])

    def test_an_unpublished_pin_is_left_out(self) -> None:
        commit = self.sub_commit(push=False)
        snap = self.pin_branch("bad", commit)
        other = self.branch("other", {"o.txt": "o\n"})
        batch = self.build([self.candidate("bad", snap), self.candidate("other", other, 1)])
        self.assertEqual([m.branch for m in batch.merged], ["other"])
        self.assertEqual([(o.branch, o.reason, o.paths) for o in batch.left_out],
                         [("bad", "unpublished-submodule", ("sub",))])
        self.assertIn(commit, batch.left_out[0].detail)

    def test_a_pin_reachable_only_from_a_deleted_branch_is_unpublished(self) -> None:
        commit = self.sub_commit(push=False)
        git(self.sub_seed, "push", "--quiet", "origin", f"{commit}:refs/heads/tmp")
        snap = self.pin_branch("bad", commit)
        # Published while tmp exists, so the cache holds the commit...
        self.assertEqual(len(self.build([self.candidate("bad", snap)]).merged), 1)
        # ...but holding it is not being published.
        git(self.sub_seed, "push", "--quiet", "origin", ":refs/heads/tmp")
        batch = self.build([self.candidate("bad", snap)])
        self.assertEqual([o.reason for o in batch.left_out], ["unpublished-submodule"])

    def test_a_pin_on_a_tag_is_published(self) -> None:
        commit = self.sub_commit(push=False)
        git(self.sub_seed, "tag", "v1", commit)
        git(self.sub_seed, "push", "--quiet", "origin", "v1")
        snap = self.pin_branch("tagged", commit)
        self.assertEqual([m.branch for m in self.build([self.candidate("tagged", snap)]).merged],
                         ["tagged"])

    def test_an_unchanged_pin_is_not_checked(self) -> None:
        # The landing branch's own pin points at nothing published; only
        # what a candidate changes is the candidate's to answer for.
        git(self.sub_origin, "update-ref", "-d", "refs/heads/main")
        snap = self.branch("plain", {"p.txt": "p\n"})
        batch = self.build([self.candidate("plain", snap)])
        self.assertEqual([m.branch for m in batch.merged], ["plain"])

    def test_a_new_submodule_with_an_absolute_url(self) -> None:
        other = self.scratch.origin("other")
        commit = git(self.scratch.seed("other"), "rev-parse", "main")
        git(self.seed, "switch", "--quiet", "-C", "new", self.base)
        (self.seed / ".gitmodules").write_text(
            '[submodule "sub"]\n\tpath = sub\n\turl = ../sub.git\n'
            f'[submodule "lib/other"]\n\tpath = lib/other\n\turl = {other}\n'
        )
        git(self.seed, "add", ".gitmodules")
        self.set_gitlink(self.seed, "lib/other", commit)
        git(self.seed, "commit", "--quiet", "-m", "add other")
        git(self.seed, "push", "--quiet", "origin", "new")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/new:refs/remotes/origin/new")
        self.sessions["new"] = "s"
        snap = git(self.seed, "rev-parse", "HEAD")
        self.assertEqual([m.branch for m in self.build([self.candidate("new", snap)]).merged], ["new"])

    def test_a_gitlink_without_a_url_is_left_out(self) -> None:
        snap = self.pin_branch("nourl", self.published, path="stray")
        batch = self.build([self.candidate("nourl", snap)])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("unpublished-submodule", ("stray",))])
        self.assertIn(".gitmodules", batch.left_out[0].detail)

    def test_an_option_shaped_url_is_left_out(self) -> None:
        snap = self.pin_branch("evil", self.sub_commit(push=True), url="--upload-pack=touch /tmp/x")
        batch = self.build([self.candidate("evil", snap)])
        self.assertEqual([o.reason for o in batch.left_out], ["unpublished-submodule"])

    def test_file_urls_are_refused_unless_allowed(self) -> None:
        snap = self.pin_branch("ok", self.sub_commit(push=True))
        batch = self.build([self.candidate("ok", snap)], allow_file_urls=False)
        # The remote cannot be read, which is no verdict on the candidate:
        # postponed to a later round, not bounced.
        self.assertEqual(batch.merged, ())
        self.assertEqual(batch.left_out, ())
        self.assertEqual([p.branch for p in batch.postponed], ["ok"])
        self.assertTrue(batch.postponed[0].detail)

    def test_an_unreachable_submodule_remote_postpones(self) -> None:
        snap = self.pin_branch("gone", self.published, url=str(self.scratch.root / "nowhere.git"))
        other = self.branch("other", {"o.txt": "o\n"})
        batch = self.build([self.candidate("gone", snap), self.candidate("other", other, 1)])
        self.assertEqual([m.branch for m in batch.merged], ["other"])
        self.assertEqual([p.branch for p in batch.postponed], ["gone"])


class ResolveUrlTest(unittest.TestCase):
    def test_relative_urls(self) -> None:
        cases = [
            ("https://h.example/org/proj.git", "../sub.git", "https://h.example/org/sub.git"),
            ("https://h.example/org/proj.git", "./sub.git", "https://h.example/org/proj.git/sub.git"),
            ("https://h.example/org/proj", "../../other/sub", "https://h.example/other/sub"),
            ("git@h.example:org/proj.git", "../sub.git", "git@h.example:org/sub.git"),
            ("/srv/git/proj.git", "../sub.git", "/srv/git/sub.git"),
            ("https://h.example/org/proj.git/", "../sub.git", "https://h.example/org/sub.git"),
        ]
        for base, url, expected in cases:
            with self.subTest(base=base, url=url):
                self.assertEqual(resolve_submodule_url(base, url), expected)

    def test_absolute_urls_are_unchanged(self) -> None:
        self.assertEqual(resolve_submodule_url("https://a/b.git", "https://c/d.git"), "https://c/d.git")


if __name__ == "__main__":
    unittest.main()
