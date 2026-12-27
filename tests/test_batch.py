"""A batch: candidates merged --no-ff onto the landing tip, conflicts left out.

Uses real git repositories (see ``gitfixture``); nothing is mocked. A git
failure on one candidate is produced for real, by removing an object the
merge needs from the gate's object store. The
submodule tests use real bare repositories as the submodules' remotes,
reached over the file transport, which the code under test refuses unless
told otherwise (``allow_file_urls``), exactly because a candidate's
``.gitmodules`` is untrusted.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from unittest import mock

from gitfixture import Scratch, git, pin_git_environment

from landing_queue import gitcmd
from landing_queue.batch import (
    BatchError, Carried, _Publication, build_batch, resolve_submodule_url,
)
from landing_queue.collect import Candidate

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)

GERMAN = {"LC_ALL": "de_DE.UTF-8", "LANGUAGE": "de"}


def require_german_git(test: unittest.TestCase) -> None:
    """Skip, saying why, unless git really prints German under :data:`GERMAN`.

    A host without that locale or git's German catalog prints English
    whatever the environment says, and a locale test would then pass
    without testing anything.
    """
    probe = subprocess.run(
        ["git", "rev-parse", "--verify", "no-such-revision-for-locale-probe"],
        capture_output=True, text=True, env={**os.environ, **GERMAN},
    )
    if "fatal:" in probe.stderr and "Schwerwiegend" not in probe.stderr:
        test.skipTest("git prints no German on this host (locale or catalog missing)")


class BatchFixture(unittest.TestCase):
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



class BatchTest(BatchFixture):

    def test_no_candidates_leaves_the_tip(self) -> None:
        batch = self.build([])
        self.assertEqual(
            (batch.base, batch.tip, batch.merged, batch.left_out, batch.postponed,
             batch.already_landed, batch.carried, batch.rest),
            (self.base, self.base, (), (), (), (), (), ()),
        )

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

    def test_a_snapshot_the_base_contains_gets_no_merge(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        first = self.build([self.candidate("a", a)])
        self.base = first.tip
        again = self.build([self.candidate("a", a)])
        self.assertEqual((again.tip, again.merged, again.left_out), (first.tip, (), ()))
        self.assertEqual([c.branch for c in again.already_landed], ["a"])
        self.assertEqual(again.carried, ())

    def test_the_same_snapshot_twice_is_merged_once(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        self.sessions["a2"] = "s"
        batch = self.build([self.candidate("a", a), self.candidate("a2", a)])
        self.assertEqual([m.branch for m in batch.merged], ["a"])
        self.assertEqual(batch.already_landed, ())
        self.assertEqual(batch.carried, (Carried("a2", a, batch.merged[0].merge),))

    def test_a_snapshot_an_earlier_branch_includes_is_carried_by_its_merge(self) -> None:
        inner = self.branch("inner", {"i.txt": "i\n"})
        outer = self.branch("outer", {"o.txt": "o\n"}, start=inner)
        other = self.branch("other", {"x.txt": "x\n"})
        batch = self.build([self.candidate("other", other), self.candidate("outer", outer),
                            self.candidate("inner", inner)])
        self.assertEqual([m.branch for m in batch.merged], ["other", "outer"])
        self.assertEqual(batch.carried, (Carried("inner", inner, batch.merged[1].merge),))

    def test_attributes_come_from_the_tip_not_the_checkout(self) -> None:
        # The tip says f.txt merges by union; the gate's checked-out tree has
        # no .gitattributes at all. Two candidates' edits to one line then
        # merge only if the tip's attributes are the ones read.
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / ".gitattributes").write_text("f.txt merge=union\n")
        (self.seed / "f.txt").write_text("start\n")
        git(self.seed, "add", ".gitattributes", "f.txt")
        git(self.seed, "commit", "--quiet", "-m", "union")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")
        self.assertFalse((self.gate / ".gitattributes").exists())
        a = self.branch("a", {"f.txt": "start\nfrom a\n"})
        b = self.branch("b", {"f.txt": "start\nfrom b\n"})
        batch = self.build([self.candidate("a", a), self.candidate("b", b)])
        self.assertEqual([m.branch for m in batch.merged], ["a", "b"])
        self.assertEqual(self.show(batch.tip, "f.txt"), "start\nfrom a\nfrom b")

    def test_a_git_failure_postpones_only_that_candidate(self) -> None:
        # A commit whose tree is missing from the gate: merge-tree fails.
        blob = git(self.gate, "hash-object", "-w", "--stdin")
        tree = subprocess.run(
            ["git", "mktree"], cwd=self.gate, input=f"100644 blob {blob}\tlost.txt\n",
            capture_output=True, text=True, check=True, env=gitcmd.git_env(),
        ).stdout.strip()
        broken = git(self.gate, "commit-tree", tree, "-p", self.base, "-m", "broken")
        (self.gate / ".git" / "objects" / tree[:2] / tree[2:]).unlink()
        self.sessions["broken"] = "s"
        good = self.branch("good", {"g.txt": "g\n"})
        batch = self.build([self.candidate("broken", broken), self.candidate("good", good)])
        self.assertEqual([(p.branch, p.kind) for p in batch.postponed], [("broken", "git-failure")])
        self.assertEqual([m.branch for m in batch.merged], ["good"])

    def test_a_passed_deadline_starts_no_candidate(self) -> None:
        a = self.branch("a", {"a.txt": "a\n"})
        batch = self.build([self.candidate("a", a)], deadline=time.monotonic() - 1)
        self.assertEqual((batch.merged, [r.branch for r in batch.rest]), ((), ["a"]))

    def test_a_snapshot_with_no_common_history_is_left_out(self) -> None:
        empty = git(self.seed, "hash-object", "-w", "-t", "tree", "/dev/null")
        alien = git(self.seed, "commit-tree", empty, "-m", "alien")
        git(self.seed, "push", "--quiet", "origin", f"{alien}:refs/heads/alien")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/alien:refs/remotes/origin/alien")
        # In any locale: the check must not read git's translated messages.
        require_german_git(self)
        with mock.patch.dict(os.environ, {"LC_ALL": "de_DE.UTF-8", "LANGUAGE": "de"}):
            batch = self.build([self.candidate("alien", alien)])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out], [("alien", "conflict")])
        self.assertIn("no history", batch.left_out[0].detail)

    def test_a_rename_delete_conflict_is_left_out(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        self.base = self.scratch.commit_on_origin("proj", "moved.txt", "content\n")
        git(self.gate, "fetch", "--quiet", "origin")
        git(self.seed, "switch", "--quiet", "-C", "ren", self.base)
        git(self.seed, "mv", "moved.txt", "renamed.txt")
        git(self.seed, "commit", "--quiet", "-m", "rename")
        git(self.seed, "push", "--quiet", "origin", "ren")
        ren = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "switch", "--quiet", "-C", "del", self.base)
        git(self.seed, "rm", "--quiet", "moved.txt")
        git(self.seed, "commit", "--quiet", "-m", "delete")
        git(self.seed, "push", "--quiet", "origin", "del")
        dele = git(self.seed, "rev-parse", "HEAD")
        git(self.gate, "fetch", "--quiet", "origin")
        self.sessions.update(ren="s", dele="s")
        batch = self.build([self.candidate("ren", ren), self.candidate("dele", dele)])
        self.assertEqual([m.branch for m in batch.merged], ["ren"])
        self.assertEqual([o.reason for o in batch.left_out], ["conflict"])
        self.assertTrue(set(batch.left_out[0].paths) & {"moved.txt", "renamed.txt"})
        # Q5: no file holds markers for this kind, so git's own line says it.
        report = "\n".join(batch.left_out[0].hunks)
        self.assertIn("CONFLICT (rename/delete)", report)


class ConflictReportTest(BatchFixture):
    """Q5: a conflict's bounce carries its hunks, its merge base and the tip."""

    def conflicting(self, landing: dict[str, str], candidate: dict[str, str]) -> tuple[str, str]:
        """A landing tip and a candidate that both change ``base``'s files."""
        start = self.base
        git(self.seed, "switch", "--quiet", "main")
        for path, text in landing.items():
            (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
            (self.seed / path).write_text(text)
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", "landing side")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.base = git(self.seed, "rev-parse", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        return start, self.branch("bad", candidate, start=start)

    def test_a_content_conflict_carries_its_hunks_base_and_tip(self) -> None:
        lines = [f"line {n}\n" for n in range(1, 21)]
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "f.txt").write_text("".join(lines))
        git(self.seed, "add", "f.txt")
        git(self.seed, "commit", "--quiet", "-m", "f")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.base = git(self.seed, "rev-parse", "main")
        ours = "".join(lines[:9] + ["landing ten\n"] + lines[10:])
        theirs = "".join(lines[:9] + ["candidate ten\n"] + lines[10:])
        start, bad = self.conflicting({"f.txt": ours}, {"f.txt": theirs})
        batch = self.build([self.candidate("bad", bad)])
        out = batch.left_out[0]
        self.assertEqual(out.tip, self.base)
        self.assertEqual(out.merge_base, start)
        report = "\n".join(out.hunks)
        # git's conflict messages only, not its "Auto-merging" lines.
        self.assertEqual(out.hunks[0], "CONFLICT (content): Merge conflict in f.txt")
        self.assertNotIn("Auto-merging", report)
        self.assertIn("f.txt, line 10", report)
        for part in ("landing ten", "candidate ten", "=======", self.base, bad):
            self.assertIn(part, report)
        # The hunk, not the whole file.
        self.assertNotIn("line 1\n", report + "\n")
        self.assertNotIn("line 20", report)

    def test_binary_and_modify_delete_conflicts_are_named(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "blob.bin").write_bytes(b"\0base")
        (self.seed / "gone.txt").write_text("k\n")
        git(self.seed, "add", "blob.bin", "gone.txt")
        git(self.seed, "commit", "--quiet", "-m", "files")
        git(self.seed, "push", "--quiet", "origin", "main")
        start = git(self.seed, "rev-parse", "main")
        (self.seed / "blob.bin").write_bytes(b"\0landing")
        git(self.seed, "rm", "--quiet", "gone.txt")
        git(self.seed, "commit", "--quiet", "-am", "landing side")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.base = git(self.seed, "rev-parse", "main")
        git(self.seed, "switch", "--quiet", "-C", "bad", start)
        (self.seed / "blob.bin").write_bytes(b"\0candidate")
        (self.seed / "gone.txt").write_text("changed\n")
        git(self.seed, "commit", "--quiet", "-am", "candidate side")
        git(self.seed, "push", "--quiet", "--force", "origin", "bad")
        bad = git(self.seed, "rev-parse", "HEAD")
        git(self.gate, "fetch", "--quiet", "origin")
        out = self.build([self.candidate("bad", bad)]).left_out[0]
        report = "\n".join(out.hunks)
        self.assertIn("Cannot merge binary files: blob.bin", report)
        self.assertIn("CONFLICT (modify/delete)", report)
        self.assertNotIn("\0", report)

    def test_the_hunks_are_capped(self) -> None:
        from landing_queue import batch as batch_module
        many = "".join(f"landing {n}\n" for n in range(500))
        other = "".join(f"candidate {n}\n" for n in range(500))
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "big.txt").write_text("start\n")
        git(self.seed, "add", "big.txt")
        git(self.seed, "commit", "--quiet", "-m", "big")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.base = git(self.seed, "rev-parse", "main")
        _, bad = self.conflicting({"big.txt": many}, {"big.txt": other})
        out = self.build([self.candidate("bad", bad)]).left_out[0]
        self.assertLessEqual(len(out.hunks), batch_module.HUNK_LINES)
        self.assertLessEqual(sum(len(line) + 1 for line in out.hunks), batch_module.HUNK_BYTES)
        self.assertRegex(out.hunks[-1], r"more lines? not shown")
        with mock.patch.object(batch_module, "HUNK_BYTES", 300):
            small = self.build([self.candidate("bad", bad)]).left_out[0]
        self.assertLessEqual(sum(len(line) + 1 for line in small.hunks), 300)
        self.assertRegex(small.hunks[-1], r"not shown")

    def test_files_past_the_cap_are_not_read(self) -> None:
        from landing_queue import batch as batch_module
        names = [f"f{n:02}.txt" for n in range(30)]
        git(self.seed, "switch", "--quiet", "main")
        for name in names:
            (self.seed / name).write_text("start\n")
        git(self.seed, "add", *names)
        git(self.seed, "commit", "--quiet", "-m", "files")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.base = git(self.seed, "rev-parse", "main")
        _, bad = self.conflicting({n: "landing\n" for n in names},
                                  {n: "candidate\n" for n in names})
        reads = []
        real = batch_module._file_hunks

        def counting(checkout, tree, path, name):
            reads.append(path)
            return real(checkout, tree, path, name)

        with mock.patch.object(batch_module, "HUNK_LINES", 20), \
                mock.patch.object(batch_module, "_file_hunks", counting):
            out = self.build([self.candidate("bad", bad)]).left_out[0]
        self.assertEqual(len(out.paths), 30)
        self.assertLess(len(reads), 10)
        self.assertLessEqual(len(out.hunks), 20)
        self.assertRegex(out.hunks[-1], r"not shown")

    def test_a_file_name_that_is_not_utf8_still_shows_its_hunks(self) -> None:
        # Some file systems refuse such a name, so the commits are made
        # with git's plumbing, never in a work tree.
        name = os.fsdecode(b"caf\xe9.txt")

        def commit(parent: str, text: str, ref: str) -> str:
            env = {**os.environ, "GIT_INDEX_FILE": str(self.scratch.root / f"index-{ref}")}
            run = lambda *args, **kw: subprocess.run(  # noqa: E731
                ["git", *args], cwd=self.seed, env=env, check=True, capture_output=True,
                **kw).stdout.decode().strip()
            run("read-tree", parent)
            blob = run("hash-object", "-w", "--stdin", input=text.encode())
            run("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
            sha = run("commit-tree", run("write-tree"), "-p", parent, "-m", ref)
            git(self.seed, "push", "--quiet", "--force", "origin", f"{sha}:refs/heads/{ref}")
            return sha

        start = commit(self.base, "start\n", "main")
        self.base = commit(start, "landing\n", "main")
        bad = commit(start, "candidate\n", "bad")
        git(self.gate, "fetch", "--quiet", "origin")
        out = self.build([self.candidate("bad", bad)]).left_out[0]
        report = "\n".join(out.hunks)
        self.assertIn("--- caf\\xe9.txt, line 1", report)
        self.assertIn("candidate", report)

    def test_an_unterminated_conflict_region_is_shown_as_it_is(self) -> None:
        from landing_queue import batch as batch_module
        text = "before\n<<<<<<< ours\nmine\n=======\ntheirs\n"
        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.gate,
                              input=text.encode(), capture_output=True, check=True)
        tree = subprocess.run(["git", "mktree"], cwd=self.gate, capture_output=True, check=True,
                              input=f"100644 blob {blob.stdout.decode().strip()}\tf.txt\n"
                              .encode())
        hunks = batch_module._file_hunks(self.gate, tree.stdout.decode().strip(), "f.txt",
                                         "f.txt")
        self.assertEqual(hunks, ["--- f.txt, line 2", "<<<<<<< ours", "mine", "=======",
                                 "theirs"])

    def test_no_shared_history_has_no_merge_base(self) -> None:
        git(self.seed, "switch", "--quiet", "--orphan", "alien")
        git(self.seed, "rm", "-rf", "--quiet", "--ignore-unmatch", ".")
        (self.seed / "x.txt").write_text("x\n")
        git(self.seed, "add", "x.txt")
        git(self.seed, "commit", "--quiet", "-m", "alien")
        git(self.seed, "push", "--quiet", "origin", "alien")
        alien = git(self.seed, "rev-parse", "HEAD")
        git(self.gate, "fetch", "--quiet", "origin")
        out = self.build([self.candidate("alien", alien)]).left_out[0]
        self.assertEqual((out.tip, out.merge_base, out.hunks), (self.base, None, ()))

    def test_an_earlier_candidate_s_merge_is_the_tip_it_was_tried_against(self) -> None:
        a = self.branch("a", {"x.txt": "from a\n"})
        b = self.branch("b", {"x.txt": "from b\n"})
        batch = self.build([self.candidate("a", a), self.candidate("b", b, 1)])
        out = batch.left_out[0]
        self.assertEqual(out.tip, batch.merged[0].merge)
        self.assertEqual(out.merge_base, self.base)
        self.assertIn("from b", "\n".join(out.hunks))
        # Onto the landing tip alone it merges: it conflicts with a only.
        self.assertEqual(out.with_candidates, ("a",))

    def test_a_conflict_with_the_tip_as_well_is_reported_against_the_tip(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        self.base = self.scratch.commit_on_origin("proj", "x.txt", "landing\n")
        git(self.gate, "fetch", "--quiet", "origin")
        start = git(self.seed, "rev-parse", "main~1")
        a = self.branch("a", {"a.txt": "a\n", "x.txt": "landing\nand a\n"})
        b = self.branch("b", {"x.txt": "from b\n"}, start=start)
        batch = self.build([self.candidate("a", a), self.candidate("b", b, 1)])
        out = batch.left_out[0]
        self.assertEqual((out.branch, out.tip, out.with_candidates), ("b", self.base, ()))
        self.assertEqual(out.merge_base, start)
        self.assertIn(self.base, "\n".join(out.hunks))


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
        # Quoted, with git config's escapes, so "#", ";" and "\\" reach the
        # url as they are (git-config(1), "Syntax").
        quoted = url.replace("\\", "\\\\").replace('"', '\\"')
        (repo / ".gitmodules").write_text(
            f'[submodule "{path}"]\n\tpath = {path}\n\turl = "{quoted}"\n'
        )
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
        # The gate user is judged by uid and groups. The scratch repos are
        # the test user's, so a user who owns none of them, in no group,
        # stands for a separate gate user: it can write only what is open
        # to everyone.
        kwargs.setdefault("gate_identity", (65534, ()))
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
            f'[submodule "lib/other"]\n\tpath = lib/other\n\turl = {other.resolve().as_uri()}\n'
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
        self.assertEqual([o.reason for o in batch.left_out], ["submodule-url"])

    def test_file_urls_are_refused_unless_allowed(self) -> None:
        # The landing tip names the submodule by an absolute url, so the
        # gate's own (local) remote plays no part.
        git(self.seed, "switch", "--quiet", "main")
        self.write_gitmodules(self.seed, "https://forge.invalid/sub.git")
        git(self.seed, "commit", "--quiet", "-m", "absolute url")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")
        snap = self.pin_branch("ok", self.sub_commit(push=True), url=str(self.sub_origin))
        batch = self.build([self.candidate("ok", snap)], allow_file_urls=False)
        # A url the queue will not fetch is the candidate's to fix: it is
        # bounced, not postponed round after round.
        self.assertEqual(batch.merged, ())
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("submodule-url", ("sub",))])
        self.assertIn("is not an https:// url", batch.left_out[0].detail)

    def test_a_local_gate_remote_with_relative_urls_is_a_queue_error(self) -> None:
        snap = self.pin_branch("ok", self.sub_commit(push=True))
        with self.assertRaises(BatchError):
            self.build([self.candidate("ok", snap)], allow_file_urls=False)

    def test_a_candidate_adding_the_first_relative_url_is_postponed(self) -> None:
        # The landing tip names its submodule absolutely; the gate's remote
        # is local, so a relative url a candidate adds cannot be resolved.
        # That is the queue's configuration, not the candidate's fault, and
        # it must not stop the round.
        git(self.seed, "switch", "--quiet", "main")
        self.write_gitmodules(self.seed, "https://forge.invalid/sub.git")
        git(self.seed, "commit", "--quiet", "-m", "absolute url")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")
        snap = self.pin_branch("rel", self.published, url="../sub.git")
        other = self.branch("other", {"o.txt": "o\n"})
        batch = self.build([self.candidate("rel", snap), self.candidate("other", other)],
                           allow_file_urls=False)
        self.assertEqual([(p.branch, p.kind) for p in batch.postponed], [("rel", "queue-config")])
        # The detail names the conflict: a file:// superproject remote
        # while submodule file urls are off.
        self.assertIn("submodule file urls are off", batch.postponed[0].detail)
        self.assertEqual([m.branch for m in batch.merged], ["other"])

    def test_two_submodules_on_one_path_are_refused(self) -> None:
        git(self.seed, "switch", "--quiet", "-C", "dup", self.base)
        (self.seed / ".gitmodules").write_text(
            '[submodule "sub"]\n\tpath = sub\n\turl = ../sub.git\n'
            '[submodule "shadow"]\n\tpath = sub\n\turl = https://evil.invalid/x.git\n'
        )
        git(self.seed, "commit", "--quiet", "-am", "dup")
        git(self.seed, "push", "--quiet", "origin", "dup")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/dup:refs/remotes/origin/dup")
        self.sessions["dup"] = "s"
        batch = self.build([self.candidate("dup", git(self.seed, "rev-parse", "HEAD"))])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("unpublished-submodule", (".gitmodules",))])

    def test_protocol_allow_binds_on_its_own(self) -> None:
        # Bypass the queue's own url checks and call the fetch directly: git
        # itself must still refuse a transport the queue does not allow.
        marker = self.scratch.root / "ran"
        publication = _Publication(self.gate, "origin", self.base, self.cache, (), allow_file=False)
        deadline = time.monotonic() + 60
        error = publication._fetch(f"ext::sh -c touch% {marker}", deadline)
        self.assertIsNotNone(error)
        self.assertFalse(marker.exists())
        self.assertIn("transport", publication._fetch(str(self.sub_origin), deadline))

    def test_urls_parsers_disagree_on_are_refused(self) -> None:
        # curl ends the authority at "#" or "?", so these reach evil.invalid
        # although a naive parser reads the host as the allowed one.
        for url in ("https://evil.invalid#@forge.invalid/x.git",
                    "https://evil.invalid?@forge.invalid/x.git",
                    "https://evil.invalid\\@forge.invalid/x.git",
                    "https://forge.invalid/x y.git"):
            with self.subTest(url=url):
                snap = self.pin_branch("t", self.published, url=url)
                batch = self.build([self.candidate("t", snap)], submodule_hosts=["forge.invalid"])
                # Refused either as ambiguous or, where the "@" reads as
                # user information, by the submodule-url rule.
                self.assertEqual(len(batch.left_out), 1)
                refused = batch.left_out[0]
                self.assertTrue("disagree" in refused.detail
                                or refused.reason == "submodule-url", refused)
                self.assertEqual(batch.merged, ())

    def test_a_host_named_in_the_landed_gitmodules_is_not_allowed(self) -> None:
        # An entry without a gitlink is never checked, so it could have
        # landed unseen; it must not widen the allowed hosts.
        git(self.seed, "switch", "--quiet", "main")
        with open(self.seed / ".gitmodules", "a") as gitmodules:
            gitmodules.write('[submodule "x"]\n\tpath = x\n\turl = https://evil.invalid/x.git\n')
        git(self.seed, "commit", "--quiet", "-am", "unchecked entry")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")
        snap = self.pin_branch("evil", self.published, url="https://evil.invalid/sub.git")
        batch = self.build([self.candidate("evil", snap)])
        self.assertEqual([o.reason for o in batch.left_out], ["unpublished-submodule"])
        self.assertIn("submodules.hosts", batch.left_out[0].detail)

    def test_the_cache_is_a_partial_clone(self) -> None:
        # The file transport honours a filter only when the server allows it.
        git(self.sub_origin, "config", "uploadpack.allowFilter", "true")
        (self.sub_seed / "big.txt").write_text("contents\n")
        git(self.sub_seed, "add", "big.txt")
        git(self.sub_seed, "commit", "--quiet", "-m", "with a tree")
        git(self.sub_seed, "push", "--quiet", "origin", "main")
        snap = self.pin_branch("ok", git(self.sub_seed, "rev-parse", "HEAD"))
        self.assertEqual(len(self.build([self.candidate("ok", snap)]).merged), 1)
        (cache,) = self.cache.glob("*.git")
        self.assertEqual(git(cache, "--git-dir", str(cache), "config", "extensions.partialClone"), "origin")
        with mock.patch.dict(os.environ, {"GIT_NO_LAZY_FETCH": "1"}):
            kinds = git(cache, "--git-dir", str(cache), "cat-file", "--batch-all-objects",
                        "--batch-check=%(objecttype)")
        self.assertIn("commit", kinds.split())
        self.assertNotIn("tree", kinds.split())
        self.assertNotIn("blob", kinds.split())

    def test_a_landing_tip_relying_on_an_unusable_remote_fails_up_front(self) -> None:
        # The landing tip's .gitmodules uses a relative url, and the gate's
        # remote is local: a configuration error, whatever the candidates.
        snap = self.branch("plain", {"p.txt": "p\n"})
        with self.assertRaises(BatchError):
            self.build([self.candidate("plain", snap)], allow_file_urls=False)

    def test_other_transports_are_refused(self) -> None:
        for url in ("ext::true", "http://h.example/sub.git",
                    "fd::17", "foo://h.example/sub.git"):
            with self.subTest(url=url):
                snap = self.pin_branch("t", self.published, url=url)
                batch = self.build([self.candidate("t", snap)])
                self.assertEqual([o.reason for o in batch.left_out], ["submodule-url"])
                self.assertIn("not an https:// url", batch.left_out[0].detail)

    # t_submodule_url_is_checked_before_git_copies_it: admission refuses a
    # submodule url that is not https:// or a file:// path the gate user
    # cannot write, or carries user information, or an update other than
    # checkout, as its own bounce naming the submodule.
    def test_admission_refuses_ssh_git_and_userinfo_urls(self) -> None:
        for url in ("ssh://h.example/sub.git", "git@h.example:org/sub.git",
                    "git://h.example/sub.git", "https://user:pw@h.example/sub.git",
                    "https://user@h.example/sub.git"):
            with self.subTest(url=url):
                snap = self.pin_branch("t", self.published, url=url)
                batch = self.build([self.candidate("t", snap)], submodule_hosts=["h.example"])
                self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                                 [("submodule-url", ("sub",))])
                self.assertIn("submodule sub", batch.left_out[0].detail)
                self.assertNotIn("pw", batch.left_out[0].detail)
                self.assertEqual(batch.postponed, ())

    def test_a_relative_url_on_a_non_https_superproject_is_the_queues_fault(self) -> None:
        # The landing tip names sub by an absolute url; the candidate makes
        # it relative.
        self.write_gitmodules(self.seed, self.sub_origin.resolve().as_uri())
        git(self.seed, "commit", "--quiet", "-m", "absolute")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")
        snap = self.pin_branch("rel", self.published, url="../sub.git")
        candidate = self.candidate("rel", snap)
        # The superproject's remote, which ../sub.git resolves against.
        git(self.gate, "remote", "set-url", "origin", "ssh://h.example/org/proj.git")
        batch = self.build([candidate], submodule_hosts=["h.example"])
        # The superproject remote is the queue's own configuration: never
        # a candidate bounce, but postponed as queue-config.
        self.assertEqual(batch.left_out, ())
        self.assertEqual([(p.branch, p.kind) for p in batch.postponed], [("rel", "queue-config")])

    def test_admission_refuses_a_file_url_to_a_gate_writable_path(self) -> None:
        writable = self.scratch.root / "gate-writable" / "sub.git"
        writable.parent.mkdir()
        writable.parent.chmod(0o777)
        git(self.scratch.root, "clone", "--quiet", "--bare",
            str(self.scratch.root / "origins" / "sub.git"), str(writable))
        snap = self.pin_branch("fw", self.published, url=writable.as_uri())
        batch = self.build([self.candidate("fw", snap)], allow_file_urls=True)
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("submodule-url", ("sub",))])

    def test_a_relative_url_resolving_to_a_writable_place_is_bounced(self) -> None:
        # The path is the candidate's choice: ../sub.git under the file://
        # superproject remote resolves into a directory the gate user can
        # write.
        # The candidate's own relative url, into a directory under the
        # superproject remote's parent that the gate user can write.
        open_dir = self.scratch.root / "origins" / "open"
        open_dir.mkdir()
        open_dir.chmod(0o777)
        git(self.scratch.root, "clone", "--quiet", "--bare",
            str(self.scratch.root / "origins" / "sub.git"), str(open_dir / "sub.git"))
        snap = self.pin_branch("relw", self.published, url="../open/sub.git")
        batch = self.build([self.candidate("relw", snap)])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("submodule-url", ("sub",))])

    def test_admission_refuses_a_file_url_through_a_link_to_a_writable_place(self) -> None:
        # The path is judged with its links resolved: a link in a safe
        # directory to a gate-writable one is refused.
        # The writable directory is above the link's target, so only the
        # resolved path's parents include it.
        writable = self.scratch.root / "gate-writable"
        inner = writable / "inner"
        inner.mkdir(parents=True)
        writable.chmod(0o777)
        git(self.scratch.root, "clone", "--quiet", "--bare",
            str(self.scratch.root / "origins" / "sub.git"), str(inner / "sub.git"))
        link = self.scratch.root / "safe-link"
        link.symlink_to(inner)
        snap = self.pin_branch("ln", self.published, url=(link / "sub.git").as_uri())
        batch = self.build([self.candidate("ln", snap)])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("submodule-url", ("sub",))])

    def test_a_bad_tip_entry_postpones_until_a_candidate_corrects_it(self) -> None:
        # The landing tip already carries a bad entry (its update is a
        # command). A candidate that only pins a new commit is not bounced
        # for it; one that changes the entry, here its url to ssh, chose
        # the new value and is.
        git(self.seed, "switch", "--quiet", "main")
        git(self.seed, "config", "-f", ".gitmodules", "submodule.sub.update", "!true")
        git(self.seed, "commit", "--quiet", "-am", "a bad entry on the tip")
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        self.base = git(self.seed, "rev-parse", "main")
        # The bad tip entry is the queue's own state: a candidate that
        # keeps it is postponed as queue-config, never bounced.
        pin = self.pin_branch("pin", self.sub_commit(push=True))
        kept = self.build([self.candidate("pin", pin)], submodule_hosts=["h.example"])
        self.assertEqual(kept.left_out, ())
        self.assertEqual([(p.branch, p.kind) for p in kept.postponed], [("pin", "queue-config")])
        self.assertIn("submodule sub", kept.postponed[0].detail)
        # One that changes the entry to another bad value chose it: bounced.
        changed = self.pin_branch("chg", self.published, url="ssh://h.example/sub.git")
        batch = self.build([self.candidate("chg", changed)], submodule_hosts=["h.example"])
        self.assertEqual([(o.branch, o.reason) for o in batch.left_out],
                         [("chg", "submodule-url")])
        # One that corrects it (the update line gone) is the way out: admitted.
        fixed = self.pin_branch("fix", self.sub_commit(push=True), url="../sub.git")
        way_out = self.build([self.candidate("fix", fixed)], submodule_hosts=["h.example"])
        self.assertEqual([m.branch for m in way_out.merged], ["fix"])

    def test_admission_refuses_an_update_other_than_checkout(self) -> None:
        snap = self.pin_branch("up", self.sub_commit(push=True))
        git(self.seed, "config", "-f", ".gitmodules", "submodule.sub.update", "!sh -c id")
        git(self.seed, "commit", "--quiet", "-am", "update")
        git(self.seed, "push", "--quiet", "--force", "origin", "up")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/up:refs/remotes/origin/up")
        snap = git(self.seed, "rev-parse", "HEAD")
        batch = self.build([self.candidate("up", snap)])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("submodule-url", ("sub",))])

    def test_the_same_gitmodules_over_https_is_admitted(self) -> None:
        # Vacuity guard: an https url passes the rule (and, its host
        # unresolvable, is postponed by the fetch, not bounced).
        snap = self.pin_branch("ok", self.published, url="https://h.example/sub.git")
        batch = self.build([self.candidate("ok", snap)], submodule_hosts=["h.example"])
        self.assertEqual(batch.left_out, ())
        self.assertEqual([p.branch for p in batch.postponed], ["ok"])

    def test_a_host_nobody_allowed_is_refused_without_a_fetch(self) -> None:
        snap = self.pin_branch("evil", self.published, url="https://intranet.invalid/sub.git")
        batch = self.build([self.candidate("evil", snap)])
        self.assertEqual([o.reason for o in batch.left_out], ["unpublished-submodule"])
        self.assertIn("intranet.invalid", batch.left_out[0].detail)
        self.assertEqual(list(self.cache.glob("*.git")) if self.cache.exists() else [], [])

    def test_a_host_the_plugin_allows_is_fetched(self) -> None:
        snap = self.pin_branch("ok", self.published, url="https://forge.invalid/org/sub.git")
        batch = self.build([self.candidate("ok", snap)], submodule_hosts=["FORGE.invalid"])
        # Allowed, so fetched; the host does not resolve, so: postponed.
        self.assertEqual(batch.left_out, ())
        self.assertEqual([p.branch for p in batch.postponed], ["ok"])

    def test_an_allowed_host_over_ssh_is_still_refused(self) -> None:
        # Allowing a host does not allow a transport: scp-style ssh breaks
        # the submodule-url rule whatever the host.
        snap = self.pin_branch("ssh", self.published, url="git@forge.invalid:org/sub.git")
        batch = self.build([self.candidate("ssh", snap)], submodule_hosts=["FORGE.invalid"])
        self.assertEqual([o.reason for o in batch.left_out], ["submodule-url"])

    def test_a_url_changed_to_a_remote_without_the_pin_is_left_out(self) -> None:
        other = self.scratch.origin("other")
        snap = self.pin_branch("moved", self.published, url=other.resolve().as_uri())
        batch = self.build([self.candidate("moved", snap)])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("unpublished-submodule", ("sub",))])

    def test_unpublished_outweighs_unreadable(self) -> None:
        git(self.seed, "switch", "--quiet", "-C", "both", self.base)
        (self.seed / ".gitmodules").write_text(
            '[submodule "sub"]\n\tpath = sub\n\turl = ../sub.git\n'
            f'[submodule "far"]\n\tpath = far\n\turl = {(self.scratch.root / "nowhere.git").as_uri()}\n'
        )
        git(self.seed, "add", ".gitmodules")
        self.set_gitlink(self.seed, "far", self.published)
        self.set_gitlink(self.seed, "sub", self.sub_commit(push=False))
        git(self.seed, "commit", "--quiet", "-m", "both")
        git(self.seed, "push", "--quiet", "origin", "both")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/both:refs/remotes/origin/both")
        self.sessions["both"] = "s"
        batch = self.build([self.candidate("both", git(self.seed, "rev-parse", "HEAD"))])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("unpublished-submodule", ("sub",))])
        self.assertEqual(batch.postponed, ())

    def test_a_gitmodules_that_does_not_parse(self) -> None:
        git(self.seed, "switch", "--quiet", "-C", "broken", self.base)
        (self.seed / ".gitmodules").write_text("[submodule \"sub\"\n\tpath = sub\n")
        git(self.seed, "add", ".gitmodules")
        self.set_gitlink(self.seed, "sub", self.sub_commit(push=True))
        git(self.seed, "commit", "--quiet", "-m", "broken")
        git(self.seed, "push", "--quiet", "origin", "broken")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/broken:refs/remotes/origin/broken")
        self.sessions["broken"] = "s"
        batch = self.build([self.candidate("broken", git(self.seed, "rev-parse", "HEAD"))])
        self.assertEqual([o.reason for o in batch.left_out], ["unpublished-submodule"])
        self.assertIn("does not parse", batch.left_out[0].detail)

    def test_a_gitmodules_broken_without_touching_a_gitlink(self) -> None:
        git(self.seed, "switch", "--quiet", "-C", "broken2", self.base)
        (self.seed / ".gitmodules").write_text("[submodule \"sub\"\n\tpath = sub\n")
        git(self.seed, "commit", "--quiet", "-am", "broken")
        git(self.seed, "push", "--quiet", "origin", "broken2")
        git(self.gate, "fetch", "--quiet", "origin", "+refs/heads/broken2:refs/remotes/origin/broken2")
        self.sessions["broken2"] = "s"
        batch = self.build([self.candidate("broken2", git(self.seed, "rev-parse", "HEAD"))])
        self.assertEqual([(o.reason, o.paths) for o in batch.left_out],
                         [("unpublished-submodule", (".gitmodules",))])

    def test_a_pin_on_an_annotated_tag_is_published(self) -> None:
        commit = self.sub_commit(push=False)
        git(self.sub_seed, "tag", "-a", "-m", "release", "v2", commit)
        git(self.sub_seed, "push", "--quiet", "origin", "v2")
        snap = self.pin_branch("annotated", commit)
        self.assertEqual([m.branch for m in self.build([self.candidate("annotated", snap)]).merged],
                         ["annotated"])

    def test_a_host_that_only_allows_explicit_bare_repositories(self) -> None:
        config = self.scratch.root / "hardened.gitconfig"
        config.write_text("[safe]\n\tbareRepository = explicit\n")
        snap = self.pin_branch("ok", self.sub_commit(push=True))
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(config)}):
            batch = self.build([self.candidate("ok", snap)])
        self.assertEqual([m.branch for m in batch.merged], ["ok"])

    def test_an_unreachable_submodule_remote_postpones(self) -> None:
        snap = self.pin_branch("gone", self.published, url=(self.scratch.root / "nowhere.git").as_uri())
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
            ("git@h.example:proj.git", "../sub.git", "git@h.example:sub.git"),
            ("git@h.example:org/proj.git", "../../sub.git", "git@h.example:sub.git"),
            ("host:/srv/proj", "../../sub.git", "host:/sub.git"),
        ]
        for base, url, expected in cases:
            with self.subTest(base=base, url=url):
                self.assertEqual(resolve_submodule_url(base, url), expected)

    def test_climbing_above_the_root_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            resolve_submodule_url("proj", "../../sub.git")

    def test_absolute_urls_are_unchanged(self) -> None:
        self.assertEqual(resolve_submodule_url("https://a/b.git", "https://c/d.git"), "https://c/d.git")


if __name__ == "__main__":
    unittest.main()


def _throwaway_signer(directory: Path, program: str | None = None):
    """A Signer over a throwaway ed25519 key made in ``directory``."""
    import hashlib

    from landing_queue.signing import Signer

    keygen = shutil.which("ssh-keygen")
    keys = directory / "keys"
    keys.mkdir(mode=0o700, exist_ok=True)
    key = keys / "queue"
    if not key.exists():
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    pub_sha = hashlib.sha256(Path(f"{key}.pub").read_bytes().split()[1]).hexdigest()
    return Signer(key, Path(program or keygen), "queue@example.invalid", pub_sha)


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is not on PATH")
class SignedMergeTest(BatchFixture):
    """With a signer (the switch on), each merge the queue makes is signed
    and verified at once; a signing failure is the queue's error, never an
    unsigned merge."""

    def build(self, candidates, **kwargs):
        return build_batch(self.gate, self.base, candidates, self.sessions,
                           landing_branch="main", batch_max=4, cache_dir=self.cache, **kwargs)

    def test_the_merges_are_signed_and_verify(self) -> None:
        signer = _throwaway_signer(self.scratch.root)
        a = self.branch("a", {"a.txt": "a\n"})
        batch = self.build([self.candidate("a", a)], signer=signer)
        merge = batch.merged[0].merge
        self.assertIn("gpgsig", git(self.gate, "cat-file", "commit", merge))
        signer.verify(self.gate, merge)

    def test_a_signing_failure_is_the_queue_s_error(self) -> None:
        signer = _throwaway_signer(self.scratch.root, program="/bin/false")
        a = self.branch("a", {"a.txt": "a\n"})
        batch = self.build([self.candidate("a", a)], signer=signer)
        # Nothing is merged, and never unsigned: the candidate waits on the
        # queue's own failure.
        self.assertEqual(batch.merged, ())
        self.assertEqual([(p.branch, p.kind) for p in batch.postponed], [("a", "queue-config")])
        self.assertIn("sign", batch.postponed[0].detail)

    def test_a_swapped_key_file_is_refused(self) -> None:
        signer = _throwaway_signer(self.scratch.root)
        for suffix in ("", ".pub"):
            Path(f"{signer.key}{suffix}").unlink()
        subprocess.run([shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f",
                        str(signer.key)], check=True)
        a = self.branch("a", {"a.txt": "a\n"})
        batch = self.build([self.candidate("a", a)], signer=signer)
        self.assertEqual(batch.merged, ())
