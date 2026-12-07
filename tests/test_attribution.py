"""Attributing a red batch to one candidate by its diagnostics.

Real git repositories for the files each merge changed (see
``gitfixture``); the diagnostics are text, as a gate log holds them.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.attribution import changed_paths, diagnostic_paths, find_culprit
from landing_queue.batch import Merged, build_batch
from landing_queue.collect import Candidate

NIM = r"^(?P<path>[^\s(]+\.nim)\(\d+, \d+\) Error:"
PYTHON = r'^  File "(?P<path>[^"]+\.py)", line \d+'
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


class DiagnosticPathsTest(unittest.TestCase):
    def test_paths_from_every_pattern_relative_to_the_checkout(self) -> None:
        log = (
            "/gate/src/a.nim(3, 7) Error: undeclared identifier\n"
            "noise\n"
            "./lib/b.nim(1, 1) Error: type mismatch\n"
            '  File "tests/c.py", line 4, in test_x\n'
        )
        found = diagnostic_paths(log, (NIM, PYTHON), "/gate")
        self.assertEqual(found.paths, frozenset({"src/a.nim", "lib/b.nim", "tests/c.py"}))
        self.assertFalse(found.foreign)

    def test_a_path_outside_the_checkout_is_foreign(self) -> None:
        log = "/nix/store/x-nim/lib/system.nim(1, 1) Error: boom\nsrc/a.nim(1, 1) Error: x\n"
        found = diagnostic_paths(log, (NIM,), "/gate")
        self.assertEqual(found.paths, frozenset({"src/a.nim"}))
        self.assertTrue(found.foreign)
        self.assertTrue(diagnostic_paths("../up.nim(1, 1) Error: x\n", (NIM,), "/gate").foreign)

    def test_symlinks_relative_checkouts_and_backslashes(self) -> None:
        import os, tempfile
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            real = os.path.join(tmp, "real")
            os.makedirs(os.path.join(real, "src"))
            link = os.path.join(tmp, "link")
            os.symlink(real, link)
            log = f"{real}/src/a.nim(1, 1) Error: x\n"
            self.assertEqual(diagnostic_paths(log, (NIM,), link).paths, frozenset({"src/a.nim"}))
            climb = "../real/src/a.nim(1, 1) Error: x\n"
            self.assertEqual(diagnostic_paths(climb, (NIM,), real).paths,
                             frozenset({"src/a.nim"}))
            cwd = os.getcwd()
            os.chdir(real)
            try:
                found = diagnostic_paths(log, (NIM,), ".")
            finally:
                os.chdir(cwd)
            self.assertEqual(found.paths, frozenset({"src/a.nim"}))
        windows = "src\\win.nim(1, 1) Error: x\n"
        self.assertEqual(diagnostic_paths(windows, (NIM,), "/gate").paths,
                         frozenset({"src/win.nim"}))

    def test_only_the_end_of_a_long_log_is_read(self) -> None:
        import os, tempfile
        from unittest import mock
        from landing_queue import attribution
        with tempfile.NamedTemporaryFile("w", dir=os.environ.get("TMPDIR"), suffix=".log",
                                         delete=False) as stream:
            stream.write("src/early.nim(1, 1) Error: long ago\n" + "x" * 200 + "\n"
                         + "src/late.nim(1, 1) Error: the failure\n")
        self.addCleanup(os.unlink, stream.name)
        with mock.patch.object(attribution, "LOG_LIMIT", 60):
            text = attribution.read_log(stream.name)
        self.assertEqual(diagnostic_paths(text, (NIM,), "/gate").paths,
                         frozenset({"src/late.nim"}))

    def test_no_match_is_no_diagnostics(self) -> None:
        found = diagnostic_paths("all broken\n", (NIM,), "/gate")
        self.assertEqual(found.paths, frozenset())
        self.assertFalse(found.foreign)


class CulpritTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.gate = self.scratch.clone("proj", self.scratch.root / "gate")
        self.base = git(self.seed, "rev-parse", "main")

    def batch(self, files_by_branch: dict[str, dict[str, str]]) -> list[Merged]:
        candidates = []
        for minute, (name, files) in enumerate(files_by_branch.items()):
            git(self.seed, "switch", "--quiet", "-C", name, self.base)
            for path, text in files.items():
                target = self.seed / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text)
                git(self.seed, "add", path)
            git(self.seed, "commit", "--quiet", "-m", name)
            git(self.seed, "push", "--quiet", "--force", "origin", name)
            git(self.gate, "fetch", "--quiet", "origin",
                f"+refs/heads/{name}:refs/remotes/origin/{name}")
            candidates.append(Candidate(name, git(self.gate, "rev-parse", f"origin/{name}"),
                                        T0.replace(minute=minute)))
        built = build_batch(self.gate, self.base, candidates, {}, "main", 4,
                            self.scratch.root / "cache")
        return built.merged

    def test_each_merge_s_own_changes(self) -> None:
        merged = self.batch({"a": {"src/a.nim": "a"}, "b": {"src/b.nim": "b", "x.py": "x"}})
        self.assertEqual(changed_paths(self.gate, merged[0].merge), frozenset({"src/a.nim"}))
        self.assertEqual(changed_paths(self.gate, merged[1].merge),
                         frozenset({"src/b.nim", "x.py"}))

    def test_one_candidate_owning_every_failing_path_is_the_culprit(self) -> None:
        merged = self.batch({"a": {"src/a.nim": "a"}, "b": {"src/b.nim": "b", "src/c.nim": "c"}})
        found = diagnostic_paths("src/b.nim(1, 1) Error: x\nsrc/c.nim(2, 2) Error: y\n",
                                 (NIM,), str(self.gate))
        self.assertEqual(find_culprit(found, merged, self.gate).branch, "b")

    def test_no_culprit_when_the_failure_is_an_interaction(self) -> None:
        merged = self.batch({"a": {"src/a.nim": "a"}, "b": {"src/b.nim": "b"}})
        cases = {
            "a path no candidate changed": "README(1, 1) Error: x\nsrc/z.nim(1, 1) Error: x\n",
            "paths of two candidates": "src/a.nim(1, 1) Error: x\nsrc/b.nim(1, 1) Error: x\n",
            "no diagnostics": "it broke\n",
            "a foreign path": "/elsewhere/a.nim(1, 1) Error: x\nsrc/a.nim(1, 1) Error: x\n",
        }
        for name, log in cases.items():
            with self.subTest(name):
                found = diagnostic_paths(log, (NIM,), str(self.gate))
                self.assertIsNone(find_culprit(found, merged, self.gate))

    def test_a_path_two_candidates_both_changed_is_no_one_s(self) -> None:
        # Both edit src/shared.nim, at opposite ends, so they merge cleanly.
        lines = [f"line {n}\n" for n in range(20)]
        (self.seed / "src").mkdir()
        (self.seed / "src" / "shared.nim").write_text("".join(lines))
        git(self.seed, "add", "src/shared.nim")
        git(self.seed, "commit", "--quiet", "-m", "shared")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.base = git(self.seed, "rev-parse", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        first = "".join(["changed by a\n", *lines[1:]])
        last = "".join([*lines[:-1], "changed by b\n"])
        merged = self.batch({"a": {"src/shared.nim": first}, "b": {"src/shared.nim": last}})
        self.assertEqual(len(merged), 2)
        found = diagnostic_paths("src/shared.nim(1, 1) Error: x\n", (NIM,), str(self.gate))
        self.assertIsNone(find_culprit(found, merged, self.gate))


if __name__ == "__main__":
    unittest.main()
