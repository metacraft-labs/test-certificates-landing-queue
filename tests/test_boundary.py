"""The licence, reuse and plug-in boundary (T9).

The shipped files are read as they are in this checkout. The two checks that
need another project's source, that no file of this project is in a reprobuild
checkout and that no passage was copied from agent-harbor's queue, are proven
here against scratch git repositories with planted copies, because this
project carries neither project's source. ``tests/boundary.py`` runs them on
real checkouts.
"""

from __future__ import annotations

import re
import textwrap
import unittest
from pathlib import Path

import boundary
from gitfixture import Scratch, git, pin_git_environment

ROOT = Path(__file__).resolve().parent.parent

#: A passage of this project's code, long enough to count, and a variant
#: of it re-indented and re-commented.
OURS = textwrap.dedent("""\
    def find_store(checkout, environ, search=None):
        named = environ.get("LANDING_STORE", "")
        if named:
            named = os.path.expanduser(named)
            return named if os.path.exists(os.path.join(named, ".git")) else None
        if search is None:
            return None
        here = os.path.realpath(checkout)
        while True:
            candidate = os.path.join(here, search)
            if os.path.isdir(candidate):
                return candidate
""")

DISGUISED = textwrap.dedent("""\
    class Copied:
            def find_store(checkout, environ, search=None):   # looked up first
                    named  =  environ.get("LANDING_STORE",   "")

                    if named:
                            # A clone of the store.
                            named = os.path.expanduser(named)
                            return named if os.path.exists(os.path.join(named, ".git")) else None
                    if search is None:
                            return None
                    here = os.path.realpath(checkout)
                    while True:
                            candidate = os.path.join(here, search)  # each level
                            if os.path.isdir(candidate):
""")

UNRELATED = textwrap.dedent("""\
    def merge_sorted(left, right):
        result, i, j = [], 0, 0
        while i < len(left) and j < len(right):
            if left[i] <= right[j]:
                result.append(left[i]); i += 1
            else:
                result.append(right[j]); j += 1
        result.extend(left[i:]); result.extend(right[j:])
        return result
""")


class ShippedFilesTest(unittest.TestCase):
    """The shipped source names no reprobuild path or command: those belong
    to reprobuild's plug-in and to the test fixtures."""

    def test_no_shipped_file_names_reprobuild(self) -> None:
        pattern = re.compile(r"\breprobuild\b|\brepro\b|\.repro/", re.IGNORECASE)
        files = boundary.shipped_files(ROOT)
        # Vacuity guard: the walk really reaches the package, the hook and
        # the unit, so an empty list cannot pass.
        names = {path.relative_to(ROOT).as_posix() for path in files}
        for required in ("src/landing_queue/hookenv.py", "hooks/landing-pre-push-check",
                         "deploy/landing-queue@.service"):
            self.assertIn(required, names)
        found = [f"{path.relative_to(ROOT)}:{number}: {line.strip()}"
                 for path in files
                 for number, line in enumerate(path.read_text().splitlines(), 1)
                 if pattern.search(line)]
        self.assertEqual(found, [])

    def test_the_pattern_catches_each_form(self) -> None:
        # Negative control for the test above.
        pattern = re.compile(r"\breprobuild\b|\brepro\b|\.repro/", re.IGNORECASE)
        for line in ("reprobuild's plan", "run `repro ci plan`", "a .repro/records clone",
                     "Reprobuild.ci-plan.v2"):
            with self.subTest(line=line):
                self.assertIsNotNone(pattern.search(line))
        self.assertIsNone(pattern.search("the reproducible build"))


class PassageTest(unittest.TestCase):
    def test_a_copied_passage_is_found(self) -> None:
        found = boundary.shared_passages({"ours.py": OURS}, {"theirs.py": "x = 1\n" + OURS})
        self.assertTrue(found)
        self.assertEqual(found[0].ours, ("ours.py", 1))
        self.assertEqual(found[0].theirs[0], "theirs.py")

    def test_re_indenting_and_re_commenting_does_not_hide_it(self) -> None:
        self.assertTrue(boundary.shared_passages({"ours.py": OURS}, {"theirs.py": DISGUISED}))

    def test_unrelated_code_is_not_a_passage(self) -> None:
        self.assertEqual(boundary.shared_passages({"ours.py": OURS},
                                                  {"theirs.py": UNRELATED}), [])

    def test_fewer_lines_than_a_passage_are_not_one(self) -> None:
        # Five lines, four of which count: written out, not taken from the
        # constant, so a smaller passage size cannot pass this test.
        short = "\n".join(OURS.splitlines()[:5]) + "\n"
        self.assertEqual(boundary.shared_passages({"ours.py": OURS},
                                                  {"theirs.py": short + UNRELATED}), [])

    def test_short_lines_do_not_count(self) -> None:
        # Lines such as "return None" or "else:" are common to any code.
        common = "\n".join(["else:", "return None", "pass", "break", "continue", "try:",
                            "return result", "if not found:"]) + "\n"
        self.assertEqual(boundary.passages(common), {})


class ReprobuildCheckoutTest(unittest.TestCase):
    """No file of this project is in reprobuild's tree."""

    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.checkout = self.scratch.root / "reprobuild"
        self.checkout.mkdir()
        git(self.checkout, "init", "--quiet")
        (self.checkout / "unrelated.py").write_text(UNRELATED)
        git(self.checkout, "add", ".")
        git(self.checkout, "commit", "--quiet", "-m", "base")

    def test_a_clean_tree_has_no_finding(self) -> None:
        self.assertEqual(boundary.files_in_checkout({"ours.py": OURS}, self.checkout), [])

    def test_a_vendored_copy_is_found(self) -> None:
        vendored = self.checkout / "vendor" / "landing_queue"
        vendored.mkdir(parents=True)
        (vendored / "hookenv.py").write_text("    " + OURS.replace("\n", "\n    "))
        git(self.checkout, "add", ".")
        git(self.checkout, "commit", "--quiet", "-m", "vendor")
        found = boundary.files_in_checkout({"ours.py": OURS}, self.checkout)
        self.assertEqual([(item.ours, item.theirs) for item in found],
                         [("ours.py", "vendor/landing_queue/hookenv.py")])

    def test_an_untracked_copy_is_not_reprobuild_s(self) -> None:
        # git grep reads the tracked tree, which is what reprobuild ships.
        (self.checkout / "stray.py").write_text(OURS)
        self.assertEqual(boundary.files_in_checkout({"ours.py": OURS}, self.checkout), [])


class MainTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)

    def repository(self, name: str, files: dict[str, str]) -> Path:
        path = self.scratch.root / name
        path.mkdir()
        git(path, "init", "--quiet")
        for relative, text in files.items():
            (path / relative).parent.mkdir(parents=True, exist_ok=True)
            (path / relative).write_text(text)
        git(path, "add", ".")
        git(path, "commit", "--quiet", "-m", "base")
        return path

    def test_clean_checkouts_pass_and_name_their_commits(self) -> None:
        reprobuild = self.repository("reprobuild", {"a.nim": "echo 1\n"})
        harbor = self.repository("harbor", {name: UNRELATED for name in boundary.AGENT_HARBOR_FILES})
        lines: list[str] = []
        status = boundary.main(["--reprobuild", str(reprobuild), "--agent-harbor", str(harbor)],
                               lines.append, project=ROOT)
        self.assertEqual(status, 0, lines)
        text = "\n".join(lines)
        self.assertIn(git(reprobuild, "rev-parse", "HEAD"), text)
        self.assertIn(git(harbor, "rev-parse", "HEAD"), text)

    def test_a_copy_from_agent_harbor_fails(self) -> None:
        ours = (ROOT / "src" / "landing_queue" / "hookenv.py").read_text()
        reprobuild = self.repository("reprobuild", {"a.nim": "echo 1\n"})
        files = {name: UNRELATED for name in boundary.AGENT_HARBOR_FILES}
        files[boundary.AGENT_HARBOR_FILES[0]] = ours
        harbor = self.repository("harbor", files)
        lines: list[str] = []
        status = boundary.main(["--reprobuild", str(reprobuild), "--agent-harbor", str(harbor)],
                               lines.append, project=ROOT)
        self.assertEqual(status, 1)
        self.assertIn("hookenv.py", "\n".join(lines))

    def test_a_missing_agent_harbor_file_is_an_error_not_a_pass(self) -> None:
        reprobuild = self.repository("reprobuild", {"a.nim": "echo 1\n"})
        harbor = self.repository("harbor", {"README": "nothing\n"})
        lines: list[str] = []
        status = boundary.main(["--reprobuild", str(reprobuild), "--agent-harbor", str(harbor)],
                               lines.append, project=ROOT)
        self.assertEqual(status, 2)


if __name__ == "__main__":
    unittest.main()
