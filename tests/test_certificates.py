"""The local certificate store: where its roots are, and what covers a tree.

Real files in a temporary directory; nothing is mocked. The environment
is passed in explicitly, so the tests never read the developer's store.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from landing_queue.certificates import find_covering, store_roots

TREE = "ab" * 20
CID = f"git-tree-sha1:{TREE}"


def record(content: str = CID, target: str = "pre-commit", result: str = "passed",
           untracked: str = "false", paths: str = "") -> str:
    return f"""schema = "test-certificate.v1"
[certificate]
framework = "f"
project = "p"
platform = "linux/x86_64"
targets = ["{target}"]
result = "{result}"
issued_at = "2026-12-07T00:00:00Z"
issuer = "t"
[certificate.vcs]
repo = "p"
content = "{content}"
untracked = {untracked}
{paths}
[[certificate.command]]
argv = ["x"]
"""


class StoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = {"TEST_CERTIFICATES_DIR": str(self.root / "user"),
                    "TEST_CERTIFICATES_SYSTEM_DIR": str(self.root / "system")}

    def put(self, text: str, root: str = "user", name: str = "c.toml") -> Path:
        base = self.root / root
        if root == "system":
            base = base / str(os.getuid())
        directory = base / "v1" / "git-tree-sha1" / TREE
        directory.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(text)
        return directory / name

    def test_roots_follow_the_standard_order(self) -> None:
        roots, problems = store_roots({"XDG_STATE_HOME": "/state", "HOME": "/home/u",
                                       "TEST_CERTIFICATES_SYSTEM_DIR": "/sys"})
        self.assertEqual(roots[0], Path("/state/test-certificates"))
        self.assertEqual(roots[1], Path("/sys") / str(os.getuid()))
        self.assertEqual(problems, [])
        roots, _ = store_roots({"HOME": "/home/u"})
        self.assertEqual(roots[0], Path("/home/u/.local/state/test-certificates"))

    def test_relative_values_are_ignored_and_reported(self) -> None:
        roots, problems = store_roots({"TEST_CERTIFICATES_DIR": "rel", "HOME": "/h"})
        self.assertEqual(roots[0], Path("/h/.local/state/test-certificates"))
        self.assertTrue(any("TEST_CERTIFICATES_DIR" in line for line in problems))
        roots, problems = store_roots({})
        self.assertTrue(any("unresolved" in line for line in problems))

    def test_a_covering_certificate_is_found_in_either_root(self) -> None:
        self.assertIsNone(find_covering(CID, "pre-commit", self.env).path)
        path = self.put(record(), root="system")
        self.assertEqual(find_covering(CID, "pre-commit", self.env).path, path)

    def test_what_does_not_cover(self) -> None:
        for text in (record(target="other"), record(result="failed"),
                     record(untracked="true"), record(paths='paths = ["src"]')):
            with self.subTest(text=text):
                self.put(text)
                self.assertIsNone(find_covering(CID, "pre-commit", self.env).path)

    def test_a_record_in_the_wrong_directory_is_reported_and_ignored(self) -> None:
        self.put(record(content="git-tree-sha1:" + "cd" * 20))
        found = find_covering(CID, "pre-commit", self.env)
        self.assertIsNone(found.path)
        self.assertTrue(any("not its directory" in line for line in found.problems))

    def test_temporary_and_unparsable_files(self) -> None:
        self.put(record(), name=".tmp-c")
        self.put("not = [toml", name="bad.toml")
        found = find_covering(CID, "pre-commit", self.env)
        self.assertIsNone(found.path)
        self.assertTrue(any("bad.toml" in line for line in found.problems))

    def test_malformed_content_ids_are_refused(self) -> None:
        for cid in ("git-tree-sha1:" + "AB" * 20, "git-tree-sha1:abc", "sha1:" + TREE):
            with self.subTest(cid=cid), self.assertRaises(ValueError):
                find_covering(cid, "pre-commit", self.env)



class ScopedTreeTest(unittest.TestCase):
    """Content-Id §4.1, "Scoped": the in-scope entries at their full paths."""

    def test_the_scoped_tree_keeps_full_paths_and_only_the_scope(self) -> None:
        from gitfixture import git
        from landing_queue.certificates import scoped_tree
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "--quiet")
            for path in ("docs/a.md", "docs/sub/b.md", "src/db/x.py", "README.md", "d*cs"):
                (repo / path).parent.mkdir(parents=True, exist_ok=True)
                (repo / path).write_text(path + "\n")
            git(repo, "add", ".")
            tree = git(repo, "write-tree")
            staged = git(repo, "status", "--porcelain")
            scoped = scoped_tree(repo, tree, ("docs", "README.md"))
            self.assertEqual(git(repo, "ls-tree", "-r", "--name-only", scoped).split(),
                             ["README.md", "docs/a.md", "docs/sub/b.md"])
            self.assertNotEqual(scoped, git(repo, "rev-parse", f"{tree}:docs"))
            # A literal path, not a pattern; no match is the empty tree.
            self.assertEqual(git(repo, "ls-tree", "-r", "--name-only",
                                 scoped_tree(repo, tree, ("d*cs",))).split(), ["d*cs"])
            self.assertEqual(scoped_tree(repo, tree, ("nowhere",)),
                             "4b825dc642cb6eb9a060e54bf8d69288fbee4904")
            self.assertEqual(git(repo, "status", "--porcelain"), staged,
                             "the repository's own index was touched")


class ScopedClaimTest(unittest.TestCase):
    def test_a_scoped_claim_names_exactly_the_scope_and_content(self) -> None:
        from landing_queue.certificates import scoped_claim
        content = "git-tree-sha1:" + "1" * 40

        def record(paths, content=content, untracked=False):
            return {"schema": "test-certificate.v1",
                    "certificate": {"targets": ["docs"],
                                    "vcs": {"paths": paths, "content": content,
                                            "untracked": untracked}}}

        self.assertIs(scoped_claim(record(["docs"]), content, ("docs",), "r"), True)
        self.assertIs(scoped_claim(record(["docs", "docs"]), content, ("docs",), "r"), True)
        self.assertIs(scoped_claim(record(["docs", "x"]), content, ("docs",), "r"), False)
        self.assertIs(scoped_claim(record([]), content, ("docs",), "r"), False)
        self.assertIs(scoped_claim(record(None), content, ("docs",), "r"), False)
        self.assertIs(scoped_claim(record(["docs"], untracked=True), content, ("docs",), "r"),
                      False)
        self.assertIn("names content", scoped_claim(
            record(["docs"], content="git-tree-sha1:" + "2" * 40), content, ("docs",), "r"))
        self.assertIs(scoped_claim({"schema": "other"}, content, ("docs",), "r"), False)


if __name__ == "__main__":
    unittest.main()
