"""Certificate notes for the fast path: fetched, split, filtered to
whole-tree claims, and published alone for the verifier.

Real repositories: a seed pushes notes to its origin as the reference
tooling does (one note per tree, records framed as Transport §3.1 says),
and the gate clone fetches them. Nothing is mocked.
"""

from __future__ import annotations

import textwrap
import unittest

from gitfixture import Scratch, git, pin_git_environment

from landing_queue import certnotes
from landing_queue.certnotes import DELIMITER, FETCHED_REF, NOTES_REF


def record(tree: str, *, paths: str | None = None, untracked: bool = False,
           platform: str = "x86_64-linux", content: str | None = None) -> str:
    scope = f"paths = {paths}\n" if paths else ""
    return textwrap.dedent(f"""\
        schema = "test-certificate.v1"

        [certificate]
        framework = "reprobuild"
        targets = ["pre-commit"]
        result = "passed"
        platform = "{platform}"
        key_id = "session-a"

        [certificate.vcs]
        content = "{content or f'git-tree-sha1:{tree}'}"
        untracked = {str(untracked).lower()}
        """) + scope + textwrap.dedent("""\

        [certificate.signature]
        algorithm = "ssh-ed25519"
        value = "c2lnbmF0dXJl"
        """)


class NotesTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.gate = self.scratch.clone("proj", self.scratch.root / "gate")
        self.tree = git(self.seed, "rev-parse", "HEAD^{tree}")

    def attach(self, *records: str) -> None:
        note = "".join(f"{DELIMITER}\n{r}" for r in records)
        notes_file = self.scratch.root / "note.txt"
        notes_file.write_text(note)
        git(self.seed, "notes", f"--ref={NOTES_REF}", "add", "--force", "-F", str(notes_file),
            self.tree)
        git(self.seed, "push", "--quiet", "--force", "origin", f"{NOTES_REF}:{NOTES_REF}")

    def test_no_notes_on_the_remote_is_no_certificates(self) -> None:
        self.assertFalse(certnotes.fetch(self.gate, "origin"))
        self.assertEqual(certnotes.whole_tree_records(self.gate, self.tree).records, ())

    def test_notes_are_fetched_not_read_as_absent(self) -> None:
        self.attach(record(self.tree))
        self.assertEqual(certnotes.whole_tree_records(self.gate, self.tree).records, ())
        self.assertTrue(certnotes.fetch(self.gate, "origin"))
        self.assertEqual(len(certnotes.whole_tree_records(self.gate, self.tree).records), 1)

    def test_only_whole_tree_claims_are_kept(self) -> None:
        good = record(self.tree)
        other_platform = record(self.tree, platform="aarch64-darwin")
        self.attach(good, record(self.tree, paths='["docs"]'),
                    record(self.tree, untracked=True), other_platform,
                    record(self.tree, content="git-tree-sha1:" + "0" * 40), "not = toml [\n")
        certnotes.fetch(self.gate, "origin")
        found = certnotes.whole_tree_records(self.gate, self.tree)
        self.assertEqual(found.records, (good, other_platform))
        self.assertEqual(len(found.problems), 2, found.problems)

    def test_a_stale_fetch_is_dropped_when_the_remote_loses_its_notes(self) -> None:
        self.attach(record(self.tree))
        certnotes.fetch(self.gate, "origin")
        git(self.seed, "push", "--quiet", "origin", f":{NOTES_REF}")
        self.assertFalse(certnotes.fetch(self.gate, "origin"))
        self.assertEqual(git(self.gate, "for-each-ref", FETCHED_REF), "")

    def test_publish_leaves_only_the_kept_records(self) -> None:
        good = record(self.tree)
        self.attach(good, record(self.tree, paths='["docs"]'))
        certnotes.fetch(self.gate, "origin")
        kept = certnotes.whole_tree_records(self.gate, self.tree).records
        certnotes.publish(self.gate, self.tree, kept)
        shown = git(self.gate, "notes", f"--ref={NOTES_REF}", "show", self.tree)
        self.assertEqual(certnotes.split(shown), [good])
        self.assertEqual(git(self.gate, "ls-tree", "-r", "--name-only", NOTES_REF).split(),
                         [self.tree])
        certnotes.publish(self.gate, self.tree, ())
        self.assertEqual(git(self.gate, "for-each-ref", NOTES_REF), "")

    def test_split_follows_the_framing(self) -> None:
        text = f"preamble\n{DELIMITER}\na = 1\n\n[b]\nc = 2\n{DELIMITER}\nd = 3\n"
        self.assertEqual(certnotes.split(text), ["a = 1\n\n[b]\nc = 2\n", "d = 3\n"])


if __name__ == "__main__":
    unittest.main()
