"""Trusted files: the parent chain (every directory up to / a real,
owner-only-writable directory) and a pinned file read once, no-follow,
inode-checked and matched to its recorded sha256.

Real files and directories. The trusted owner is root in a deployment;
tests cannot make root-owned files, so they pass the test user as a
further trusted owner and the test user's group as the file's group, and
the same checks run against them.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from landing_queue.trusted import TrustedFileError, parent_chain_problems, read_pinned_file

OWNERS = (0, os.getuid())


class ParentChainTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-trusted-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.inner = self.dir / "a" / "b"
        self.inner.mkdir(parents=True)

    def test_a_clean_chain_passes(self) -> None:
        self.assertEqual(parent_chain_problems(self.inner / "file", OWNERS), [])

    def test_a_group_writable_parent_is_named(self) -> None:
        (self.dir / "a").chmod(0o775)
        problems = parent_chain_problems(self.inner / "file", OWNERS)
        self.assertTrue(any(str(self.dir / "a") in p and "writable" in p for p in problems),
                        problems)

    def test_a_linked_parent_is_named(self) -> None:
        link = self.dir / "link"
        link.symlink_to(self.inner)
        problems = parent_chain_problems(link / "file", OWNERS)
        self.assertTrue(any("link" in p for p in problems), problems)

    def test_a_parent_of_an_untrusted_owner_is_named(self) -> None:
        problems = parent_chain_problems(self.inner / "file", (0,))
        self.assertTrue(any("owned by" in p for p in problems), problems)


class PinnedFileTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-pinned-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.file = self.dir / "gitconfig"
        self.data = b"[user]\n\tname = queue\n"
        self.file.write_bytes(self.data)
        self.file.chmod(0o640)
        self.digest = hashlib.sha256(self.data).hexdigest()

    def read(self, path: Path | None = None, digest: str | None = None) -> bytes:
        return read_pinned_file(path or self.file, digest or self.digest, owners=OWNERS,
                                group=os.getgid(), mode=0o640)

    def test_the_pinned_bytes_are_returned(self) -> None:
        self.assertEqual(self.read(), self.data)

    def test_a_wrong_digest_refuses(self) -> None:
        with self.assertRaises(TrustedFileError) as caught:
            self.read(digest="0" * 64)
        self.assertIn("sha256", str(caught.exception))

    def test_a_symlinked_file_refuses(self) -> None:
        link = self.dir / "link"
        link.symlink_to(self.file)
        with self.assertRaises(TrustedFileError) as caught:
            self.read(link)
        # The open itself refuses (O_NOFOLLOW), before anything is read
        # through the link: opening a link's target can have effects of its
        # own (a device, a FIFO), which the later replaced-while-read check,
        # that would also refuse this link, comes too late to prevent.
        self.assertIn("without following a link", str(caught.exception))

    def test_another_mode_refuses(self) -> None:
        self.file.chmod(0o644)
        with self.assertRaises(TrustedFileError) as caught:
            self.read()
        self.assertIn("mode", str(caught.exception))

    def test_another_group_refuses(self) -> None:
        with self.assertRaises(TrustedFileError) as caught:
            read_pinned_file(self.file, self.digest, owners=OWNERS, group=os.getgid() + 1,
                             mode=0o640)
        self.assertIn("group", str(caught.exception))

    def test_a_fifo_refuses_without_hanging(self) -> None:
        fifo = self.dir / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(TrustedFileError):
            self.read(fifo)

    def test_a_file_replaced_during_the_read_refuses(self) -> None:
        other = self.dir / "other"
        other.write_bytes(self.data)
        other.chmod(0o640)
        with self.assertRaises(TrustedFileError) as caught:
            read_pinned_file(self.file, self.digest, owners=OWNERS, group=os.getgid(),
                             mode=0o640, _after_read=lambda: os.replace(other, self.file))
        self.assertIn("replaced", str(caught.exception))

    def test_a_file_rewritten_during_the_read_refuses(self) -> None:
        def rewrite() -> None:
            with open(self.file, "ab") as handle:
                handle.write(b"\tsigningkey = /elsewhere\n")

        with self.assertRaises(TrustedFileError) as caught:
            read_pinned_file(self.file, self.digest, owners=OWNERS, group=os.getgid(),
                             mode=0o640, _after_read=rewrite)
        self.assertIn("rewritten", str(caught.exception))

    def test_a_writable_parent_refuses(self) -> None:
        self.dir.chmod(0o777)
        with self.assertRaises(TrustedFileError) as caught:
            self.read()
        self.assertIn("writable", str(caught.exception))


if __name__ == "__main__":
    unittest.main()


class StickyParentTest(unittest.TestCase):
    """A sticky directory others can write (as /nix/store is, 1775
    root:nixbld) keeps a trusted owner's entry safe; without the sticky bit,
    or for an untrusted owner's entry, it does not."""

    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-sticky-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.store = self.dir / "store"
        self.store.mkdir()
        self.entry = self.store / "abc-unit"
        self.entry.mkdir()

    def test_a_sticky_store_passes(self) -> None:
        self.store.chmod(0o1775)
        self.assertEqual(parent_chain_problems(self.entry / "file", OWNERS), [])

    def test_without_the_sticky_bit_it_refuses(self) -> None:
        self.store.chmod(0o775)
        self.assertTrue(parent_chain_problems(self.entry / "file", OWNERS))
