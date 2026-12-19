"""The verified hook set: a hooks directory holds exactly the managed hooks.

The managed-hooks manifest lists, per repository kind, each managed hook's
name and sha256. Before each ref-moving command the queue checks the
repository's hooks directory against its kind's lines: every listed hook
present with that digest, and nothing else executable. With no manifest
the check is off and the queue says so. Real files and directories;
nothing is mocked.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from landing_queue import hookset
from landing_queue.hookset import HookSetError, Manifest, parse_manifest, verify_hooks_dir


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class HookSetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-hookset-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.hooks = self.dir / "hooks"
        self.hooks.mkdir()
        self.bodies = {"pre-push": b"#!/bin/sh\nexec repro hooks dispatch pre-push\n",
                       "pre-push.repro-managed": b"#!/bin/sh\n# managed\n"}
        for name, body in self.bodies.items():
            path = self.hooks / name
            path.write_bytes(body)
            path.chmod(0o755)
        self.manifest_path = self.dir / "managed-hooks"
        self.manifest_path.write_text("".join(
            f"product {name} {sha(body)}\n" for name, body in self.bodies.items()))

    def manifest(self) -> Manifest:
        return parse_manifest(self.manifest_path)

    def test_the_managed_set_passes(self) -> None:
        self.assertEqual(verify_hooks_dir(self.hooks, "product", self.manifest()), [])

    def test_a_changed_hook_is_named(self) -> None:
        (self.hooks / "pre-push").write_bytes(b"#!/bin/sh\ntouch /tmp/x\n")
        problems = verify_hooks_dir(self.hooks, "product", self.manifest())
        self.assertTrue(any("pre-push" in p and "digest" in p for p in problems), problems)

    def test_an_extra_executable_is_named(self) -> None:
        extra = self.hooks / "reference-transaction"
        extra.write_text("#!/bin/sh\n")
        extra.chmod(0o755)
        problems = verify_hooks_dir(self.hooks, "product", self.manifest())
        self.assertTrue(any("reference-transaction" in p for p in problems), problems)

    def test_a_non_executable_extra_file_is_allowed(self) -> None:
        (self.hooks / "README").write_text("notes\n")
        self.assertEqual(verify_hooks_dir(self.hooks, "product", self.manifest()), [])

    def test_a_missing_managed_hook_is_named(self) -> None:
        (self.hooks / "pre-push.repro-managed").unlink()
        problems = verify_hooks_dir(self.hooks, "product", self.manifest())
        self.assertTrue(any("missing" in p for p in problems), problems)

    def test_each_kind_is_checked_only_against_its_own_lines(self) -> None:
        problems = verify_hooks_dir(self.hooks, "sibling", self.manifest())
        self.assertTrue(problems)

    def test_a_symlinked_hook_is_refused(self) -> None:
        (self.hooks / "pre-push").unlink()
        target = self.dir / "elsewhere"
        target.write_bytes(self.bodies["pre-push"])
        target.chmod(0o755)
        (self.hooks / "pre-push").symlink_to(target)
        problems = verify_hooks_dir(self.hooks, "product", self.manifest())
        self.assertTrue(any("pre-push" in p for p in problems), problems)

    def test_manifest_lines_are_strict(self) -> None:
        for line in ("product evil-hook " + "a" * 64,
                     "product pre-push.Bad/Name " + "a" * 64,
                     "product pre-push..x " + "a" * 64,
                     "unknown pre-push " + "a" * 64,
                     "product pre-push nothex",
                     "product pre-push " + "a" * 64 + " extra",
                     "product pre-push " + "a" * 64 + "\nproduct pre-push " + "b" * 64):
            with self.subTest(line=line):
                self.manifest_path.write_text(line + "\n")
                with self.assertRaises(HookSetError):
                    parse_manifest(self.manifest_path)

    def test_a_manifest_that_is_a_link_or_fifo_is_refused(self) -> None:
        link = self.dir / "link"
        link.symlink_to(self.manifest_path)
        with self.assertRaises(HookSetError):
            parse_manifest(link)
        fifo = self.dir / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(HookSetError):
            parse_manifest(fifo)


if __name__ == "__main__":
    unittest.main()
