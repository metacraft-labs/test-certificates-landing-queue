"""The local git configuration allow-list of the queue's checkouts.

The gate checkout's, each sibling's and each submodule's local
configuration may hold only the keys the queue itself writes, with the
values it writes. Anything else (a `core.fsmonitor`, a `filter.*` driver,
an `include.path`, a push URL, a URL with user information) refuses. Real
repositories, real configuration files and real git; nothing is mocked.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue import localconfig
from landing_queue.localconfig import LocalConfigError, check_checkout, read_config


class ReadConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-localconfig-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_reads_keys_and_values_without_includes(self) -> None:
        included = self.dir / "included"
        included.write_text("[core]\n\tfsmonitor = /bin/true\n")
        config = self.dir / "config"
        config.write_text(f"[core]\n\tbare = false\n[include]\n\tpath = {included}\n")
        self.assertEqual(read_config(config),
                         [("core.bare", "false"), ("include.path", str(included))])

    def test_a_fifo_never_hangs(self) -> None:
        fifo = self.dir / "config"
        os.mkfifo(fifo)
        with self.assertRaises(LocalConfigError) as caught:
            read_config(fifo)
        self.assertIn("not a regular file", str(caught.exception))

    def test_a_symlink_is_refused(self) -> None:
        target = self.dir / "real"
        target.write_text("[core]\n\tbare = false\n")
        link = self.dir / "config"
        link.symlink_to(target)
        with self.assertRaises(LocalConfigError):
            read_config(link)

    def test_an_oversize_file_is_refused(self) -> None:
        big = self.dir / "config"
        big.write_text("[core]\n" + "\t# x\n" * (localconfig.MAX_BYTES // 4))
        with self.assertRaises(LocalConfigError) as caught:
            read_config(big)
        self.assertIn("larger than", str(caught.exception))


class AllowListTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.origin = self.scratch.origin("proj")
        self.checkout = self.scratch.clone("proj", self.scratch.root / "gate")
        # A deployment's remote is https://; a scratch one is a local path,
        # written as file:// so that it is on the allow-list.
        url = git(self.checkout, "remote", "get-url", "origin")
        git(self.checkout, "remote", "set-url", "origin", Path(url).resolve().as_uri())

    def test_a_plain_clone_passes(self) -> None:
        self.assertEqual(check_checkout(self.checkout), [])

    def refused(self, *args: str) -> list[str]:
        git(self.checkout, "config", *args)
        return check_checkout(self.checkout)

    def test_each_forbidden_key_is_named(self) -> None:
        for key, value in (
            ("core.fsmonitor", "/bin/true"),
            ("core.sshCommand", "ssh -i x"),
            ("core.hooksPath", "/tmp/h"),
            ("filter.lfs.clean", "git-lfs clean"),
            ("include.path", "/tmp/x"),
            ("credential.helper", "store"),
            ("url.https://evil.invalid/.insteadOf", "https://github.com/"),
            ("extensions.worktreeConfig", "true"),
            ("remote.origin.pushurl", "https://github.com/x/y"),
            ("remote.origin.uploadpack", "/bin/sh"),
        ):
            with self.subTest(key=key):
                problems = self.refused(key, value)
                self.assertTrue(any(key.lower() in p.lower() for p in problems), problems)
                git(self.checkout, "config", "--unset-all", key)

    def test_urls_must_be_https_or_file_without_user_information(self) -> None:
        for url in ("ssh://git@github.com/x/y", "https://user:pw@github.com/x/y",
                    "git://github.com/x/y", "ext::sh -c id"):
            with self.subTest(url=url):
                git(self.checkout, "remote", "set-url", "origin", url)
                self.assertTrue(check_checkout(self.checkout))
        git(self.checkout, "remote", "set-url", "origin", "https://github.com/x/y")
        self.assertEqual(check_checkout(self.checkout), [])
        git(self.checkout, "remote", "set-url", "origin", "/a/plain/path")
        self.assertTrue(check_checkout(self.checkout))

    def test_core_worktree_only_in_a_submodule_inside_its_superproject(self) -> None:
        self.assertTrue(self.refused("core.worktree", "/somewhere"))
        git(self.checkout, "config", "--unset", "core.worktree")
        modules = self.checkout / ".git" / "modules" / "sub"
        modules.mkdir(parents=True)
        (modules / "config").write_text("[core]\n\tworktree = ../../../sub\n")
        self.assertEqual(check_checkout(self.checkout), [])
        (modules / "config").write_text("[core]\n\tworktree = ../../../../outside\n")
        self.assertTrue(check_checkout(self.checkout))

    def test_nested_submodule_configs_are_checked(self) -> None:
        nested = self.checkout / ".git" / "modules" / "a" / "modules" / "b"
        nested.mkdir(parents=True)
        (nested / "config").write_text("[core]\n\tfsmonitor = /bin/true\n")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("core.fsmonitor" in p for p in problems), problems)

    def test_submodule_update_only_checkout(self) -> None:
        git(self.checkout, "config", "submodule.x.update", "!sh -c id")
        self.assertTrue(check_checkout(self.checkout))
        git(self.checkout, "config", "submodule.x.update", "checkout")
        self.assertEqual(check_checkout(self.checkout), [])


if __name__ == "__main__":
    unittest.main()
