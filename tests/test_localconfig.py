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
            ("include.path", "no-such-included-file"),
            ("credential.helper", "store"),
            ("url.https://evil.invalid/.insteadOf", "https://github.com/"),
            ("extensions.worktreeConfig", "true"),
            ("remote.origin.pushurl", "https://github.com/x/y"),
            ("remote.origin.uploadpack", "/bin/sh"),
        ):
            with self.subTest(key=key):
                try:
                    problems = self.refused(key, value)
                finally:
                    git(self.checkout, "config", "--unset-all", key)
                self.assertTrue(any(key.lower() in p.lower() for p in problems), problems)

    def test_planted_keys_are_never_acted_on_while_checking(self) -> None:
        # Regression: the check once ran git inside the checkout to find its
        # git directory, so a planted include was followed (and an
        # unparseable one broke the check). The configuration is read only
        # as data: each planted key is named, and none of them runs.
        broken = self.scratch.root / "broken-include"
        broken.write_bytes(b"[this is not\x00 a config")
        ran = self.scratch.root / "ran"
        program = f"touch {ran}"
        # Written into the file directly: after the broken include, git
        # itself can no longer run in this checkout.
        with open(self.checkout / ".git" / "config", "a") as config:
            config.write(f"[core]\n\tfsmonitor = {program}\n"
                         f"\thooksPath = {self.scratch.root / 'planted-hooks'}\n"
                         f"[include]\n\tpath = {broken}\n")
        problems = check_checkout(self.checkout)
        for key in ("include.path", "core.fsmonitor", "core.hooksPath"):
            self.assertTrue(any(key.lower() in p.lower() for p in problems), (key, problems))
        self.assertFalse(ran.exists())

    def _gitfile(self, target: Path) -> None:
        real = self.checkout / ".git"
        real.rename(target)
        (self.checkout / ".git").write_text(f"gitdir: {target}\n")

    def test_a_gitfile_inside_the_checkout_is_followed(self) -> None:
        self._gitfile(self.checkout / ".gitdir-real")
        self.assertEqual(check_checkout(self.checkout), [])
        git(self.checkout, "config", "core.fsmonitor", "/bin/true")
        self.assertTrue(any("core.fsmonitor" in p for p in check_checkout(self.checkout)))

    def test_an_out_of_tree_gitdir_is_refused(self) -> None:
        self._gitfile(self.scratch.root / "elsewhere-git")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("outside" in p for p in problems), problems)

    def test_a_linked_git_directory_is_refused(self) -> None:
        moved = self.checkout / "moved-git"
        (self.checkout / ".git").rename(moved)
        (self.checkout / ".git").symlink_to(moved)
        problems = check_checkout(self.checkout)
        self.assertTrue(any("link" in p for p in problems), problems)

    def test_a_gitfile_through_a_linked_directory_is_refused(self) -> None:
        real = self.scratch.root / "real-git-parent"
        real.mkdir()
        (self.checkout / ".git").rename(real / "git")
        (self.checkout / "via").symlink_to(real)
        (self.checkout / ".git").write_text("gitdir: via/git\n")
        self.assertTrue(check_checkout(self.checkout))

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

    def test_a_commondir_file_is_refused(self) -> None:
        # It would point git at another repository's configuration and
        # hooks, which the checks here would never read.
        elsewhere = self.scratch.root / "elsewhere"
        (elsewhere / "hooks").mkdir(parents=True)
        (elsewhere / "config").write_text("[core]\n\tfsmonitor = /bin/true\n")
        (self.checkout / ".git" / "commondir").write_text(f"{elsewhere}\n")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("commondir" in p for p in problems), problems)

    def test_replace_refs_are_refused_loose_or_packed(self) -> None:
        head = git(self.checkout, "rev-parse", "HEAD")
        stand_in = git(self.checkout, "commit-tree", f"{head}^{{tree}}", "-m", "stand-in")
        git(self.checkout, "replace", head, stand_in)
        problems = check_checkout(self.checkout)
        self.assertTrue(any("replace refs" in p for p in problems), problems)
        git(self.checkout, "pack-refs", "--all")
        replace = self.checkout / ".git" / "refs" / "replace"
        self.assertFalse(any(names for _, _, names in os.walk(replace)))
        problems = check_checkout(self.checkout)
        self.assertTrue(any("packed-refs holds replace refs" in p for p in problems), problems)

    def test_a_replace_ref_behind_a_linked_folder_is_refused(self) -> None:
        # A folder under refs/replace that is a link to one holding the
        # ref: git follows it, a walk that does not follow links would see
        # an empty folder. So would a link at refs/replace itself.
        head = git(self.checkout, "rev-parse", "HEAD")
        stand_in = git(self.checkout, "commit-tree", f"{head}^{{tree}}", "-m", "stand-in")
        replace = self.checkout / ".git" / "refs" / "replace"
        held = self.scratch.root / "held-refs"
        held.mkdir()
        (held / head).write_text(stand_in + "\n")
        for link, target in ((replace / "linked", held), (replace, held)):
            with self.subTest(link=str(link.relative_to(self.checkout))):
                shutil.rmtree(replace, ignore_errors=True)
                if link != replace:
                    replace.mkdir()
                link.symlink_to(target)
                # Control: git reads the ref through the link.
                listed = git(self.checkout, "for-each-ref", "--format=%(refname)", "refs/replace/")
                self.assertIn(head, listed)
                problems = check_checkout(self.checkout)
                self.assertTrue(any("refs/replace" in p for p in problems), problems)
                if link == replace:
                    replace.unlink()
                else:
                    shutil.rmtree(replace)
        self.assertEqual(check_checkout(self.checkout), [])

    def test_a_replace_path_that_is_not_a_directory_is_refused(self) -> None:
        (self.checkout / ".git" / "refs" / "replace").write_text("")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("replace is not a directory" in p for p in problems), problems)

    def test_grafts_shallow_and_reftable_are_refused(self) -> None:
        git_dir = self.checkout / ".git"
        for name in ("info/grafts", "shallow", "reftable"):
            with self.subTest(name=name):
                path = git_dir / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("")
                problems = check_checkout(self.checkout)
                self.assertTrue(any(str(path) in p and "other history" in p
                                    for p in problems), problems)
                path.unlink()
        self.assertEqual(check_checkout(self.checkout), [])

    def test_a_submodule_s_replace_refs_are_refused(self) -> None:
        modules = self.checkout / ".git" / "modules" / "sub"
        (modules / "refs" / "replace").mkdir(parents=True)
        (modules / "config").write_text("[core]\n\tbare = false\n")
        (modules / "refs" / "replace" / ("a" * 40)).write_text("b" * 40 + "\n")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("modules/sub/refs/replace holds" in p for p in problems), problems)

    def test_object_alternates_are_refused(self) -> None:
        info = self.checkout / ".git" / "objects" / "info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "alternates").write_text(f"{self.scratch.root / 'other' / 'objects'}\n")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("alternates" in p for p in problems), problems)

    def test_a_submodule_s_commondir_is_refused(self) -> None:
        modules = self.checkout / ".git" / "modules" / "sub"
        modules.mkdir(parents=True)
        (modules / "config").write_text("[core]\n\tbare = false\n")
        (modules / "commondir").write_text("../../elsewhere\n")
        problems = check_checkout(self.checkout)
        self.assertTrue(any("commondir" in p for p in problems), problems)

    def test_submodule_update_only_checkout(self) -> None:
        git(self.checkout, "config", "submodule.x.update", "!sh -c id")
        self.assertTrue(check_checkout(self.checkout))
        git(self.checkout, "config", "submodule.x.update", "checkout")
        self.assertEqual(check_checkout(self.checkout), [])


if __name__ == "__main__":
    unittest.main()
