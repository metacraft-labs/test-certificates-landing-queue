"""The record store: compare-and-swap writes that never touch a working tree.

A session host keeps one checkout of the record store that several sessions
use at once, so a write must never depend on, or change, that checkout's
working tree or index. Uses real git repositories; nothing is mocked.
"""

from __future__ import annotations

import os
import shutil
import threading
import unittest
from unittest import mock
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.store import RecordStore, StoreError


class RecordStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.checkout = self.scratch.clone("records", self.scratch.root / "host" / "records")
        self.store = RecordStore(self.checkout, branch="main")

    def test_write_then_read(self) -> None:
        self.store.update("landing/r/branches/a.toml", lambda old: b"x = 1\n", "add a")
        self.assertEqual(self.store.read("landing/r/branches/a.toml"), b"x = 1\n")

    def test_a_failing_git_command_is_a_store_error(self) -> None:
        # Deleting a file writes only a tree object, through a git command
        # that raises on failure; an object database that cannot be written
        # makes it fail for real. Callers handle StoreError alone.
        self.store.update("f", lambda old: b"1", "one")
        objects = self.checkout / ".git" / "objects"

        def chmod(mode_off: int) -> None:
            for directory, subdirs, _ in os.walk(objects):
                os.chmod(directory, (os.stat(directory).st_mode | 0o200) & ~mode_off)

        if os.geteuid() == 0:
            self.skipTest("root writes into a read-only directory")
        chmod(0o222)
        self.addCleanup(chmod, 0)
        with self.assertRaises(StoreError) as caught:
            self.store.update("f", lambda old: None, "delete f")
        self.assertIn("git failed on the record store", str(caught.exception))

    def test_missing_file_reads_as_none(self) -> None:
        self.assertIsNone(self.store.read("landing/r/branches/none.toml"))

    def test_update_sees_the_current_value(self) -> None:
        self.store.update("f", lambda old: b"1", "one")
        seen = []
        self.store.update("f", lambda old: (seen.append(old), old + b"2")[1], "two")
        self.assertEqual(seen, [b"1"])
        self.assertEqual(self.store.read("f"), b"12")

    def test_the_write_reaches_the_remote(self) -> None:
        self.store.update("f", lambda old: b"v", "v")
        other = self.scratch.clone("records", self.scratch.root / "other")
        self.assertEqual((other / "f").read_bytes(), b"v")

    def test_the_working_tree_and_index_are_untouched(self) -> None:
        (self.checkout / "README").write_text("local edit\n")
        git(self.checkout, "add", "README")
        head = git(self.checkout, "rev-parse", "HEAD")
        self.store.update("f", lambda old: b"v", "v")
        self.assertEqual((self.checkout / "README").read_text(), "local edit\n")
        self.assertEqual(git(self.checkout, "diff", "--cached", "--name-only"), "README")
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), head)
        self.assertFalse((self.checkout / "f").exists())

    def test_a_lost_race_is_retried_on_the_new_value(self) -> None:
        other = RecordStore(self.scratch.clone("records", self.scratch.root / "other"), branch="main")
        calls = []

        def edit(old: bytes | None) -> bytes:
            calls.append(old)
            if len(calls) == 1:
                # Another writer lands between our read and our push.
                other.update("f", lambda o: b"theirs\n", "theirs")
            return (old or b"") + b"ours\n"

        self.store.update("f", edit, "ours")
        self.assertEqual(calls, [None, b"theirs\n"])
        self.assertEqual(self.store.read("f"), b"theirs\nours\n")

    def test_concurrent_writers_lose_nothing(self) -> None:
        stores = [
            RecordStore(self.scratch.clone("records", self.scratch.root / f"w{i}"), branch="main")
            for i in range(4)
        ]

        def writer(index: int, store: RecordStore) -> None:
            store.update(f"files/{index}", lambda old: f"{index}\n".encode(), f"write {index}")

        threads = [threading.Thread(target=writer, args=(i, s)) for i, s in enumerate(stores)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        for index in range(4):
            self.assertEqual(self.store.read(f"files/{index}"), f"{index}\n".encode())

    def test_writers_sharing_one_checkout_lose_nothing(self) -> None:
        errors = []

        def writer(index: int) -> None:
            try:
                for round_ in range(3):
                    self.store.update(
                        "shared", lambda old: (old or b"") + f"{index}.{round_}\n".encode(), "append"
                    )
            except Exception as error:  # reported below, with the thread's index
                errors.append((index, error))

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        lines = self.store.read("shared").decode().split()
        self.assertEqual(sorted(lines), sorted(f"{i}.{r}" for i in range(6) for r in range(3)))
        self.assertEqual(git(self.checkout, "for-each-ref", "refs/landing-queue/"), "")

    def test_writes_work_without_a_configured_identity(self) -> None:
        for name in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
            saved = os.environ.pop(name, None)
            if saved is not None:
                self.addCleanup(os.environ.__setitem__, name, saved)
        os.environ["EMAIL"] = ""
        self.addCleanup(os.environ.pop, "EMAIL", None)
        # In a global configuration of the test's own: the clone's local
        # configuration may hold only the queue's allow-listed keys.
        global_config = self.scratch.root / "global-gitconfig"
        global_config.write_text("[user]\n\tuseConfigOnly = true\n")
        saved_global = os.environ.get("GIT_CONFIG_GLOBAL")
        os.environ["GIT_CONFIG_GLOBAL"] = str(global_config)
        self.addCleanup(lambda: os.environ.__setitem__("GIT_CONFIG_GLOBAL", saved_global)
                        if saved_global is not None else os.environ.pop("GIT_CONFIG_GLOBAL", None))
        self.store.update("f", lambda old: b"v", "v")
        self.assertEqual(self.store.read("f"), b"v")

    def _hook(self, status: int) -> Path:
        """A real pre-push hook in the store clone that logs each push's
        refs (standard input) and exits with ``status``."""
        log = self.scratch.root / "hook.log"
        hook = self.checkout / ".git" / "hooks" / "pre-push"
        hook.write_text(f"#!/bin/sh\n{{ cat; echo end; }} >> '{log}'\nexit {status}\n")
        hook.chmod(0o755)
        return log

    def test_a_record_write_runs_the_store_s_pre_push_hook(self) -> None:
        log = self._hook(0)
        self.store.update("f", lambda old: b"v", "v")
        self.assertEqual(self.store.read("f"), b"v")
        runs = [block for block in log.read_text().split("end\n") if block]
        self.assertEqual(len(runs), 1, runs)
        self.assertIn(" refs/heads/main ", runs[0])

    def test_a_ref_file_write_runs_the_store_s_pre_push_hook(self) -> None:
        log = self._hook(0)
        self.store.update_ref_file("refs/landing/r/lease", "lease.toml",
                                   lambda old, message: b"held\n", "lease")
        runs = [block for block in log.read_text().split("end\n") if block]
        self.assertEqual(len(runs), 1, runs)
        self.assertIn(" refs/landing/r/lease ", runs[0])

    def test_a_refused_record_write_is_not_written_and_not_retried_unhooked(self) -> None:
        log = self._hook(1)
        with self.assertRaises(StoreError):
            self.store.update("f", lambda old: b"v", "v")
        self.assertIsNone(self.store.read("f"))
        runs = [block for block in log.read_text().split("end\n") if block]
        self.assertEqual(len(runs), 1, runs)

    def test_a_refused_ref_file_write_is_not_written(self) -> None:
        self._hook(1)
        with self.assertRaises(StoreError):
            self.store.update_ref_file("refs/landing/r/lease", "lease.toml",
                                       lambda old, message: b"held\n", "lease")
        self.assertIsNone(self.store.read_ref_file("refs/landing/r/lease", "lease.toml"))

    def test_a_store_hook_cannot_rewrite_the_user_s_global_configuration(self) -> None:
        global_config = self.scratch.root / "user-gitconfig"
        global_config.write_text("[user]\n\tname = Queue\n")
        before = global_config.read_bytes()
        hook = self.checkout / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/bin/sh\ngit config --global url./nowhere.insteadOf /x\nexit 0\n")
        hook.chmod(0o755)
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            self.store.update("f", lambda old: b"v", "v")
            self.store.update_ref_file("refs/landing/r/lease", "lease.toml",
                                       lambda old, message: b"held\n", "lease")
        self.assertEqual(global_config.read_bytes(), before)

    def test_a_bad_branch_name_is_refused(self) -> None:
        with self.assertRaises(StoreError):
            RecordStore(self.checkout, branch="main:refs/heads/x")

    def test_an_edit_returning_none_deletes(self) -> None:
        self.store.update("f", lambda old: b"v", "v")
        self.store.update("f", lambda old: None, "rm")
        self.assertIsNone(self.store.read("f"))

    def test_no_change_makes_no_commit(self) -> None:
        self.store.update("f", lambda old: b"v", "v")
        before = git(self.checkout, "ls-remote", "origin", "refs/heads/main").split()[0]
        self.store.update("f", lambda old: old, "same")
        self.assertEqual(git(self.checkout, "ls-remote", "origin", "refs/heads/main").split()[0], before)

    def test_paths_must_stay_inside_the_store(self) -> None:
        for bad in ("/abs", "../up", "a/../b", "", "a//b", ".git/config"):
            with self.subTest(bad=bad):
                with self.assertRaises(StoreError):
                    self.store.read(bad)

    def test_list_names_under_a_directory(self) -> None:
        self.store.update("landing/r/branches/a.toml", lambda old: b"1", "a")
        self.store.update("landing/r/branches/feat/x.toml", lambda old: b"2", "x")
        self.assertEqual(
            sorted(self.store.list("landing/r/branches")),
            ["landing/r/branches/a.toml", "landing/r/branches/feat/x.toml"],
        )
        self.assertEqual(self.store.list("landing/none"), [])


if __name__ == "__main__":
    unittest.main()


class StoreGuardTest(unittest.TestCase):
    """The store's clone is checked before each command that moves a ref."""

    setUp = RecordStoreTest.setUp

    def test_each_ref_moving_entry_refuses_a_planted_key(self) -> None:
        ran = self.scratch.root / "fsmonitor-ran"
        with open(self.checkout / ".git" / "config", "a") as config:
            config.write(f"[core]\n\tfsmonitor = touch {ran}\n")
        for name, call in (
            ("snapshot", lambda: self.store.snapshot().__enter__()),
            ("prune_private_refs", self.store.prune_private_refs),
            ("update", lambda: self.store.update("f", lambda old: b"1", "one")),
            ("update_ref_file", lambda: self.store.update_ref_file(
                "refs/landing/x", "f", lambda old, tip: b"1", "one")),
        ):
            with self.subTest(entry=name), self.assertRaises(StoreError) as caught:
                call()
            self.assertIn("core.fsmonitor", str(caught.exception))
        self.assertFalse(ran.exists())


class StorePushNamesItselfTest(unittest.TestCase):
    """The store's own push names the store to its hooks."""

    setUp = RecordStoreTest.setUp

    def test_the_store_push_hook_sees_landing_store(self) -> None:
        seen = self.scratch.root / "seen-store"
        hook = self.checkout / ".git" / "hooks" / "pre-push"
        hook.write_text(f'#!/bin/sh\nprintf %s "$LANDING_STORE" > {seen}\nexit 0\n')
        hook.chmod(0o755)
        self.store.update("f", lambda old: b"1", "one")
        self.assertEqual(seen.read_text(), str(self.checkout))


class SwitchOffCommitsTest(unittest.TestCase):
    """With the switch off, the queue's commits are unsigned whatever the
    user's own configuration says: --no-gpg-sign, and the ambient global
    configuration is not read for the commit."""

    setUp = RecordStoreTest.setUp

    def test_a_user_gpgsign_does_not_change_the_commit(self) -> None:
        user = self.scratch.root / "user-gitconfig"
        # A signing setup that would fail, or prompt, if it were used.
        user.write_text("[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = false\n"
                        "[i18n]\n\tcommitEncoding = ISO-8859-1\n"
                        "[user]\n\tname = Someone\n\temail = someone@example.invalid\n"
                        "\tsigningkey = DEADBEEF\n")
        saved = os.environ.get("GIT_CONFIG_GLOBAL")
        os.environ["GIT_CONFIG_GLOBAL"] = str(user)
        self.addCleanup(lambda: os.environ.__setitem__("GIT_CONFIG_GLOBAL", saved)
                        if saved is not None else os.environ.pop("GIT_CONFIG_GLOBAL", None))
        self.store.update("f", lambda old: b"1", "one")
        head = git(self.checkout, "rev-parse", "origin/main")
        raw = git(self.checkout, "cat-file", "commit", head)
        self.assertNotIn("gpgsig", raw)
        # Nothing else of the user's configuration shapes the commit either:
        # a commit encoding there would add an encoding header.
        self.assertNotIn("\nencoding ", raw)

    def test_the_identity_still_comes_from_the_user_s_configuration(self) -> None:
        user = self.scratch.root / "user-gitconfig"
        user.write_text("[user]\n\tname = Someone\n\temail = someone@example.invalid\n")
        for name in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME",
                     "GIT_COMMITTER_EMAIL", "GIT_CONFIG_GLOBAL"):
            saved = os.environ.pop(name, None)
            if saved is not None:
                self.addCleanup(os.environ.__setitem__, name, saved)
        os.environ["GIT_CONFIG_GLOBAL"] = str(user)
        self.addCleanup(os.environ.pop, "GIT_CONFIG_GLOBAL", None)
        self.store.update("f", lambda old: b"1", "one")
        raw = git(self.checkout, "cat-file", "commit", git(self.checkout, "rev-parse", "origin/main"))
        self.assertIn("author Someone <someone@example.invalid>", raw)
        self.assertIn("committer Someone <someone@example.invalid>", raw)


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is not on PATH")
class SignedStoreTest(unittest.TestCase):
    """With a signer (the switch on), the store's commits are signed with
    the queue's key and verified before the push; a signing failure pushes
    nothing and is never made unsigned."""

    setUp_store = RecordStoreTest.setUp

    def setUp(self) -> None:
        import hashlib
        import subprocess

        from landing_queue.signing import Signer

        self.setUp_store()
        keys = self.scratch.root / "keys"
        keys.mkdir(mode=0o700)
        key = keys / "queue"
        subprocess.run([shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f",
                        str(key)], check=True)
        pub_sha = hashlib.sha256(Path(f"{key}.pub").read_bytes().split()[1]).hexdigest()
        self.signer = Signer(key, Path(shutil.which("ssh-keygen")), "queue@example.invalid",
                             pub_sha)
        self.broken = Signer(key, Path("/bin/false"), "queue@example.invalid", pub_sha)

    def test_a_store_commit_is_signed_and_verifies(self) -> None:
        store = RecordStore(self.checkout, branch="main", signer=self.signer)
        store.update("f", lambda old: b"1", "one")
        head = git(self.checkout, "rev-parse", "origin/main")
        self.assertIn("gpgsig", git(self.checkout, "cat-file", "commit", head))
        self.signer.verify(self.checkout, head)

    def test_a_swapped_key_file_signs_but_is_refused_before_the_push(self) -> None:
        import subprocess

        store = RecordStore(self.checkout, branch="main", signer=self.signer)
        store.update("f", lambda old: b"1", "one")
        before = git(self.checkout, "ls-remote", "origin", "refs/heads/main")
        # Another key put where the pinned one was.
        for suffix in ("", ".pub"):
            Path(f"{self.signer.key}{suffix}").unlink()
        subprocess.run([shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f",
                        str(self.signer.key)], check=True)
        with self.assertRaises(StoreError):
            store.update("f", lambda old: b"2", "two")
        self.assertEqual(git(self.checkout, "ls-remote", "origin", "refs/heads/main"), before)

    def test_a_signing_failure_pushes_nothing(self) -> None:
        before = git(self.checkout, "ls-remote", "origin", "refs/heads/main")
        store = RecordStore(self.checkout, branch="main", signer=self.broken)
        with self.assertRaises(StoreError):
            store.update("f", lambda old: b"1", "one")
        self.assertEqual(git(self.checkout, "ls-remote", "origin", "refs/heads/main"), before)
