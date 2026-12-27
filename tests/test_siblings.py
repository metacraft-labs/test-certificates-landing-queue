"""Moving sibling checkouts to the pins of the tree being gated.

Uses real git repositories and a real pins command (a small Python script
run as a child process); nothing is mocked. The pins command stands in for
a project's own one, which reads that project's lock files: the shared
project only runs it and acts on what it prints.
"""

from __future__ import annotations

import hashlib

import os
import subprocess
import sys
import textwrap
import unittest
from unittest import mock
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment
from landing_queue.gitcmd import git_env

from landing_queue import hookset, siblings
from landing_queue.siblings import (
    PinsInconsistent,
    SiblingError,
    SiblingPin,
    move_siblings,
    parse_pins,
    read_pins,
)

A = "a" * 40
B = "b" * 64


class ParsePinsTest(unittest.TestCase):
    def test_lines(self) -> None:
        self.assertEqual(
            parse_pins(f"libs/one {A}\n\nthree {B}\n"),
            [SiblingPin("libs/one", A), SiblingPin("three", B)],
        )

    def assertRefused(self, text: str, fragment: str) -> None:
        with self.assertRaises(SiblingError) as caught:
            parse_pins(text)
        self.assertIn(fragment, str(caught.exception))

    def test_malformed_line(self) -> None:
        self.assertRefused("one\n", "expected '<path> <commit id>'")
        self.assertRefused(f"one {A} extra\n", "expected '<path> <commit id>'")

    def test_not_a_full_commit_id(self) -> None:
        self.assertRefused("one abc123\n", "full commit id")
        self.assertRefused(f"one {A.upper()}\n", "full commit id")

    def test_path_must_stay_inside_the_workspace(self) -> None:
        for bad in ("/abs", "../up", "a/../../up", ".", "a//b", "a/"):
            with self.subTest(bad=bad):
                self.assertRefused(f"{bad} {A}\n", "relative path")

    def test_duplicate_path(self) -> None:
        self.assertRefused(f"one {A}\none {A}\n", "twice")


def pins_script(directory: Path, body: str) -> list[str]:
    """Write a pins command and return its argv."""
    script = directory / "pins.py"
    script.write_text(textwrap.dedent(body))
    return [sys.executable, str(script)]


class ReadPinsTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.checkout = self.scratch.root / "gate"
        self.checkout.mkdir()

    def test_exit_0_returns_the_pins(self) -> None:
        argv = pins_script(self.checkout, f"print('one {A}')\n")
        self.assertEqual(read_pins(argv, self.checkout), [SiblingPin("one", A)])

    def test_runs_in_the_gate_checkout(self) -> None:
        (self.checkout / "marker").write_text(f"one {A}\n")
        argv = pins_script(self.checkout, "print(open('marker').read())\n")
        self.assertEqual(read_pins(argv, self.checkout), [SiblingPin("one", A)])

    def test_exit_2_is_inconsistent_pins_with_the_output(self) -> None:
        argv = pins_script(
            self.checkout,
            "import sys\nprint('the lock files disagree on one', file=sys.stderr)\nsys.exit(2)\n",
        )
        with self.assertRaises(PinsInconsistent) as caught:
            read_pins(argv, self.checkout)
        self.assertIn("disagree on one", caught.exception.output)

    def test_other_exit_is_a_queue_error(self) -> None:
        argv = pins_script(self.checkout, "import sys\nprint('boom', file=sys.stderr)\nsys.exit(1)\n")
        with self.assertRaises(SiblingError) as caught:
            read_pins(argv, self.checkout)
        self.assertNotIsInstance(caught.exception, PinsInconsistent)
        self.assertIn("boom", str(caught.exception))

    def test_command_that_does_not_exist(self) -> None:
        with self.assertRaises(SiblingError):
            read_pins([str(self.checkout / "no-such-command")], self.checkout)

    def test_a_hung_command_times_out(self) -> None:
        argv = pins_script(self.checkout, "import time\ntime.sleep(30)\n")
        with self.assertRaises(SiblingError) as caught:
            read_pins(argv, self.checkout, timeout=0.5)
        self.assertIn("longer than", str(caught.exception))

    def test_a_timeout_stops_the_commands_children_too(self) -> None:
        marker = self.checkout / "late"
        argv = pins_script(
            self.checkout,
            f"""
            import subprocess, sys, time
            subprocess.Popen([sys.executable, "-c",
                "import time, pathlib; time.sleep(2); pathlib.Path({str(marker)!r}).write_text('x')"])
            time.sleep(30)
            """,
        )
        with self.assertRaises(SiblingError):
            read_pins(argv, self.checkout, timeout=0.5)
        import time

        time.sleep(3)
        self.assertFalse(marker.exists(), "a grandchild of the timed-out command kept running")

    def test_the_command_gets_no_stdin(self) -> None:
        argv = pins_script(self.checkout, f"import sys\nsys.stdin.read()\nprint('one {A}')\n")
        self.assertEqual(read_pins(argv, self.checkout, timeout=10), [SiblingPin("one", A)])

    def test_output_that_is_not_utf8(self) -> None:
        argv = pins_script(self.checkout, "import sys\nsys.stdout.buffer.write(b'one \\xff\\n')\n")
        with self.assertRaises(SiblingError) as caught:
            read_pins(argv, self.checkout)
        self.assertIn("not UTF-8", str(caught.exception))


class MoveSiblingsTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.workspace = self.scratch.root / "workspace"
        self.workspace.mkdir()
        self.scratch.origin("lib")
        self.first = git(self.scratch.seed("lib"), "rev-parse", "HEAD")
        self.sibling = self.scratch.clone("lib", self.workspace / "libs" / "lib")

    def head(self) -> str:
        return git(self.sibling, "rev-parse", "HEAD")

    def test_moves_a_checkout_to_its_pin_already_present(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        git(self.sibling, "fetch", "--quiet", "origin")
        move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertEqual(self.head(), second)
        # Detached: the queue never moves a branch the checkout's owner uses.
        self.assertEqual(git(self.sibling, "rev-parse", "--abbrev-ref", "HEAD"), "HEAD")

    def test_fetches_a_pin_the_checkout_lacks(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        with self.assertRaises(subprocess.CalledProcessError):
            git(self.sibling, "cat-file", "-e", f"{second}^{{commit}}")
        move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertEqual(self.head(), second)

    def test_moves_backwards_too(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        git(self.sibling, "pull", "--quiet", "--ff-only", "origin", "main")
        self.assertEqual(self.head(), second)
        move_siblings([SiblingPin("libs/lib", self.first)], self.workspace)
        self.assertEqual(self.head(), self.first)

    def test_already_at_the_pin(self) -> None:
        move_siblings([SiblingPin("libs/lib", self.first)], self.workspace)
        self.assertEqual(self.head(), self.first)

    def test_refuses_a_checkout_with_tracked_changes(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        (self.sibling / "README").write_text("edited\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertIn("tracked changes", str(caught.exception))
        self.assertEqual(self.head(), self.first)
        self.assertEqual((self.sibling / "README").read_text(), "edited\n")

    def test_untracked_files_are_refused_and_named(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        (self.sibling / "scratch.rs").write_text("x\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertIn("scratch.rs", str(caught.exception))
        self.assertEqual(self.head(), self.first)

    def test_both_kinds_of_change_are_named_and_the_listing_capped(self) -> None:
        (self.sibling / "README").write_text("edited\n")
        for index in range(30):
            (self.sibling / f"stray{index:02}").write_text("x\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", self.first)], self.workspace)
        message = str(caught.exception)
        self.assertIn("tracked changes and untracked files", message)
        self.assertIn("... and 11 more", message)

    def test_an_untracked_directory_is_listed_once(self) -> None:
        (self.sibling / "node_modules" / "deep").mkdir(parents=True)
        for index in range(50):
            (self.sibling / "node_modules" / "deep" / f"m{index}").write_text("x\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", self.first)], self.workspace)
        self.assertIn("?? node_modules/", str(caught.exception))
        self.assertNotIn("m49", str(caught.exception))

    def test_ignored_files_do_not_block(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        (Path(git(self.sibling, "rev-parse", "--absolute-git-dir")) / "info" / "exclude").write_text("/build/\n")
        (self.sibling / "build").mkdir()
        (self.sibling / "build" / "out.o").write_text("x\n")
        move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertEqual(self.head(), second)
        self.assertTrue((self.sibling / "build" / "out.o").exists())

    def test_a_bisect_in_progress_is_refused(self) -> None:
        (Path(git(self.sibling, "rev-parse", "--absolute-git-dir")) / "BISECT_LOG").write_text("# bisect\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", self.first)], self.workspace)
        self.assertIn("BISECT_LOG", str(caught.exception))

    def test_a_stalled_fetch_times_out(self) -> None:
        hang = self.scratch.root / "hang.sh"
        hang.write_text("#!/bin/sh\nsleep 60\n")
        hang.chmod(0o755)
        git(self.sibling, "config", "remote.origin.uploadpack", str(hang))
        # The planted uploadpack is how the fetch is made to stall; the
        # guard before a ref move would refuse it first, so it is switched
        # off for this test alone (the one mock here), which is about the
        # fetch's own time limit.
        with mock.patch.object(siblings, "guard_ref_move", return_value=[]), \
                self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", "e" * 40)], self.workspace, fetch_timeout=1.0)
        self.assertIn("longer than", str(caught.exception))
        self.assertEqual(self.head(), self.first)

    def test_missing_checkout(self) -> None:
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/absent", self.first)], self.workspace)
        self.assertIn("libs/absent", str(caught.exception))

    def test_path_inside_another_repository_is_not_a_checkout(self) -> None:
        (self.sibling / "sub").mkdir()
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib/sub", self.first)], self.workspace)
        self.assertIn("not the top of a git checkout", str(caught.exception))

    def test_pin_the_remote_does_not_have(self) -> None:
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", "c" * 40)], self.workspace)
        self.assertIn("c" * 12, str(caught.exception))
        self.assertEqual(self.head(), self.first)

    def test_symlink_out_of_the_workspace_is_refused(self) -> None:
        outside = self.scratch.clone("lib", self.scratch.root / "outside" / "lib")
        (self.workspace / "escape").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("escape", self.first)], self.workspace)
        self.assertIn("symbolic link", str(caught.exception))

    def test_symlink_to_the_workspace_root_is_refused(self) -> None:
        (self.workspace / "self").symlink_to(self.workspace, target_is_directory=True)
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("self", self.first)], self.workspace)
        self.assertIn("symbolic link", str(caught.exception))

    def test_a_protected_checkout_is_refused(self) -> None:
        gate = self.scratch.clone("lib", self.workspace / "gate")
        before = git(gate, "rev-parse", "--abbrev-ref", "HEAD")
        for path in ("gate", "libs"):
            with self.subTest(path=path):
                protected = [gate] if path == "gate" else [self.sibling]
                with self.assertRaises(SiblingError) as caught:
                    move_siblings([SiblingPin(path, self.first)], self.workspace, protected=protected)
                self.assertIn("protected path", str(caught.exception))
        self.assertEqual(git(gate, "rev-parse", "--abbrev-ref", "HEAD"), before)

    def test_a_path_inside_a_protected_one_is_refused(self) -> None:
        with self.assertRaises(SiblingError) as caught:
            move_siblings(
                [SiblingPin("libs/lib", self.first)], self.workspace, protected=[self.workspace / "libs"]
            )
        self.assertIn("protected path", str(caught.exception))

    def test_an_operation_in_progress_is_refused(self) -> None:
        (Path(git(self.sibling, "rev-parse", "--absolute-git-dir")) / "MERGE_HEAD").write_text(self.first + "\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", self.first)], self.workspace)
        self.assertIn("MERGE_HEAD", str(caught.exception))

    def test_hidden_changes_are_refused(self) -> None:
        git(self.sibling, "update-index", "--skip-worktree", "README")
        (self.sibling / "README").write_text("hidden edit\n")
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertIn("skip-worktree", str(caught.exception))
        self.assertEqual((self.sibling / "README").read_text(), "hidden edit\n")

    def test_a_sparse_checkout_is_refused(self) -> None:
        # `git sparse-checkout set` turns on extensions.worktreeConfig, which
        # the local-configuration allow-list refuses: with it git would read
        # a config.worktree file the check does not.
        second = self.scratch.commit_on_origin("lib", "guide", "2\n")
        git(self.sibling, "sparse-checkout", "set", "--no-cone", "/README")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertIn("extensions.worktreeconfig", str(caught.exception).lower())
        self.assertEqual(self.head(), self.first)

    def test_an_inherited_git_dir_does_not_redirect_the_move(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        other = self.scratch.clone("lib", self.scratch.root / "other")
        (other / "README").write_text("dirty elsewhere\n")
        os.environ["GIT_DIR"] = str(other / ".git")
        self.addCleanup(os.environ.pop, "GIT_DIR", None)
        move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertEqual(self.head(), second)


class SiblingGuardTest(unittest.TestCase):
    """A sibling's configuration is checked before git runs in it, and
    with a manifest its hooks directory too."""

    setUp = MoveSiblingsTest.setUp
    head = MoveSiblingsTest.head

    def test_a_planted_key_refuses_with_nothing_run_and_nothing_moved(self) -> None:
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        ran = self.scratch.root / "fsmonitor-ran"
        with open(self.sibling / ".git" / "config", "a") as config:
            config.write(f"[core]\n\tfsmonitor = touch {ran}\n")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", second)], self.workspace)
        self.assertIn("core.fsmonitor", str(caught.exception))
        self.assertFalse(ran.exists())
        self.assertEqual(self.head(), self.first)

    def test_an_extra_hook_refuses_with_a_manifest(self) -> None:
        hooks = self.sibling / ".git" / "hooks"
        for sample in hooks.glob("*.sample"):
            sample.unlink()
        managed = hooks / "pre-push"
        managed.write_text("#!/bin/sh\n")
        managed.chmod(0o755)
        manifest_file = self.scratch.root / "managed-hooks"
        manifest_file.write_text(
            f"sibling pre-push {hashlib.sha256(managed.read_bytes()).hexdigest()}\n")
        manifest = hookset.parse_manifest(manifest_file)
        second = self.scratch.commit_on_origin("lib", "f", "2\n")
        git(self.sibling, "fetch", "--quiet", "origin")
        move_siblings([SiblingPin("libs/lib", second)], self.workspace, managed_hooks=manifest)
        self.assertEqual(self.head(), second)
        extra = hooks / "post-checkout"
        extra.write_text("#!/bin/sh\n")
        extra.chmod(0o755)
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("libs/lib", self.first)], self.workspace,
                          managed_hooks=manifest)
        self.assertIn("post-checkout", str(caught.exception))
        self.assertEqual(self.head(), second)


class MoveSeveralSiblingsTest(unittest.TestCase):
    """Either every sibling reaches its pin, or none moves."""

    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.workspace = self.scratch.root / "workspace"
        for name in ("a", "b"):
            self.scratch.origin(name)
            self.scratch.clone(name, self.workspace / name)
        self.start = {name: git(self.workspace / name, "rev-parse", "HEAD") for name in ("a", "b")}

    def branch_and_head(self, name: str) -> tuple[str, str]:
        """The branch checked out ("HEAD" when detached) and the commit.

        Read from the full ref: --abbrev-ref prints "heads/main" when a tag
        "main" also exists.
        """
        checkout = self.workspace / name
        ref = subprocess.run(
            ["git", "symbolic-ref", "--quiet", "HEAD"],
            cwd=checkout,
            capture_output=True,
            text=True,
            env=git_env(),
        ).stdout.strip()
        branch = ref.removeprefix("refs/heads/") if ref else "HEAD"
        return branch, git(checkout, "rev-parse", "HEAD")

    def block_checkout(self, name: str) -> None:
        git_dir = Path(git(self.workspace / name, "rev-parse", "--absolute-git-dir"))
        (git_dir / "index.lock").write_text("")

    def assertUnmoved(self) -> None:
        for name in ("a", "b"):
            checkout = self.workspace / name
            self.assertEqual(self.branch_and_head(name), ("main", self.start[name]))
            self.assertEqual(git(checkout, "status", "--porcelain", "--untracked-files=no"), "")
        # The file the pinned commit of a adds must be gone again.
        self.assertFalse((self.workspace / "a" / "f").exists())

    def test_a_failed_fetch_moves_nothing(self) -> None:
        a2 = self.scratch.commit_on_origin("a", "f", "2\n")
        with self.assertRaises(SiblingError):
            move_siblings([SiblingPin("a", a2), SiblingPin("b", "d" * 40)], self.workspace)
        self.assertUnmoved()

    def test_a_failed_checkout_restores_the_ones_already_moved(self) -> None:
        a2 = self.scratch.commit_on_origin("a", "f", "2\n")
        b2 = self.scratch.commit_on_origin("b", "f", "2\n")
        # A stale index.lock makes git refuse the checkout of b, after a has
        # already moved; nothing before the checkout needs that lock.
        self.block_checkout("b")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("a", a2), SiblingPin("b", b2)], self.workspace)
        self.assertIn("restored", str(caught.exception))
        self.assertUnmoved()

    def test_restores_the_branch_when_a_tag_has_the_same_name(self) -> None:
        git(self.workspace / "a", "tag", "main")
        a2 = self.scratch.commit_on_origin("a", "f", "2\n")
        b2 = self.scratch.commit_on_origin("b", "f", "2\n")
        self.block_checkout("b")
        with self.assertRaises(SiblingError) as caught:
            move_siblings([SiblingPin("a", a2), SiblingPin("b", b2)], self.workspace)
        self.assertNotIn("NOT restored", str(caught.exception))
        self.assertEqual(
            git(self.workspace / "a", "symbolic-ref", "HEAD"), "refs/heads/main"
        )
        self.assertUnmoved()

    def test_restores_a_detached_checkout_to_its_commit(self) -> None:
        git(self.workspace / "a", "checkout", "--quiet", "--detach")
        a2 = self.scratch.commit_on_origin("a", "f", "2\n")
        b2 = self.scratch.commit_on_origin("b", "f", "2\n")
        self.block_checkout("b")
        with self.assertRaises(SiblingError):
            move_siblings([SiblingPin("a", a2), SiblingPin("b", b2)], self.workspace)
        self.assertEqual(self.branch_and_head("a"), ("HEAD", self.start["a"]))
        self.assertFalse((self.workspace / "a" / "f").exists())

    def test_both_move(self) -> None:
        a2 = self.scratch.commit_on_origin("a", "f", "2\n")
        b2 = self.scratch.commit_on_origin("b", "f", "2\n")
        move_siblings([SiblingPin("a", a2), SiblingPin("b", b2)], self.workspace)
        self.assertEqual(self.branch_and_head("a"), ("HEAD", a2))
        self.assertEqual(self.branch_and_head("b"), ("HEAD", b2))


if __name__ == "__main__":
    unittest.main()
