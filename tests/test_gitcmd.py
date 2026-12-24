"""Running git: no inherited repository, no prompt, no unbounded wait.

Uses real git and a real local remote whose upload-pack never answers;
nothing is mocked.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path
from unittest import mock

import envcheck
from gitfixture import Scratch, git, pin_git_environment

from landing_queue import gitcmd


class GitEnvTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()

    def test_ssh_never_prompts_by_default(self) -> None:
        for name in ("GIT_SSH_COMMAND", "GIT_SSH"):
            saved = os.environ.pop(name, None)
            if saved is not None:
                self.addCleanup(os.environ.__setitem__, name, saved)
        envcheck.assert_variable(self, gitcmd.git_env(), "GIT_SSH_COMMAND", "ssh -o BatchMode=yes")

    def test_a_callers_ssh_command_is_kept(self) -> None:
        os.environ["GIT_SSH_COMMAND"] = "ssh -i key"
        self.addCleanup(os.environ.pop, "GIT_SSH_COMMAND", None)
        envcheck.assert_variable(self, gitcmd.git_env(), "GIT_SSH_COMMAND", "ssh -i key")

    def test_no_askpass_dialog(self) -> None:
        os.environ["SSH_ASKPASS"] = "some-dialog"
        self.addCleanup(os.environ.pop, "SSH_ASKPASS", None)
        env = gitcmd.git_env()
        envcheck.assert_variable(self, env, "GIT_ASKPASS", "false")
        envcheck.assert_variable(self, env, "SSH_ASKPASS_REQUIRE", "never")

    def test_object_store_redirections_are_dropped(self) -> None:
        for name in ("GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS", "GIT_GRAFT_FILE",
                     "GIT_SHALLOW_FILE", "GIT_QUARANTINE_PATH", "GIT_DIR"):
            os.environ[name] = "x"
            self.addCleanup(os.environ.pop, name, None)
        env = gitcmd.git_env()
        envcheck.assert_lacks(self, env, "GIT_REPLACE_REF_BASE", "GIT_GRAFT_FILE",
                              "GIT_SHALLOW_FILE", "GIT_QUARANTINE_PATH", "GIT_DIR")
        # Not dropped but set: replace refs are never followed.
        envcheck.assert_variable(self, env, "GIT_NO_REPLACE_OBJECTS", "1")


class SshChoiceTest(unittest.TestCase):
    """Batch mode is added without overriding how the host reaches origin."""

    def setUp(self) -> None:
        pin_git_environment()
        for name in ("GIT_SSH_COMMAND", "GIT_SSH"):
            saved = os.environ.pop(name, None)
            if saved is not None:
                self.addCleanup(os.environ.__setitem__, name, saved)
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("lib")
        self.clone = self.scratch.clone("lib", self.scratch.root / "clone")

    def test_a_configured_ssh_command_is_kept_and_made_batch(self) -> None:
        git(self.clone, "config", "core.sshCommand", "ssh -i /keys/deploy")
        self.assertEqual(
            gitcmd.git_env(self.clone)["GIT_SSH_COMMAND"], "ssh -i /keys/deploy -o BatchMode=yes"
        )

    def test_git_ssh_is_left_alone(self) -> None:
        os.environ["GIT_SSH"] = "/usr/local/bin/ssh-wrapper"
        self.addCleanup(os.environ.pop, "GIT_SSH", None)
        envcheck.assert_lacks(self, gitcmd.git_env(self.clone), "GIT_SSH_COMMAND")

    def test_without_configuration_plain_ssh_in_batch_mode(self) -> None:
        envcheck.assert_variable(self, gitcmd.git_env(self.clone), "GIT_SSH_COMMAND", "ssh -o BatchMode=yes")


class TimeoutTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("lib")
        self.clone = self.scratch.clone("lib", self.scratch.root / "clone")
        # A remote that accepts the connection and never answers: git runs
        # the configured upload-pack locally, and this one only sleeps.
        hang = self.scratch.root / "hang.sh"
        hang.write_text("#!/bin/sh\nsleep 60\n")
        hang.chmod(0o755)
        git(self.clone, "config", "remote.origin.uploadpack", str(hang))

    def test_a_stalled_fetch_times_out(self) -> None:
        started = time.monotonic()
        with self.assertRaises(gitcmd.GitError) as caught:
            gitcmd.run(self.clone, "fetch", "origin", timeout=1.0)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("longer than", str(caught.exception))



class LocaleTest(unittest.TestCase):
    def test_git_messages_are_untranslated(self) -> None:
        from test_batch import GERMAN, require_german_git

        pin_git_environment()
        require_german_git(self)
        scratch = Scratch()
        self.addCleanup(scratch.close)
        with unittest.mock.patch.dict(os.environ, GERMAN):
            done = gitcmd.run(scratch.root, "rev-parse", "--verify", "no-such-revision")
        self.assertIn("fatal:", gitcmd.text(done.stderr))


if __name__ == "__main__":
    unittest.main()


class NoSystemConfigTest(unittest.TestCase):
    """The queue's git never reads the system configuration, switch on or
    off: a system `filter.*` driver with a candidate's `.gitattributes`
    would otherwise run a program as the queue's user."""

    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-nosystem-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.system = self.dir / "system-gitconfig"
        self.system.write_text("[landingqueue]\n\tmarker = from-system\n")
        subprocess.run(["git", "init", "--quiet", str(self.dir / "repo")], check=True)

    def test_git_env_always_sets_nosystem(self) -> None:
        with mock.patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "0"}):
            envcheck.assert_variable(self, gitcmd.git_env(), "GIT_CONFIG_NOSYSTEM", "1")

    def test_git_env_always_ignores_replace_refs(self) -> None:
        with mock.patch.dict(os.environ, {"GIT_NO_REPLACE_OBJECTS": "0"}):
            envcheck.assert_variable(self, gitcmd.git_env(), "GIT_NO_REPLACE_OBJECTS", "1")

    def test_a_replace_ref_is_never_followed(self) -> None:
        # With one, git reads another commit wherever the replaced one is
        # named: a check or signature verification of the pushed commit
        # would judge a different one.
        repo = self.dir / "repo"
        ids = []
        for message in ("real", "stand-in"):
            done = subprocess.run(
                ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                 "commit-tree", "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "-m", message],
                cwd=repo, check=True, capture_output=True, text=True,
                env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
            ids.append(done.stdout.strip())
        subprocess.run(["git", "replace", ids[0], ids[1]], cwd=repo, check=True)
        shown = gitcmd.git(repo, "log", "-1", "--format=%s", ids[0])
        self.assertEqual(shown, "real")

    def test_a_system_config_is_never_read(self) -> None:
        with mock.patch.dict(os.environ, {"GIT_CONFIG_SYSTEM": str(self.system),
                                          "GIT_CONFIG_NOSYSTEM": "0"}):
            done = gitcmd.run(self.dir / "repo", "config", "--get", "landingqueue.marker")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(gitcmd.text(done.stdout), "")


class HookEnvNoSystemTest(unittest.TestCase):
    def test_the_hook_client_never_reads_the_system_config(self) -> None:
        from landing_queue import hookenv
        with mock.patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "0"}):
            envcheck.assert_variable(self, hookenv.git_env(), "GIT_CONFIG_NOSYSTEM", "1")


class HookEnvNoReplaceTest(unittest.TestCase):
    """The hook's git, like the queue's, never follows a replace ref."""

    def test_the_hook_s_git_env_ignores_replace_refs(self) -> None:
        from landing_queue import hookenv
        with mock.patch.dict(os.environ, {"GIT_NO_REPLACE_OBJECTS": "0"}):
            envcheck.assert_variable(self, hookenv.git_env(), "GIT_NO_REPLACE_OBJECTS", "1")

    def test_the_hook_s_git_never_follows_a_replace_ref(self) -> None:
        from landing_queue import hookenv
        with tempfile.TemporaryDirectory() as scratch:
            repo = Path(scratch) / "repo"
            environment = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
                           "GIT_CONFIG_GLOBAL": os.devnull}
            subprocess.run(["git", "init", "-q", str(repo)], check=True, env=environment)
            ids = []
            for message in ("real", "stand-in"):
                done = subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                     "commit-tree", "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "-m", message],
                    cwd=repo, check=True, capture_output=True, text=True, env=environment)
                ids.append(done.stdout.strip())
            subprocess.run(["git", "replace", ids[0], ids[1]], cwd=repo, check=True,
                           env=environment)
            # Control: a plain git follows the replace ref.
            plain = subprocess.run(["git", "log", "-1", "--format=%s", ids[0]], cwd=repo,
                                   check=True, capture_output=True, text=True, env=environment)
            self.assertEqual(plain.stdout.strip(), "stand-in")
            with mock.patch.dict(os.environ, {"GIT_NO_REPLACE_OBJECTS": "0"}):
                status, shown = hookenv.run_git(repo, "log", "-1", "--format=%s", ids[0])
            self.assertEqual((status, shown.strip()), (0, "real"))


class PinnedGlobalTest(unittest.TestCase):
    """With a pinned global configuration registered (the switch on), every
    git command reads it as its global configuration, and a pin that no
    longer checks refuses the command."""

    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="landing-queue-pin-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(gitcmd.unpin_global)
        self.pinned = self.dir / "gitconfig"
        self.pinned.write_text("[landingqueue]\n\tmarker = pinned\n")
        self.good = True

        def check() -> None:
            if not self.good:
                raise gitcmd.GitError("the pinned git configuration changed")

        gitcmd.pin_global(self.pinned, check)
        subprocess.run(["git", "init", "--quiet", str(self.dir / "repo")], check=True)

    def test_git_reads_the_pinned_file(self) -> None:
        self.assertEqual(gitcmd.git(self.dir / "repo", "config", "--global", "landingqueue.marker"),
                         "pinned")

    def test_the_pin_outranks_a_later_environment_change(self) -> None:
        # pin_global also writes the process environment, but that can be
        # changed afterwards (by a library, a test, a hook runner): every git
        # command still reads the pinned file.
        other = self.dir / "other-gitconfig"
        other.write_text("[landingqueue]\n\tmarker = other\n")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(other)}):
            envcheck.assert_variable(self, gitcmd.git_env(self.dir / "repo"), "GIT_CONFIG_GLOBAL",
                             str(self.pinned))
            self.assertEqual(gitcmd.git(self.dir / "repo", "config", "--global",
                                        "landingqueue.marker"), "pinned")

    def test_a_pin_that_no_longer_checks_refuses_the_command(self) -> None:
        self.good = False
        with self.assertRaises(gitcmd.GitError) as caught:
            gitcmd.run(self.dir / "repo", "status")
        self.assertIn("changed", str(caught.exception))
