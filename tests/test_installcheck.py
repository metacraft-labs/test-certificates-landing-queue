"""The install check (D1): the installed program is exactly the recorded
commit of the remote, judged from a fresh clone, never from a queue
checkout.

Real git and real directories. The remote is a local repository reached
through a file:// url, which the record accepts only when the test allows
it; a deployment's is https. The trusted owner is the test user, standing
in for root.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import envcheck
from gitfixture import Scratch, git, pin_git_environment

from landing_queue.installcheck import InstallCheckError, Record, parse_record, verify_install

COMMIT = "0123456789abcdef0123456789abcdef01234567"


class ParseRecordTest(unittest.TestCase):
    def good(self) -> str:
        return (f"commit={COMMIT}\nremote=https://github.com/org/repo\n"
                "ref=refs/heads/agents\n")

    def test_the_strict_form_parses(self) -> None:
        record = parse_record(self.good().encode())
        self.assertEqual(record, Record(COMMIT, "https://github.com/org/repo",
                                        "refs/heads/agents", None))

    def test_anything_else_refuses(self) -> None:
        good = self.good()
        for text in (good.replace(COMMIT, COMMIT.upper()), good.replace(COMMIT, COMMIT[:12]),
                     good + f"commit={COMMIT}\n", "# comment\n" + good, good + "\n",
                     good.replace("\n", "\r\n"), good.replace("ref=", "branch="),
                     good.replace("https://", "http://"),
                     good.replace("https://", "https://user@"),
                     good.replace("org/repo", "org/repo?x=1"),
                     good.replace("org/repo", "org/repo#f"),
                     good.replace("org/repo", "org/repo.git"),
                     good.replace("github.com", "GitHub.com"),
                     good.replace("github.com", "github.com:443"),
                     good.replace("refs/heads/agents", "refs/heads/*"),
                     good.replace("refs/heads/agents", "agents"),
                     good.replace(f"commit={COMMIT}\n", ""),
                     good + "credential=relative/path\n"):
            with self.subTest(text=text[:60]), self.assertRaises(InstallCheckError):
                parse_record(text.encode())

    def test_a_carriage_return_is_named(self) -> None:
        # Each value check would refuse a trailing "\r" too; the line-ending
        # check comes first so the refusal says what is actually wrong.
        with self.assertRaises(InstallCheckError) as caught:
            parse_record(self.good().replace("\n", "\r\n").encode())
        self.assertIn("LF-ended", str(caught.exception))

    def test_a_credential_shaped_value_refuses(self) -> None:
        token = "ghp" + "_" + "y" * 36
        with self.assertRaises(InstallCheckError) as caught:
            parse_record(self.good().replace("agents", f"agents{token}").encode())
        self.assertNotIn(token, str(caught.exception))


class VerifyInstallTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("prog")
        seed = self.scratch.seed("prog")
        (seed / "src").mkdir()
        (seed / "src" / "main.py").write_text("print('hi')\n")
        (seed / "run.sh").write_text("#!/bin/sh\n")
        (seed / "run.sh").chmod(0o755)
        # A tracked link, so a link is judged by its target, as git keeps it.
        (seed / "start").symlink_to("run.sh")
        git(seed, "add", ".")
        git(seed, "commit", "--quiet", "-m", "program")
        git(seed, "push", "--quiet", "origin", "main")
        self.commit = git(seed, "rev-parse", "HEAD")
        self.remote = (self.scratch.root / "origins" / "prog.git").resolve().as_uri()
        self.install = self.scratch.clone("prog", self.scratch.root / "install")
        self.work = self.scratch.root / "work-root"
        self.work.mkdir(mode=0o755)
        self.record = self.scratch.root / "install.record"
        self.write_record(self.commit)

    def write_record(self, commit: str, ref: str = "refs/heads/main") -> None:
        self.record.write_text(f"commit={commit}\nremote={self.remote}\nref={ref}\n")
        self.record.chmod(0o644)
        self.digest = hashlib.sha256(self.record.read_bytes()).hexdigest()

    def verify(self, digest: str | None = None, instance_files=()) -> None:
        verify_install(self.install, self.record, digest or self.digest, self.work,
                       Path(shutil.which("git")), owners=(0, os.getuid()), group=os.getgid(),
                       allow_file_remote=True, instance_files=tuple(instance_files))

    def instance(self, mode: int = 0o640) -> Path:
        directory = self.scratch.root / "etc"
        directory.mkdir(exist_ok=True)
        directory.chmod(0o755)
        path = directory / "gate.env"
        path.write_text("LANDING_REPO=proj\n")
        path.chmod(mode)
        return path

    def test_a_root_instance_file_passes(self) -> None:
        self.verify(instance_files=[self.instance()])

    def test_an_instance_file_others_can_change_refuses(self) -> None:
        # systemd loads it into the queue before the queue can check it.
        for mode in (0o660, 0o646):
            with self.subTest(mode=oct(mode)):
                with self.assertRaises(InstallCheckError) as caught:
                    self.verify(instance_files=[self.instance(mode)])
                self.assertIn("instance file", str(caught.exception))

    def test_an_instance_file_named_through_a_link_or_relatively_refuses(self) -> None:
        real = self.instance()
        link = real.with_name("link.env")
        link.symlink_to(real)
        # The relative name names a real, good file from here.
        before = os.getcwd()
        os.chdir(self.scratch.root)
        self.addCleanup(os.chdir, before)
        self.assertTrue(Path("etc/gate.env").is_file())
        for path, said in ((link, "instance file"), (Path("etc/gate.env"), "absolute")):
            with self.subTest(path=str(path)), self.assertRaises(InstallCheckError) as caught:
                self.verify(instance_files=[path])
            self.assertIn(said, str(caught.exception))

    def test_main_passes_every_instance_file(self) -> None:
        from landing_queue import installcheck

        seen = {}

        def fake(*args, **kwargs):
            seen.update(kwargs)

        with mock.patch.object(installcheck, "verify_install", fake):
            status = installcheck.main(["verify-install", "--install", "/i", "--record", "/r",
                                        "--install-record-sha256", "e" * 64, "--work-root", "/w",
                                        "--git", "/g", "--instance-file", "/a.env",
                                        "--instance-file", "/b.env"])
        self.assertEqual(status, 0)
        self.assertEqual(seen["instance_files"], (Path("/a.env"), Path("/b.env")))

    def test_the_recorded_commit_installed_passes(self) -> None:
        self.verify()

    def test_a_wrong_record_digest_refuses(self) -> None:
        with self.assertRaises(InstallCheckError):
            self.verify("0" * 64)

    def test_a_tag_that_is_not_the_commit_refuses(self) -> None:
        seed = self.scratch.seed("prog")
        git(seed, "commit", "--quiet", "--allow-empty", "-m", "later")
        git(seed, "tag", "v2")
        git(seed, "push", "--quiet", "origin", "v2")
        self.write_record(self.commit, ref="refs/tags/v2")
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("ls-remote", str(caught.exception))

    def test_a_changed_file_refuses(self) -> None:
        (self.install / "src" / "main.py").write_text("print('changed')\n")
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("src/main.py", str(caught.exception))

    def test_extra_content_refuses(self) -> None:
        for make in (lambda: (self.install / "src" / "extra.py").write_text("x\n"),
                     lambda: (self.install / "src" / "__pycache__").mkdir(),
                     lambda: (self.install / "run.sh").chmod(0o644),
                     lambda: self.replace_with_link()):
            with self.subTest(make=make):
                shutil.rmtree(self.install)
                self.install = self.scratch.clone("prog", self.scratch.root / "install")
                make()
                with self.assertRaises(InstallCheckError):
                    self.verify()

    def replace_with_link(self) -> None:
        target = self.scratch.root / "main-copy.py"
        target.write_text((self.install / "src" / "main.py").read_text())
        (self.install / "src" / "main.py").unlink()
        (self.install / "src" / "main.py").symlink_to(target)

    def test_an_entry_others_can_change_refuses(self) -> None:
        for make in (lambda: (self.install / "src" / "main.py").chmod(0o664),
                     lambda: (self.install / "src").chmod(0o777),
                     lambda: os.link(self.install / "src" / "main.py",
                                     self.scratch.root / "outside-link")):
            with self.subTest(make=make):
                shutil.rmtree(self.install)
                outside = self.scratch.root / "outside-link"
                if outside.exists():
                    outside.unlink()
                self.install = self.scratch.clone("prog", self.scratch.root / "install")
                make()
                with self.assertRaises(InstallCheckError) as caught:
                    self.verify()
                self.assertIn("install", str(caught.exception))

    def test_an_install_below_a_directory_others_can_write_refuses(self) -> None:
        # Someone who can write a parent could swap the tree between this
        # check and the queue's import.
        parent = self.scratch.root / "shared"
        parent.mkdir()
        moved = parent / "install"
        self.install.rename(moved)
        self.install = moved
        self.verify()
        parent.chmod(0o777)
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("the install can be changed by others", str(caught.exception))
        self.assertIn(str(parent), str(caught.exception))

    def test_an_install_named_through_a_link_refuses(self) -> None:
        link = self.scratch.root / "install-link"
        link.symlink_to(self.install)
        self.install = link
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("its real, absolute, normalized path", str(caught.exception))

    def test_an_install_named_through_a_link_and_dot_dot_refuses(self) -> None:
        # "<link>/../<name>" reads as a sibling of the link in text, but the
        # kernel resolves ".." from the link's target: a directory others
        # control could stand there.
        elsewhere = self.scratch.root / "elsewhere"
        (elsewhere / "inner").mkdir(parents=True)
        link = self.scratch.root / "hop"
        link.symlink_to(elsewhere / "inner")
        (elsewhere / self.install.name).symlink_to(self.install)
        self.install = Path(f"{link}/../{self.install.name}")
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("its real, absolute, normalized path", str(caught.exception))

    def test_a_relative_install_refuses(self) -> None:
        self.install = Path(os.path.relpath(self.install))
        with self.assertRaises(InstallCheckError):
            self.verify()

    def test_a_work_root_others_can_write_refuses(self) -> None:
        self.work.chmod(0o777)
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("work root", str(caught.exception))

    def test_a_git_others_can_change_refuses(self) -> None:
        planted = self.scratch.root / "bin" / "git"
        planted.parent.mkdir()
        shutil.copy2(os.path.realpath(shutil.which("git")), planted)
        planted.chmod(0o777)
        with self.assertRaises(InstallCheckError) as caught:
            verify_install(self.install, self.record, self.digest, self.work, planted,
                           owners=(0, os.getuid()), group=os.getgid(), allow_file_remote=True)
        self.assertIn("git", str(caught.exception))

    def test_an_annotated_tag_is_its_commit(self) -> None:
        seed = self.scratch.seed("prog")
        git(seed, "tag", "-a", "v1", "-m", "release", self.commit)
        git(seed, "push", "--quiet", "origin", "v1")
        self.write_record(self.commit, ref="refs/tags/v1")
        self.verify()

    def test_a_branch_that_moved_on_still_holds_the_commit(self) -> None:
        # After a landing the branch is ahead of the install's commit: the
        # commit must be in it, not be its tip.
        seed = self.scratch.seed("prog")
        git(seed, "commit", "--quiet", "--allow-empty", "-m", "landed later")
        git(seed, "push", "--quiet", "origin", "main")
        self.verify()

    def test_a_commit_not_on_the_branch_refuses(self) -> None:
        seed = self.scratch.seed("prog")
        git(seed, "checkout", "--quiet", "--orphan", "other")
        git(seed, "commit", "--quiet", "--allow-empty", "-m", "elsewhere")
        stray = git(seed, "rev-parse", "HEAD")
        git(seed, "push", "--quiet", "origin", "other")
        self.write_record(stray)
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("is not in refs/heads/main", str(caught.exception))

    def credential(self, mode: int = 0o600) -> tuple[Path, str]:
        token = "test" + "-read-" + "z" * 20
        path = self.scratch.root / "credential"
        path.write_text(token + "\n")
        path.chmod(mode)
        self.record.write_text(f"commit={self.commit}\nremote={self.remote}\n"
                               f"ref=refs/heads/main\ncredential={path}\n")
        self.record.chmod(0o644)
        self.digest = hashlib.sha256(self.record.read_bytes()).hexdigest()
        return path, token

    def test_a_credential_file_of_mode_0600_is_read(self) -> None:
        self.credential()
        self.verify()

    def test_a_credential_file_others_can_read_refuses(self) -> None:
        self.credential(0o644)
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertIn("mode", str(caught.exception))

    def test_the_credential_reaches_git_only_through_the_environment(self) -> None:
        # subprocess.run in the module is wrapped by a spy (the one mock
        # here): a file:// remote ignores the header, so what git is given
        # is observed directly.
        import base64
        from unittest import mock

        from landing_queue import installcheck

        _, token = self.credential()
        header = base64.b64encode(b"x-access-token:" + token.encode()).decode()
        calls = []
        real = installcheck.subprocess.run

        def spy(argv, **kwargs):
            calls.append((list(argv), dict(kwargs.get("env") or {})))
            return real(argv, **kwargs)

        with mock.patch.object(installcheck.subprocess, "run", spy):
            self.verify()
        self.assertTrue(calls)
        for argv, env in calls:
            self.assertFalse(any(token in word or header in word for word in argv), argv)
            envcheck.assert_variable(self, env, "GIT_CONFIG_KEY_0", "http.extraHeader")
            envcheck.assert_variable(self, env, "GIT_CONFIG_VALUE_0", f"Authorization: Basic {header}")

    def test_the_credential_never_appears_in_a_refusal(self) -> None:
        _, token = self.credential()
        self.remote = (self.scratch.root / "no-such-remote.git").as_uri()
        self.credential()
        with self.assertRaises(InstallCheckError) as caught:
            self.verify()
        self.assertNotIn(token, str(caught.exception))


class StandaloneTest(unittest.TestCase):
    """Root runs the install check as a single, self-contained script it
    keeps outside the install (python -I), so it never loads code from the
    tree it checks."""

    SOURCE = Path(__file__).resolve().parents[1] / "src" / "landing_queue" / "installcheck.py"

    def test_it_imports_nothing_of_the_queue(self) -> None:
        import ast

        tree = ast.parse(self.SOURCE.read_text())
        names = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                 for alias in node.names]
        names += [node.module or "" for node in ast.walk(tree)
                  if isinstance(node, ast.ImportFrom)]
        self.assertEqual([name for name in names if name.startswith("landing_queue")], [])

    def test_a_copy_runs_isolated_and_refuses_an_untrusted_record(self) -> None:
        import sys

        directory = Path(tempfile.mkdtemp(prefix="landing-queue-standalone-"))
        self.addCleanup(shutil.rmtree, directory, True)
        copy = directory / "installcheck.py"
        shutil.copy2(self.SOURCE, copy)
        record = directory / "install.record"
        record.write_text(f"commit={COMMIT}\nremote=https://h.example/r.git\nref=refs/heads/m\n")
        done = subprocess.run(
            [sys.executable, "-I", str(copy), "verify-install", "--install", str(directory),
             "--record", str(record), "--install-record-sha256", "0" * 64,
             "--work-root", str(directory), "--git", shutil.which("git")],
            capture_output=True, text=True, cwd="/")
        # Refused (only root is trusted there), with the reason and no
        # traceback; which check speaks first is not the point.
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("landing-queue verify-install:", done.stderr)
        self.assertNotIn("Traceback", done.stderr)


if __name__ == "__main__":
    unittest.main()
