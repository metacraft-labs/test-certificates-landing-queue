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
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.installcheck import InstallCheckError, Record, parse_record, verify_install

COMMIT = "0123456789abcdef0123456789abcdef01234567"


class ParseRecordTest(unittest.TestCase):
    def good(self) -> str:
        return (f"commit={COMMIT}\nremote=https://github.com/org/repo.git\n"
                "ref=refs/heads/agents\n")

    def test_the_strict_form_parses(self) -> None:
        record = parse_record(self.good().encode())
        self.assertEqual(record, Record(COMMIT, "https://github.com/org/repo.git",
                                        "refs/heads/agents", None))

    def test_anything_else_refuses(self) -> None:
        good = self.good()
        for text in (good.replace(COMMIT, COMMIT.upper()), good.replace(COMMIT, COMMIT[:12]),
                     good + f"commit={COMMIT}\n", "# comment\n" + good, good + "\n",
                     good.replace("\n", "\r\n"), good.replace("ref=", "branch="),
                     good.replace("https://", "http://"),
                     good.replace("https://", "https://user@"),
                     good.replace("repo.git", "repo.git?x=1"),
                     good.replace("repo.git", "repo.git#f"),
                     good.replace("refs/heads/agents", "refs/heads/*"),
                     good.replace("refs/heads/agents", "agents"),
                     good.replace(f"commit={COMMIT}\n", ""),
                     good + "credential=relative/path\n"):
            with self.subTest(text=text[:60]), self.assertRaises(InstallCheckError):
                parse_record(text.encode())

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

    def verify(self, digest: str | None = None) -> None:
        verify_install(self.install, self.record, digest or self.digest, self.work,
                       Path(shutil.which("git")), owners=(0, os.getuid()), group=os.getgid(),
                       allow_file_remote=True)

    def test_the_recorded_commit_installed_passes(self) -> None:
        self.verify()

    def test_a_wrong_record_digest_refuses(self) -> None:
        with self.assertRaises(InstallCheckError):
            self.verify("0" * 64)

    def test_a_record_that_is_not_the_ref_s_commit_refuses(self) -> None:
        git(self.scratch.seed("prog"), "commit", "--quiet", "--allow-empty", "-m", "later")
        git(self.scratch.seed("prog"), "push", "--quiet", "origin", "main")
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

    def test_the_clone_reads_no_queue_configuration(self) -> None:
        # A planted replace ref in the install's own repository cannot make
        # the check read a candidate's bytes: it never reads that repository.
        git(self.install, "replace", "-f", self.commit, git(self.install, "commit-tree",
            git(self.install, "rev-parse", f"{self.commit}^{{tree}}"), "-m", "x"))
        self.verify()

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
