"""The queue signs its own commits with its dedicated SSH key (switch on).

Real git and a real ssh-keygen, with throwaway ed25519 keys made in the
test's scratch directory; no real key is ever used. A signing failure
refuses (never an unsigned commit), and a commit verifies only against
exactly the pinned public key.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import unittest
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.signing import Signer, SigningError

SSH_KEYGEN = shutil.which("ssh-keygen")


def make_key(directory: Path, name: str) -> Path:
    key = directory / name
    subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
                   check=True)
    return key


@unittest.skipUnless(SSH_KEYGEN, "ssh-keygen is not on PATH")
class SignerTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("proj")
        self.repo = self.scratch.clone("proj", self.scratch.root / "work")
        keys = self.scratch.root / "keys"
        keys.mkdir(mode=0o700)
        self.key = make_key(keys, "queue")
        self.other = make_key(keys, "other")
        self.pub_sha = hashlib.sha256(Path(f"{self.key}.pub").read_bytes().split()[1]).hexdigest()

    def signer(self, key: Path | None = None, program: str | None = None,
               pub_sha: str | None = None) -> Signer:
        return Signer(key or self.key, Path(program or SSH_KEYGEN), "queue@example.invalid",
                      pub_sha or self.pub_sha)

    def commit(self, signer: Signer) -> str:
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        return signer.commit_tree(self.repo, tree, ["-p", "HEAD", "-m", "signed"])

    def test_a_signed_commit_verifies(self) -> None:
        signer = self.signer()
        commit = self.commit(signer)
        self.assertIn("gpgsig", git(self.repo, "cat-file", "commit", commit))
        signer.verify(self.repo, commit)

    def test_a_signing_failure_refuses(self) -> None:
        with self.assertRaises(SigningError):
            self.commit(self.signer(program="/bin/false"))

    def test_a_commit_by_another_key_does_not_verify(self) -> None:
        other_sha = hashlib.sha256(Path(f"{self.other}.pub").read_bytes().split()[1]).hexdigest()
        commit = self.commit(self.signer(key=self.other, pub_sha=other_sha))
        with self.assertRaises(SigningError):
            self.signer().verify(self.repo, commit)

    def test_an_unsigned_commit_does_not_verify(self) -> None:
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        commit = git(self.repo, "commit-tree", "--no-gpg-sign", tree, "-p", "HEAD", "-m", "plain")
        with self.assertRaises(SigningError):
            self.signer().verify(self.repo, commit)

    def test_a_key_whose_public_half_is_not_pinned_refuses(self) -> None:
        with self.assertRaises(SigningError) as caught:
            self.signer(pub_sha="0" * 64).check_key()
        self.assertIn("sha256", str(caught.exception))
        self.signer().check_key()


if __name__ == "__main__":
    unittest.main()
