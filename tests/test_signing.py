"""The queue signs its own commits with its dedicated SSH key (switch on).

Real git and a real ssh-keygen, with throwaway ed25519 keys made in the
test's scratch directory; no real key is ever used. A signing failure
refuses (never an unsigned commit), and a commit verifies only against
exactly the pinned public key.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import unittest
import unittest.mock
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.signing import Signer, SigningError, signature_is_pinned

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

    def test_the_ambient_global_configuration_does_not_reach_the_format_check(self) -> None:
        # The %G?/%GF read must see only git's own output: an ambient global
        # setting such as log.showSignature puts the verifier's report ahead
        # of the format line, and a good commit would then not verify.
        signer = self.signer()
        commit = self.commit(signer)
        ambient = self.scratch.root / "ambient-gitconfig"
        ambient.write_text("[log]\n\tshowSignature = true\n")
        with unittest.mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(ambient)}):
            # The setting takes effect: git prints a report before the line.
            self.assertNotEqual(git(self.repo, "log", "-1", "--format=%H", commit), commit)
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
        with self.assertRaises(SigningError) as caught:
            self.signer().verify(self.repo, commit)
        # git verify-commit's own verdict refuses it, first: the format check
        # after it (SSH, good, the pinned fingerprint) would refuse it too, so
        # without this a dropped verify-commit check would pass unnoticed.
        self.assertIn("is not signed by the queue's pinned key:", str(caught.exception))

    def test_a_key_whose_public_half_is_not_pinned_refuses(self) -> None:
        with self.assertRaises(SigningError) as caught:
            self.signer(pub_sha="0" * 64).check_key()
        self.assertIn("sha256", str(caught.exception))
        self.signer().check_key()



FAKE_GPG = r"""#!/bin/sh
# A gpg that signs with a fixed armoured blob and calls every check good.
case "$*" in
  *--verify*)
    echo "[GNUPG:] NEWSIG"
    echo "[GNUPG:] GOODSIG 0123456789ABCDEF Someone <someone@example.invalid>"
    echo "[GNUPG:] VALIDSIG 0123456789ABCDEF0123456789ABCDEF01234567 2026-12-20 0 4 0 22 10 00 0123456789ABCDEF0123456789ABCDEF01234567"
    echo "[GNUPG:] TRUST_ULTIMATE 0 pgp"
    exit 0 ;;
  *)
    cat > /dev/null
    echo "[GNUPG:] SIG_CREATED D 22 10 00 1797760000 0123456789ABCDEF0123456789ABCDEF01234567" >&2
    printf -- '-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n=AAAA\n-----END PGP SIGNATURE-----\n'
    exit 0 ;;
esac
"""


@unittest.skipUnless(SSH_KEYGEN, "ssh-keygen is not on PATH")
class OnlyThePinnedSshKeyTest(SignerTest):
    """A commit verifies only by an SSH signature whose fingerprint is the
    pinned key's: a PGP signature a gpg calls good does not."""

    def test_a_pgp_signature_a_gpg_calls_good_is_refused(self) -> None:
        import os

        fake = self.scratch.root / "fake-gpg"
        fake.write_text(FAKE_GPG)
        fake.chmod(0o755)
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        commit = git(self.repo, "-c", f"gpg.program={fake}", "-c", "user.signingkey=X",
                     "commit-tree", "-S", tree, "-p", "HEAD", "-m", "pgp")
        self.assertIn("BEGIN PGP SIGNATURE", git(self.repo, "cat-file", "commit", commit))
        config = self.scratch.root / "user-gitconfig"
        config.write_text(f"[gpg]\n\tprogram = {fake}\n")
        saved = os.environ.get("GIT_CONFIG_GLOBAL")
        os.environ["GIT_CONFIG_GLOBAL"] = str(config)
        self.addCleanup(lambda: os.environ.__setitem__("GIT_CONFIG_GLOBAL", saved)
                        if saved is not None else os.environ.pop("GIT_CONFIG_GLOBAL", None))
        with self.assertRaises(SigningError):
            self.signer().verify(self.repo, commit)

    def test_the_pinned_fingerprint_is_the_key_s(self) -> None:
        listed = subprocess.run([SSH_KEYGEN, "-lf", f"{self.key}.pub"], capture_output=True,
                                text=True, check=True).stdout.split()[1]
        self.assertEqual(self.signer().fingerprint(), listed)


class SignatureIsPinnedTest(unittest.TestCase):
    """Each condition of the judgement, broken alone, refuses."""

    PINNED = "SHA256:pinned"

    def test_a_good_ssh_signature_by_the_pinned_key(self) -> None:
        self.assertTrue(signature_is_pinned("G", self.PINNED, True, self.PINNED))

    def test_each_condition_alone_refuses(self) -> None:
        for status, found, ssh in (("U", self.PINNED, True), ("B", self.PINNED, True),
                                   ("G", "SHA256:other", True), ("G", "", True),
                                   ("G", self.PINNED, False)):
            with self.subTest(status=status, found=found, ssh=ssh):
                self.assertFalse(signature_is_pinned(status, found, ssh, self.PINNED))



@unittest.skipUnless(SSH_KEYGEN, "ssh-keygen is not on PATH")
class SignedIdentityTest(SignerTest):
    def test_a_signed_commit_takes_the_pinned_identity(self) -> None:
        signer = Signer(self.key, Path(SSH_KEYGEN), "queue@example.invalid", self.pub_sha,
                        name="Landing Queue")
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        commit = signer.commit_tree(self.repo, tree, ["-p", "HEAD", "-m", "x"],
                                    extra_env={"GIT_AUTHOR_NAME": "Ambient",
                                               "GIT_AUTHOR_EMAIL": "ambient@example.invalid"})
        raw = git(self.repo, "cat-file", "commit", commit)
        self.assertIn("author Landing Queue <queue@example.invalid>", raw)
        self.assertIn("committer Landing Queue <queue@example.invalid>", raw)


@unittest.skipUnless(SSH_KEYGEN, "ssh-keygen is not on PATH")
class KeyFileTest(SignerTest):
    def test_a_key_others_can_read_refuses(self) -> None:
        self.key.chmod(0o644)
        with self.assertRaises(SigningError) as caught:
            self.signer().check_key()
        self.assertIn("0600", str(caught.exception))

    def test_a_key_directory_others_can_enter_refuses(self) -> None:
        self.key.parent.chmod(0o755)
        with self.assertRaises(SigningError) as caught:
            self.signer().check_key()
        self.assertIn("0700", str(caught.exception))

    def test_a_refused_key_leaves_no_temporary_file(self) -> None:
        import glob
        import tempfile

        pattern = os.path.join(tempfile.gettempdir(), "landing-queue-signers-*")
        before = set(glob.glob(pattern))
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        commit = self.signer().commit_tree(self.repo, tree, ["-p", "HEAD", "-m", "x"])
        with self.assertRaises(SigningError):
            self.signer(pub_sha="0" * 64).verify(self.repo, commit)
        self.assertEqual(set(glob.glob(pattern)), before)


class SignatureHeaderTest(unittest.TestCase):
    """The SSH form is judged from the commit's gpgsig header alone."""

    def test_the_header_is_found(self) -> None:
        from landing_queue.signing import signature_header

        raw = (b"tree abc\nauthor A <a@b> 1 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n"
               b" U1NIU0lH\n -----END SSH SIGNATURE-----\n\nmessage\n")
        self.assertIn(b"BEGIN SSH SIGNATURE", signature_header(raw))

    def test_a_marker_in_the_message_is_not_a_signature(self) -> None:
        from landing_queue.signing import signature_header

        raw = (b"tree abc\nauthor A <a@b> 1 +0000\n\n-----BEGIN SSH SIGNATURE-----\n")
        self.assertEqual(signature_header(raw), b"")


if __name__ == "__main__":
    unittest.main()
