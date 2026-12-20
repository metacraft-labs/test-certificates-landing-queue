"""The queue signs its own commits (the gate-user switch on).

With the switch on, every commit the queue makes (the batch merge, the
regeneration amend, its record commits) is signed with the queue's
dedicated SSH ed25519 key, by git directly from the key file: no agent and
no gpg keyring (``gpg.format = ssh``; git-config(1), "gpg.format",
https://git-scm.com/docs/git-config#Documentation/git-config.txt-gpgformat).

* **Signing never falls back.** A commit that cannot be signed is an error
  (:class:`SigningError`); it is never made unsigned, and ``--no-gpg-sign``
  is never passed on this path.
* **The key is the pinned one.** Its public half, derived from the key file
  with ``ssh-keygen -y`` (no agent), must hash to the recorded sha256
  (``--signing-key-sha256``).
* **Each commit is verified against exactly that key** before it is pushed:
  ``git verify-commit`` with an allowed-signers file naming only the pinned
  public key (ssh-keygen(1), "ALLOWED SIGNERS").
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd


class SigningError(Exception):
    """A commit could not be signed, or does not verify against the pinned key."""


def signature_header(raw: bytes) -> bytes:
    """The ``gpgsig`` header of a raw commit object, continuation lines
    included; empty when it has none. Only the headers before the first
    blank line count, so a marker in the message is never a signature
    (git-commit-tree(1); gitformat-signature(5))."""
    headers = raw.split(b"\n\n", 1)[0].split(b"\n")
    value: list[bytes] = []
    for line in headers:
        if line.startswith(b"gpgsig "):
            value = [line[len(b"gpgsig "):]]
        elif value and line.startswith(b" "):
            value.append(line[1:])
        elif value:
            break
    return b"\n".join(value)


def signature_is_pinned(status: str, fingerprint: str, ssh_signed: bool, pinned: str) -> bool:
    """Whether a commit's signature, as git reports it, is the pinned SSH
    key's: good (``%G?`` is ``G``), in SSH form, and by exactly the pinned
    fingerprint (``%GF``)."""
    return status == "G" and ssh_signed and hmac.compare_digest(fingerprint, pinned)


@dataclass(frozen=True)
class Signer:
    """The queue's signing key and the program git signs with.

    Attributes:
        key: The private key file (the queue user's, mode 0600).
        program: The pinned ``ssh-keygen``.
        email: The principal the allowed-signers file names (``user.email``).
        public_sha256: The recorded ``--signing-key-sha256``: the sha256, in
            lower-case hex, of the public key's base64 blob as the ``.pub``
            line writes it (its second field), so
            ``cut -d' ' -f2 key.pub | tr -d '\n' | sha256sum`` gives it.
        name: The commits' author and committer name (``user.name``); with
            ``email``, the identity of every signed commit, never the
            environment's.
    """

    key: Path
    program: Path
    email: str
    public_sha256: str
    name: str = "landing-queue"

    def _env(self) -> dict[str, str]:
        # No agent: git signs from the key file alone.
        return {"SSH_AUTH_SOCK": ""}

    def public_key(self) -> str:
        """The public key, ``<type> <base64>``, derived from the key file.

        Raises:
            SigningError: it cannot be derived.
        """
        try:
            done = gitcmd.run_command([str(self.program), "-y", "-f", str(self.key)], Path("/"),
                                      timeout=30, extra_env=self._env())
        except (OSError, gitcmd.CommandTimeout) as error:
            raise SigningError(f"cannot read the signing key {self.key}: {error}") from error
        words = gitcmd.text(done.stdout).split()
        if done.returncode != 0 or len(words) < 2:
            raise SigningError(f"cannot read the signing key {self.key}: "
                               f"{gitcmd.text(done.stderr)}")
        return f"{words[0]} {words[1]}"

    def _check_key_file(self) -> None:
        """Refuse a private key file others could read or replace: a
        regular file (no link), mode 0600, in a directory of mode 0700.

        Raises:
            SigningError: it is not.
        """
        try:
            info = os.lstat(self.key)
            parent = os.lstat(self.key.parent)
        except OSError as error:
            raise SigningError(f"cannot read the signing key {self.key}: {error}") from error
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise SigningError(f"the signing key {self.key} must be a regular file of mode 0600")
        if not stat.S_ISDIR(parent.st_mode) or stat.S_IMODE(parent.st_mode) != 0o700:
            raise SigningError(f"the signing key's directory {self.key.parent} must be mode 0700")

    def check_key(self) -> str:
        """The pinned public key, after refusing a key file whose public
        half is not the pinned one.

        Raises:
            SigningError: it is not, or cannot be read.
        """
        self._check_key_file()
        public = self.public_key()
        actual = hashlib.sha256(public.split()[1].encode()).hexdigest()
        if not hmac.compare_digest(actual, self.public_sha256.lower()):
            raise SigningError("the signing key's public half does not hash to the pinned sha256")
        return public

    def fingerprint(self) -> str:
        """The pinned key's fingerprint as git and ssh-keygen print it
        (``SHA256:<base64, unpadded>``), after checking the key is pinned.

        Raises:
            SigningError: the key file is not the pinned key.
        """
        blob = base64.b64decode(self.check_key().split()[1])
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        return f"SHA256:{digest}"

    def _config(self) -> list[str]:
        return ["-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}",
                "-c", f"gpg.ssh.program={self.program}"]

    def commit_tree(self, cwd: Path, tree: str, args: list[str],
                    extra_env: dict[str, str] | None = None,
                    input_bytes: bytes | None = None) -> str:
        """``git commit-tree -S <tree> <args>``, signed; return the commit.

        Raises:
            SigningError: git could not sign or make it. Never unsigned.
        """
        identity = {"GIT_AUTHOR_NAME": self.name, "GIT_AUTHOR_EMAIL": self.email,
                    "GIT_COMMITTER_NAME": self.name, "GIT_COMMITTER_EMAIL": self.email}
        done = gitcmd.run(cwd, *self._config(), "commit-tree", "-S", tree, *args,
                          extra_env={**(extra_env or {}), **identity, **self._env()},
                          input_bytes=input_bytes)
        commit = gitcmd.text(done.stdout)
        if done.returncode != 0 or not commit:
            raise SigningError(f"cannot sign the queue's commit: {gitcmd.text(done.stderr)}")
        return commit

    def verify(self, cwd: Path, commit: str) -> None:
        """Refuse unless ``commit`` is signed by exactly the pinned key.

        Raises:
            SigningError: it is unsigned, signed by another key, or the
                signature does not verify.
        """
        # The key is checked against the pin each time, before any file is
        # made: a key file swapped since the start would sign, and must not
        # verify.
        pinned = self.check_key()
        with tempfile.NamedTemporaryFile("w", prefix="landing-queue-signers-",
                                         delete=False) as signers:
            signers.write(f"{self.email} {pinned}\n")
        try:
            done = gitcmd.run(cwd, "-c", f"gpg.ssh.allowedSignersFile={signers.name}",
                              *self._config(), "verify-commit", commit,
                              extra_env=self._env())
        finally:
            os.unlink(signers.name)
        if done.returncode != 0:
            raise SigningError(f"{commit[:12]} is not signed by the queue's pinned key: "
                               f"{gitcmd.text(done.stderr)}")
        # verify-commit trusts whichever verifier the signature's own form
        # picks (a PGP signature goes to gpg, which may be anything): the
        # signature must also be SSH, good (G), and by exactly the pinned
        # key's fingerprint (git-log(1), %G? and %GF).
        with tempfile.NamedTemporaryFile("w", prefix="landing-queue-signers-",
                                         delete=False) as signers:
            signers.write(f"{self.email} {pinned}\n")
        try:
            shown = gitcmd.run(cwd, "-c", f"gpg.ssh.allowedSignersFile={signers.name}",
                               *self._config(), "log", "-1", "--format=%G?%x00%GF", commit,
                               extra_env={**self._env(), "GIT_CONFIG_GLOBAL": os.devnull})
        finally:
            os.unlink(signers.name)
        status, _, found = gitcmd.text(shown.stdout).partition("\0")
        raw = gitcmd.run(cwd, "cat-file", "commit", commit)
        ssh_signed = b"-----BEGIN SSH SIGNATURE-----" in signature_header(raw.stdout)
        if shown.returncode != 0 or not signature_is_pinned(status, found, ssh_signed,
                                                            self.fingerprint()):
            raise SigningError(f"{commit[:12]} is not signed by the queue's pinned SSH key "
                               f"(status {status or '?'}, key {found or 'none'})")


__all__ = ["Signer", "SigningError", "signature_header", "signature_is_pinned"]
