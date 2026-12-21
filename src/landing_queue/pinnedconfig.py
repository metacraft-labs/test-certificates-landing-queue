"""The queue's pinned global git configuration: exactly its key list.

With the gate user on, the queue's own git runs with ``GIT_CONFIG_GLOBAL``
pointing at an operator-written file (read with :mod:`landing_queue.trusted`).
That file may hold exactly these keys (the gate-user design's list, SSH
form), each once, with the values described, and nothing else:

* ``credential.https://<host>.helper``, for a host the queue's remotes use:
  the pinned ``gh``, by an absolute ``/nix/store`` path, as
  ``<gh> auth git-credential``. No unscoped ``credential.helper`` and no
  other ``credential.*`` key;
* ``user.name`` and ``user.email``: the identity of the queue's commits;
* the git-lfs filter as the pinned ``git-lfs`` installs it, and only these
  keys: ``filter.lfs.clean = <git-lfs> clean -- %f``, ``filter.lfs.smudge
  = <git-lfs> smudge -- %f``, ``filter.lfs.process = <git-lfs>
  filter-process`` and ``filter.lfs.required = true``;
* commit signing in one of two forms, never mixed:

  - SSH: ``user.signingkey`` (the private key file's absolute path),
    ``commit.gpgsign = true``, ``gpg.format = ssh`` and ``gpg.ssh.program``
    (the pinned ``ssh-keygen``, by store path);
  - OpenPGP: ``user.signingkey`` (the key's full 40-digit fingerprint),
    ``commit.gpgsign = true``, ``gpg.program`` (the pinned ``gpg``, by
    store path) and, optionally, ``gpg.format = openpgp``.

  This module checks either form is well formed. This queue signs with its
  dedicated SSH key only, so its start refuses a pinned configuration in
  the OpenPGP form, saying so.

The file never holds a credential: a key's name or a value shaped like a
token, a URL with user information (as a ``url.<base>.insteadOf`` rewrite
carries it, in the key's name), or an authorization header refuses it,
and the refusal never repeats it. The one ``credential.*`` key, the scoped
helper, names a program that keeps its own secret; every other
``credential.*`` key, every ``url.*`` rewrite and every ``http.*`` key
(``http.extraHeader`` among them) refuses as off the list.

Everything else refuses, naming the key: any other ``filter.*`` driver,
``core.fsmonitor``, ``core.hooksPath``, ``include*``, a merge or diff
driver, a ``url.*`` rewrite, and the rest. The bytes are parsed by git as
data (``git config --file - --no-includes --null --list``, run from ``/``).
"""

from __future__ import annotations

import re
from pathlib import Path

from landing_queue import gitcmd

_STORE_PROGRAM = re.compile(r"/nix/store/[0-9a-z]{32}-[^/\s]+/bin/(?P<name>[^/\s]+)")
_CREDENTIAL = re.compile(r"credential\.https://(?P<host>[^/\s]+)\.helper")
#: Values the pinned file must never hold, since it is readable by the gate
#: user: GitHub token prefixes, the x-access-token user, a URL carrying
#: user information, and an authorization header.
_CREDENTIAL_SHAPE = re.compile(
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]|github_pat_|x-access-token"
    r"|[A-Za-z][A-Za-z0-9+.-]*://[^/\s@]+@|authorization\s*:|\bbearer\s",
    re.IGNORECASE)
_SSH_KEYS = ("user.name", "user.email", "user.signingkey", "commit.gpgsign", "gpg.format",
             "gpg.ssh.program")
_OPENPGP_KEYS = ("user.name", "user.email", "user.signingkey", "commit.gpgsign", "gpg.program")
#: The git-lfs filter as the pinned git-lfs installs it: each key's
#: arguments after the program (filter.lfs.required is the literal true).
_LFS = {"filter.lfs.clean": "clean -- %f", "filter.lfs.smudge": "smudge -- %f",
        "filter.lfs.process": "filter-process", "filter.lfs.required": "true"}


class PinnedConfigError(Exception):
    """The pinned configuration holds a key or value outside its list."""


def _parse(data: bytes) -> list[tuple[str, str]]:
    done = gitcmd.run(Path("/"), "config", "--file", "-", "--no-includes", "--null", "--list",
                      input_bytes=data, timeout=30)
    if done.returncode != 0:
        raise PinnedConfigError(f"not a configuration git can read: {gitcmd.text(done.stderr)}")
    pairs = []
    for record in done.stdout.split(b"\0"):
        if record:
            key, _, value = record.partition(b"\n")
            pairs.append((key.decode("utf-8", "replace").lower(),
                          value.decode("utf-8", "replace")))
    return pairs


def _store_program(value: str, name: str) -> bool:
    found = _STORE_PROGRAM.fullmatch(value)
    return found is not None and found.group("name") == name


def validate(data: bytes, hosts: tuple[str, ...]) -> dict[str, str]:
    """Check the pinned file's bytes; return its settings, key to value.

    Args:
        data: The file's bytes, as :func:`trusted.read_pinned_file` read them.
        hosts: The hosts the queue's remotes use; a credential helper may be
            scoped to these only.

    Raises:
        PinnedConfigError: a key is outside the list, given twice, missing,
            or has a value it may not have, or the two signing forms are
            mixed; the message names it.
    """
    settings: dict[str, str] = {}
    allowed_hosts = {host.lower() for host in hosts}
    for key, value in _parse(data):
        if _CREDENTIAL_SHAPE.search(key):
            # A url.<base>.insteadOf keeps its base in the key's name, so a
            # URL with user information is a secret in the name: checked
            # before any message names the key, and never echoed.
            raise PinnedConfigError("a key's name holds what looks like a credential; the "
                                    "pinned configuration never holds one")
        if key in settings:
            raise PinnedConfigError(f"{key} is given twice")
        if _CREDENTIAL_SHAPE.search(value):
            # Never echoed: the value may be a live secret.
            raise PinnedConfigError(f"{key} holds what looks like a credential; the pinned "
                                    "configuration never holds one")
        settings[key] = value
    ssh = "gpg.ssh.program" in settings or settings.get("gpg.format") == "ssh"
    openpgp = "gpg.program" in settings
    if ssh and openpgp:
        raise PinnedConfigError("the SSH and OpenPGP signing forms are mixed")
    required = _SSH_KEYS if ssh or not openpgp else _OPENPGP_KEYS
    allowed = set(required) | (set() if ssh or not openpgp else {"gpg.format"})
    for key, value in settings.items():
        credential = _CREDENTIAL.fullmatch(key)
        if credential is not None:
            if credential.group("host") not in allowed_hosts:
                raise PinnedConfigError(f"{key}: {credential.group('host')} is not a host of "
                                        "the queue's remotes")
            program, _, rest = value.partition(" ")
            if not _store_program(program, "gh") or rest != "auth git-credential":
                raise PinnedConfigError(f"{key}: the helper must be the pinned gh, by store "
                                        "path, as '<gh> auth git-credential'")
            continue
        if key in _LFS:
            program, _, rest = value.partition(" ")
            if key == "filter.lfs.required":
                if value != "true":
                    raise PinnedConfigError("filter.lfs.required must be true")
            elif not _store_program(program, "git-lfs") or rest != _LFS[key]:
                raise PinnedConfigError(f"{key} must be the pinned git-lfs, by store path, as "
                                        f"'<git-lfs> {_LFS[key]}'")
            continue
        if key not in allowed:
            raise PinnedConfigError(f"{key} is not on the pinned configuration's list")
        problem = _value_problem(key, value, ssh or not openpgp)
        if problem:
            raise PinnedConfigError(problem)
    missing = [key for key in required if key not in settings]
    if missing:
        raise PinnedConfigError(f"missing: {', '.join(missing)}")
    return settings


def _value_problem(key: str, value: str, ssh: bool) -> str | None:
    if key in ("user.name", "user.email") and not value.strip():
        return f"{key} is empty"
    if key == "commit.gpgsign" and value != "true":
        return "commit.gpgsign must be true"
    if key == "user.signingkey":
        if ssh and not value.startswith("/"):
            return "user.signingkey must be the private key file's absolute path"
        if not ssh and re.fullmatch(r"[0-9A-Fa-f]{40}", value) is None:
            return "user.signingkey must be the OpenPGP key's full fingerprint (40 hex digits)"
    if key == "gpg.format" and value != ("ssh" if ssh else "openpgp"):
        return f"gpg.format must be {'ssh' if ssh else 'openpgp'}"
    if key == "gpg.ssh.program" and not _store_program(value, "ssh-keygen"):
        return "gpg.ssh.program must be the pinned ssh-keygen, by store path"
    if key == "gpg.program" and not _store_program(value, "gpg"):
        return "gpg.program must be the pinned gpg, by store path"
    return None


__all__ = ["PinnedConfigError", "validate"]
