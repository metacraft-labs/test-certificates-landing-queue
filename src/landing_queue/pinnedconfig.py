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
* SSH commit signing: ``user.signingkey`` (an absolute path to the private
  key file), ``commit.gpgsign = true``, ``gpg.format = ssh`` and
  ``gpg.ssh.program`` (the pinned ``ssh-keygen``, by store path).

Everything else refuses, naming the key: a ``filter.*`` driver,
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
_REQUIRED = ("user.name", "user.email", "user.signingkey", "commit.gpgsign", "gpg.format",
             "gpg.ssh.program")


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
            or has a value it may not have; the message names it.
    """
    settings: dict[str, str] = {}
    allowed_hosts = {host.lower() for host in hosts}
    for key, value in _parse(data):
        if key in settings:
            raise PinnedConfigError(f"{key} is given twice")
        settings[key] = value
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
        if key not in _REQUIRED:
            raise PinnedConfigError(f"{key} is not on the pinned configuration's list")
        if key == "user.signingkey" and not value.startswith("/"):
            raise PinnedConfigError("user.signingkey must be the private key file's absolute path")
        if key == "commit.gpgsign" and value != "true":
            raise PinnedConfigError("commit.gpgsign must be true")
        if key == "gpg.format" and value != "ssh":
            raise PinnedConfigError("gpg.format must be ssh")
        if key == "gpg.ssh.program" and not _store_program(value, "ssh-keygen"):
            raise PinnedConfigError("gpg.ssh.program must be the pinned ssh-keygen, by store path")
        if key in ("user.name", "user.email") and not value.strip():
            raise PinnedConfigError(f"{key} is empty")
    missing = [key for key in _REQUIRED if key not in settings]
    if missing:
        raise PinnedConfigError(f"missing: {', '.join(missing)}")
    return settings


__all__ = ["PinnedConfigError", "validate"]
