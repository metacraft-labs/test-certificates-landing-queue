"""The verified hook set: each hooks directory holds exactly the managed hooks.

Every git command that moves a ref runs hooks (``reference-transaction``,
``post-checkout``, a push's ``pre-push``), and the queue never switches
them off. Instead it checks, before each such command, that the
repository's hooks directory (as ``core.hooksPath`` resolves it) holds
**exactly** the repository's managed hook set:

* every hook the manifest lists for the repository's kind is present, a
  regular file (never a link), with that sha256;
* nothing else in the directory is executable.

**The manifest** is a root-owned file the operator makes from pinned-mode
renders (``repro hooks render --pinned``), never by hashing a live hooks
directory. One line per hook: ``<repository kind> <hook name> <sha256>``.
The kinds are ``product`` (the gate checkout), ``sibling``, ``submodule``
and ``store``; the names are those the managed installers write. Any
other line refuses the whole manifest.

**Without a manifest the check is off**, and the queue says so at every
start and in ``status``. It never hashes a live hooks directory to stand in
for one.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

#: The repository kinds a manifest names.
KINDS = frozenset({"product", "sibling", "submodule", "store"})

#: The hook names the managed installers write.
_BASE_NAMES = ("pre-commit", "pre-push", "post-commit", "post-checkout", "post-merge",
               "post-rewrite", "reference-transaction")
NAMES = frozenset(_BASE_NAMES) | frozenset(f"{name}.repro-managed" for name in _BASE_NAMES)

#: The largest manifest, and the largest hook file, read.
MAX_MANIFEST_BYTES = 64 * 1024
MAX_HOOK_BYTES = 4 * 1024 * 1024

_LINE = re.compile(r"(\S+) (\S+) ([0-9a-f]{64})")


class HookSetError(Exception):
    """The manifest cannot be used."""


@dataclass(frozen=True)
class Manifest:
    """The managed hooks, per kind: ``{kind: {name: sha256}}``."""

    hooks: dict[str, dict[str, str]] = field(default_factory=dict)


def _read_data(path: Path, limit: int) -> bytes:
    """A file's bytes, read as data: no-follow, non-blocking, a regular file
    by ``fstat`` on the same descriptor, capped at ``limit``.

    Raises:
        OSError: it cannot be read that way.
        ValueError: it is not a regular file, or is larger than ``limit``.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} is not a regular file")
        if info.st_size > limit:
            raise ValueError(f"{path} is larger than {limit} bytes")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                return data
            data += chunk
        raise ValueError(f"{path} is larger than {limit} bytes")
    finally:
        os.close(fd)


def parse_manifest(path: Path) -> Manifest:
    """Read and check the managed-hooks manifest.

    Raises:
        HookSetError: it cannot be read as data, or any line is malformed,
            names an unknown kind or hook, or repeats a hook of a kind.
    """
    try:
        text = _read_data(path, MAX_MANIFEST_BYTES).decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as error:
        raise HookSetError(f"cannot read the managed-hooks manifest {path}: {error}") from error
    hooks: dict[str, dict[str, str]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        found = _LINE.fullmatch(line)
        if found is None:
            raise HookSetError(f"{path}:{number}: not '<kind> <hook name> <sha256>'")
        kind, name, digest = found.groups()
        if kind not in KINDS:
            raise HookSetError(f"{path}:{number}: unknown repository kind {kind!r}")
        if name not in NAMES:
            raise HookSetError(f"{path}:{number}: {name!r} is not a managed hook name")
        if name in hooks.setdefault(kind, {}):
            raise HookSetError(f"{path}:{number}: {kind} {name} is listed twice")
        hooks[kind][name] = digest
    return Manifest(hooks)


def verify_hooks_dir(hooks_dir: Path, kind: str, manifest: Manifest) -> list[str]:
    """The problems with one hooks directory against its kind's lines, each
    naming the file; empty when it holds exactly the managed set."""
    expected = manifest.hooks.get(kind, {})
    problems = []
    if not expected:
        problems.append(f"the manifest lists no hooks for kind {kind!r}")
    seen = set()
    try:
        entries = sorted(os.listdir(hooks_dir))
    except OSError as error:
        return problems + [f"cannot list {hooks_dir}: {error}"]
    for name in entries:
        path = hooks_dir / name
        try:
            info = os.lstat(path)
        except OSError as error:
            problems.append(f"cannot read {path}: {error}")
            continue
        if name in expected:
            seen.add(name)
            if stat.S_ISLNK(info.st_mode):
                problems.append(f"{path} is a link, not the managed hook")
                continue
            try:
                digest = hashlib.sha256(_read_data(path, MAX_HOOK_BYTES)).hexdigest()
            except (OSError, ValueError) as error:
                problems.append(f"cannot read {path}: {error}")
                continue
            if digest != expected[name]:
                problems.append(f"{path} does not match the manifest's digest")
            continue
        executable = stat.S_ISREG(info.st_mode) and info.st_mode & 0o111
        if stat.S_ISLNK(info.st_mode) or executable:
            problems.append(f"{path} is not a managed hook and is executable or a link")
    for name in sorted(set(expected) - seen):
        problems.append(f"{hooks_dir / name} is missing")
    return problems


def off_message() -> str:
    """What the queue says, at every start and in ``status``, while no
    manifest is configured."""
    return ("the hooks-directory check is OFF: no managed-hooks manifest is configured "
            "(--managed-hooks); hooks directories are not verified before ref moves")


__all__ = ["HookSetError", "KINDS", "Manifest", "NAMES", "off_message", "parse_manifest",
           "verify_hooks_dir"]
