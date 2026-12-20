"""Trusted files: read only what the queue's own user cannot have changed.

A security pin (the pinned global git configuration, say) is a file the
operator writes. The queue trusts it only when nothing the queue's user,
or the gate user, can write could have changed it:

* **The parent chain** (D2): every directory from the file's up to ``/``
  is a real directory (``lstat``, never a link), owned by a trusted owner
  (root in a deployment), and writable by neither its group nor others.
* **The file itself**: opened no-follow and non-blocking, a regular file
  by ``fstat`` on that descriptor, owned by a trusted owner, in the
  expected group, with exactly the expected mode; read with a cap; still
  the same inode, size and modification time afterwards; and its bytes
  hash to the recorded sha256, compared in constant time.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
from collections.abc import Callable
from pathlib import Path

#: The largest pinned file read.
MAX_BYTES = 64 * 1024


class TrustedFileError(Exception):
    """A pinned file, or a directory above it, cannot be trusted."""


def parent_chain_problems(path: Path, owners: tuple[int, ...] = (0,)) -> list[str]:
    """The problems with the directories above ``path``, up to ``/``; empty
    when each is a real directory owned by one of ``owners`` and writable
    by neither its group nor others."""
    problems = []
    child = Path(os.path.abspath(path))
    for directory in child.parents:
        try:
            info = os.lstat(directory)
        except OSError as error:
            problems.append(f"cannot read {directory}: {error}")
            continue
        if stat.S_ISLNK(info.st_mode):
            problems.append(f"{directory} is a link")
        elif not stat.S_ISDIR(info.st_mode):
            problems.append(f"{directory} is not a directory")
        elif info.st_uid not in owners:
            problems.append(f"{directory} is owned by uid {info.st_uid}, not a trusted owner")
        elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not _sticky_guards(info, child,
                                                                                  owners):
            problems.append(f"{directory} is writable by its group or others")
        child = directory
    return problems


def _sticky_guards(info: os.stat_result, child: Path, owners: tuple[int, ...]) -> bool:
    """Whether a directory others can write still keeps ``child`` safe: it
    is sticky (only an entry's owner may rename or remove it), and the
    entry is a trusted owner's. ``/nix/store`` (1775 root:nixbld) is one."""
    if not info.st_mode & stat.S_ISVTX:
        return False
    try:
        return os.lstat(child).st_uid in owners
    except OSError:
        return False


def read_trusted_file(path: Path, *, owners: tuple[int, ...] = (0,), group: int,
                      mode: int) -> bytes:
    """Like :func:`read_pinned_file`, for a file with no recorded digest (a
    credential the operator provides): every other check is the same.

    Raises:
        TrustedFileError: any check fails; the message names it.
    """
    return read_pinned_file(path, None, owners=owners, group=group, mode=mode)


def read_pinned_file(path: Path, sha256: str | None, *, owners: tuple[int, ...] = (0,),
                     group: int, mode: int, single_link: bool = False,
                     _after_read: Callable[[], None] | None = None) -> bytes:
    """The bytes of the pinned file at ``path``, after every check above;
    with ``single_link``, it must also have exactly one link (a second one
    elsewhere could be a name someone else controls).

    ``_after_read`` is a test seam, called between the read and the final
    checks, so a test can swap or rewrite the file at that moment.

    Raises:
        TrustedFileError: any check fails; the message names it.
    """
    problems = parent_chain_problems(path, owners)
    if problems:
        raise TrustedFileError(f"{path}: " + "; ".join(problems))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise TrustedFileError(f"cannot open {path} without following a link: {error}") from error
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise TrustedFileError(f"{path} is not a regular file")
        if before.st_uid not in owners:
            raise TrustedFileError(f"{path} is owned by uid {before.st_uid}, not a trusted owner")
        if before.st_gid != group:
            raise TrustedFileError(f"{path} has group {before.st_gid}, not {group}")
        if stat.S_IMODE(before.st_mode) != mode:
            raise TrustedFileError(f"{path} has mode {stat.S_IMODE(before.st_mode):04o}, "
                                   f"not {mode:04o}")
        if single_link and before.st_nlink != 1:
            raise TrustedFileError(f"{path} has {before.st_nlink} links, not 1")
        if before.st_size > MAX_BYTES:
            raise TrustedFileError(f"{path} is larger than {MAX_BYTES} bytes")
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_BYTES:
                raise TrustedFileError(f"{path} is larger than {MAX_BYTES} bytes")
        if _after_read is not None:
            _after_read()
        after = os.fstat(fd)
        try:
            # What the path names now: a file renamed over it while it was
            # read leaves the descriptor on the old inode, which fstat alone
            # would not notice.
            named = os.lstat(path)
        except OSError as error:
            raise TrustedFileError(f"{path} changed while it was read: {error}") from error
    finally:
        os.close(fd)
    unchanged = (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns) \
        and len(data) == after.st_size
    if not unchanged:
        raise TrustedFileError(f"{path} was rewritten while it was read")
    if (named.st_ino, named.st_dev) != (before.st_ino, before.st_dev):
        raise TrustedFileError(f"{path} was replaced while it was read")
    if sha256 is None:
        return data
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, sha256.lower()):
        raise TrustedFileError(f"{path} does not hash to its recorded sha256")
    return data


__all__ = ["MAX_BYTES", "TrustedFileError", "parent_chain_problems", "read_pinned_file",
           "read_trusted_file"]
