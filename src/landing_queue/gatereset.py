"""Makes the gate's attempt directory again, empty, as the gate user.

The root runner (gaterun.py) runs this program as its own service before a
``prepare`` command, as the gate user, never as root:
``<python> -I gatereset.py <gate root> [<safe directory> ...]``. Root does
no file-system work in a gate-owned directory, since a planted link there
could turn it against anything; as the gate user, a planted link reaches
only what the gate user may already change.

It refuses a gate root that is a link or not its own user's. From a
descriptor on the gate root it looks at ``attempt`` without following it:

- a directory of its own user's is deleted whole, descriptor-relative,
  never following a link inside it;
- anything else is a **planted entry**: a symlink, file, FIFO, socket or
  device has its name removed (its target is never opened), and a
  directory another user owns is removed only if it is empty (otherwise
  the reset refuses). The entry's kind is reported on standard error; the
  root runner keeps the record of the event.

Then it creates ``attempt/`` (0700) with ``home/`` (and the XDG
directories under it) and ``tmp/``, and ``home/.gitconfig`` holding only a
``safe.directory`` line for each safe directory it was given: the queue's
checkouts the attempt clones from, which belong to another user. A path
holding a character git's configuration syntax treats specially (``#``,
``;``, ``"``, ``\\``, a newline or another control character) refuses; it
is never quoted or escaped.

Self-contained: it imports nothing of ``landing_queue``.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys

_GIT_SPECIAL = re.compile(r'[#;"\\\x00-\x1f\x7f]')
_DIRECTORIES = ("home", "home/.config", "home/.cache", "home/.local", "home/.local/share",
                "home/.local/state", "tmp")


class ResetError(Exception):
    """The gate root or the attempt directory cannot be reset safely."""


def _kind(mode: int) -> str:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISDIR(mode):
        return "foreign-dir"
    return "device"


def reset(gate_root: str, safe_directories: list[str]) -> str | None:
    """Reset ``<gate root>/attempt``; return the planted entry's kind, if
    one was there.

    Raises:
        ResetError: the gate root is a link or another user's, a foreign
            directory at ``attempt`` is not empty, or a safe directory is
            not a plain absolute path.
    """
    for path in safe_directories:
        if not path.startswith("/") or os.path.normpath(path) != path \
                or _GIT_SPECIAL.search(path):
            raise ResetError("a safe directory must be a plain absolute path, with none of "
                             "'#', ';', '\"', '\\\\' or a control character")
    uid = os.getuid()
    try:
        root = os.open(gate_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise ResetError(f"cannot open the gate root without following a link: "
                         f"{error.strerror}") from error
    planted = None
    try:
        if os.fstat(root).st_uid != uid:
            raise ResetError("the gate root is not this user's")
        try:
            info = os.stat("attempt", dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            info = None
        if info is not None:
            if stat.S_ISDIR(info.st_mode) and info.st_uid == uid:
                # Descriptor-relative and never following a link: the
                # symlink-attack-safe form of rmtree.
                shutil.rmtree("attempt", dir_fd=root)
            else:
                planted = _kind(info.st_mode)
                again = os.stat("attempt", dir_fd=root, follow_symlinks=False)
                if (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
                    raise ResetError("the planted entry changed while it was removed")
                try:
                    if stat.S_ISDIR(info.st_mode):
                        os.rmdir("attempt", dir_fd=root)
                    else:
                        os.unlink("attempt", dir_fd=root)
                except OSError as error:
                    raise ResetError(f"cannot remove the planted {planted}: "
                                     f"{error.strerror}") from error
        os.mkdir("attempt", 0o700, dir_fd=root)
        attempt = os.open("attempt", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=root)
        try:
            for name in _DIRECTORIES:
                os.mkdir(name, 0o700, dir_fd=attempt)
            fd = os.open("home/.gitconfig", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=attempt)
            with os.fdopen(fd, "w") as config:
                if safe_directories:
                    config.write("[safe]\n")
                    for path in safe_directories:
                        config.write(f"\tdirectory = {path}\n")
        finally:
            os.close(attempt)
    finally:
        os.close(root)
    return planted


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if not args:
            raise ResetError("usage: gatereset.py <gate root> [<safe directory> ...]")
        planted = reset(args[0], args[1:])
    except (ResetError, OSError) as error:
        print(f"gatereset: {error}", file=sys.stderr)
        return 1
    if planted is not None:
        print(f"gatereset: removed a planted {planted} at attempt", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
