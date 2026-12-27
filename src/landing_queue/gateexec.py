"""Runs, as the gate user, exactly the command a root-written file names.

The root runner (gaterun.py) starts this program as each gate service's
command, as ``<python> -I gateexec.py <arguments file> <id>``, with an
environment built from nothing. Every value that came from the queue (the
command's words, its working directory) is in the arguments file, never on
systemd's command line, where systemd would expand ``$`` and ``%``.

It reads the file without following a link, checks that root owns it, its
mode is 0444, it has one link and is not over 1 MiB, and that its first
word is ``<id>`` (a file for another command is refused, so a verdict
cannot be bound to a command that did not run). The second word is the
working directory, the rest the program, by its absolute path, and its
arguments, each ended by NUL. It changes to the directory, checks it is
that directory (no link on the way), and ``execv``s the program with
exactly those arguments and the environment it was given.

Self-contained: it imports nothing of ``landing_queue``.
"""

from __future__ import annotations

import os
import re
import stat
import sys

_ID = re.compile(r"[0-9a-f]{40}-[0-9a-f]{32}")
_MAX = 1024 * 1024


class ExecError(Exception):
    """The arguments file or the command is not as it must be."""


def read_arguments(path: str, command_id: str, owners: tuple[int, ...] = (0,)) -> list[str]:
    """The words of the arguments file: the working directory, then argv.

    Raises:
        ExecError: any check fails.
    """
    if _ID.fullmatch(command_id) is None:
        raise ExecError("the id must be <40-hex tip>-<32-hex nonce>")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise ExecError(f"cannot open the arguments file without following a link: "
                        f"{error.strerror}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in owners \
                or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1:
            raise ExecError("the arguments file must be root's regular file, mode 0444, "
                            "with one link")
        data = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    if len(data) > _MAX:
        raise ExecError("the arguments file is larger than 1 MiB")
    if not data.endswith(b"\0"):
        raise ExecError("the arguments file's last word is not NUL-ended")
    try:
        words = data[:-1].decode("utf-8").split("\0")
    except UnicodeDecodeError as error:
        raise ExecError("the arguments file is not UTF-8") from error
    if len(words) < 3 or words[0] != command_id:
        raise ExecError("the arguments file is another command's")
    cwd, argv = words[1], words[2:]
    if not cwd.startswith("/") or os.path.normpath(cwd) != cwd:
        raise ExecError("the working directory must be an absolute, normalized path")
    if not argv[0].startswith("/"):
        raise ExecError("the program must be named by an absolute path")
    if any(not word or re.search(r"[\x00-\x1f\x7f]", word) for word in words):
        raise ExecError("a word is empty or holds a control character")
    return [cwd, *argv]


def main(argv: list[str] | None = None, owners: tuple[int, ...] = (0,)) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) != 2:
            raise ExecError("usage: gateexec.py <arguments file> <id>")
        words = read_arguments(args[0], args[1], owners)
        cwd, program = words[0], words[1:]
        os.chdir(cwd)
        if os.getcwd() != cwd:
            raise ExecError("the working directory is reached through a link")
        os.execv(program[0], program)
    except (ExecError, OSError) as error:
        print(f"gateexec: {error}", file=sys.stderr)
        return 127
    return 127  # not reached: execv replaced this process


if __name__ == "__main__":
    sys.exit(main())
