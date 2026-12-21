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

Before the ``execv`` it enters a Landlock domain scoped against abstract
Unix sockets made outside it and against signals to processes outside it
(Landlock ABI 6, Linux 6.12; https://docs.kernel.org/userspace-api/landlock.html,
"Scope flags"). Abstract sockets have no path, so no file-system rule hides
them, and a command that may reach the network shares the host's network
namespace, where they live. A kernel without ABI 6 refuses the command.
The domain is inherited by every process the command starts and cannot be
left.

Self-contained: it imports nothing of ``landing_queue``.
"""

from __future__ import annotations

import ctypes
import os
import re
import stat
import struct
import sys

_ID = re.compile(r"[0-9a-f]{40}-[0-9a-f]{32}")
_MAX = 1024 * 1024


class ExecError(Exception):
    """The arguments file or the command is not as it must be."""


# Landlock's system calls have one number on every architecture
# (include/uapi/asm-generic/unistd.h).
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
#: struct landlock_ruleset_attr's scope flags (ABI 6).
_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_SCOPE_SIGNAL = 1 << 1
_SCOPE_ABI = 6
_PR_SET_NO_NEW_PRIVS = 38


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def landlock_abi() -> int:
    """The kernel's Landlock ABI version; negative when it has none."""
    return _libc().syscall(_SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0),
                           ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION))


def _restrict(scoped: int) -> None:
    """Enter a Landlock domain that handles no file-system or network
    access (those are systemd's) and scopes ``scoped``.

    Raises:
        OSError: a call failed.
    """
    libc = _libc()
    # struct landlock_ruleset_attr { u64 handled_access_fs;
    # u64 handled_access_net; u64 scoped; }
    attr = struct.pack("=QQQ", 0, 0, scoped)
    buffer = ctypes.create_string_buffer(attr, len(attr))
    fd = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, buffer, ctypes.c_size_t(len(attr)),
                      ctypes.c_uint32(0))
    if fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, f"landlock_create_ruleset: {os.strerror(error)}")
    try:
        # Unprivileged restriction needs no_new_privs; the service sets it
        # too (NoNewPrivileges=yes), so this only makes the call self-sufficient.
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            error = ctypes.get_errno()
            raise OSError(error, f"prctl(PR_SET_NO_NEW_PRIVS): {os.strerror(error)}")
        if libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            error = ctypes.get_errno()
            raise OSError(error, f"landlock_restrict_self: {os.strerror(error)}")
    finally:
        os.close(fd)


def enter_scope() -> None:
    """Scope this process, and everything it starts, against abstract Unix
    sockets and signals outside it.

    Raises:
        ExecError: the kernel has no Landlock ABI 6, or refused the domain.
    """
    abi = landlock_abi()
    if abi < _SCOPE_ABI:
        raise ExecError(f"this kernel has no Landlock ABI {_SCOPE_ABI} (it reports {abi}): "
                        "the command cannot be kept from abstract sockets and signals "
                        "outside it")
    try:
        _restrict(_SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL)
    except OSError as error:
        raise ExecError(f"cannot enter the Landlock scope: {error}") from error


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
        enter_scope()
        os.execv(program[0], program)
    except (ExecError, OSError) as error:
        print(f"gateexec: {error}", file=sys.stderr)
        return 127
    return 127  # not reached: execv replaced this process


if __name__ == "__main__":
    sys.exit(main())
