"""The queue's own landing push runs its hooks through wrappers, as the
gate user (the gate-user switch on).

git runs a push's ``pre-push`` hook as the user who pushes, with the
push's environment, which holds the queue's credentials. So the queue's
push never names a hook that runs candidate code itself. It names a
directory of the queue's, ``queue-hooks/``, holding one **wrapper**. That
wrapper hands the hook to the root runner (:mod:`landing_queue.gaterun`),
which runs the hook as the gate user with an environment built from
nothing (:func:`landing_queue.gatecall.hook_wrapper`).

What the runner runs is the **chain copy**: every ``pre-push*`` file of
the managed hooks the queue captured (but git's ``.sample`` files), copied into ``chain/``, a directory
of the queue's that the gate group may read and never write. A digest
pins the copy (:func:`chain_digest`, the queue's
``--managed-hook-sha256``).

For each push, :meth:`PushHooks.prepare`:

1. checks both directories, and the chain copy against its digest;
2. makes a fresh command id for the tip, and writes that id's commands
   file (kind ``pre-push``, the remote's name and URL);
3. writes the wrapper for that id, then reads it back and compares it
   byte for byte with the text it meant to write. ``queue-hooks/`` must
   hold nothing else.

Then the push runs, and :meth:`PushHooks.verdict` reads what the runner
decided. Any mismatch before the push refuses it, and nothing is pushed.

Every file here is read and written without following a link. A
directory or file of another owner or mode refuses rather than being
repaired: the operator makes both directories, and the queue never widens
what they allow.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gatecall

#: The chain copy's directory mode, and its files'.
CHAIN_MODE = 0o750
CHAIN_FILE_MODE = 0o440
#: The wrappers' directory mode, and the wrapper's.
WRAPPERS_MODE = 0o700
WRAPPER_MODE = 0o500
#: The one hook the queue's push runs, and so the one wrapper.
HOOK = "pre-push"
#: The most bytes a chain file may hold.
_MAX_HOOK = 1024 * 1024


class PushHooksError(Exception):
    """The push's hooks are not as the queue made them: refuse the push."""


def _chain_name(name: str) -> bool:
    """A ``pre-push*`` hook's name, but not one of git's ``.sample`` files,
    which git never runs."""
    return (name == HOOK or name.startswith(HOOK + ".")) and not name.endswith(".sample")


def _open_dir(path: Path) -> int:
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise PushHooksError(f"cannot open {path} as a real directory: {error}") from error


def _check_dir(fd: int, path: Path, mode: int, group: int | None) -> None:
    info = os.fstat(fd)
    if info.st_uid != os.geteuid():
        raise PushHooksError(f"{path} is not this user's")
    if stat.S_IMODE(info.st_mode) != mode:
        raise PushHooksError(f"{path} has mode {stat.S_IMODE(info.st_mode):04o}, not {mode:04o}")
    if group is not None and info.st_gid != group:
        raise PushHooksError(f"{path} is not of group {group}")


def _read_entry(dirfd: int, name: str, where: Path) -> tuple[bytes, os.stat_result]:
    """One file of a directory, opened with no link followed, at most
    :data:`_MAX_HOOK` bytes."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=dirfd)
    except OSError as error:
        raise PushHooksError(f"cannot open {where / name} without following a link: "
                             f"{error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise PushHooksError(f"{where / name} is not a regular file")
        chunks, size = [], 0
        while chunk := os.read(fd, 65536):
            size += len(chunk)
            if size > _MAX_HOOK:
                raise PushHooksError(f"{where / name} is larger than {_MAX_HOOK} bytes")
            chunks.append(chunk)
        return b"".join(chunks), info
    finally:
        os.close(fd)


def chain_digest(chain: Path) -> str:
    """The digest that pins the chain copy (``--managed-hook-sha256``): the
    sha256 of one line ``<name> <sha256 of the file>\\n`` per file, in byte
    order of the name.

    Raises:
        PushHooksError: an entry is not a ``pre-push*`` regular file, or
            cannot be read.
    """
    dirfd = _open_dir(chain)
    try:
        lines = []
        for name in sorted(os.listdir(dirfd), key=os.fsencode):
            if not _chain_name(name):
                raise PushHooksError(f"{chain} holds {name!r}, which is not a pre-push hook")
            data, _ = _read_entry(dirfd, name, chain)
            lines.append(f"{name} {hashlib.sha256(data).hexdigest()}\n")
    finally:
        os.close(dirfd)
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def copy_chain(source: Path, chain: Path, group: int | None = None) -> None:
    """Copy every ``pre-push*`` file of ``source`` (the managed hooks the
    queue captured, never a live hooks directory) into ``chain``, mode
    0440, after removing everything ``chain`` held.

    Raises:
        PushHooksError: ``chain`` is not this user's real directory of mode
            0750 (and ``group``), or a hook in ``source`` is a link or
            cannot be read.
    """
    chainfd = _open_dir(chain)
    try:
        _check_dir(chainfd, chain, CHAIN_MODE, group)
        sourcefd = _open_dir(source)
        try:
            hooks = {}
            for name in sorted(os.listdir(sourcefd)):
                if _chain_name(name):
                    hooks[name], _ = _read_entry(sourcefd, name, source)
        finally:
            os.close(sourcefd)
        for name in os.listdir(chainfd):
            # A stale file, from an earlier start or set, never stays.
            try:
                os.unlink(name, dir_fd=chainfd)
            except OSError as error:
                raise PushHooksError(f"cannot remove {chain / name}: {error}") from error
        for name, data in hooks.items():
            _create(chainfd, chain, name, data, CHAIN_FILE_MODE)
    finally:
        os.close(chainfd)


def _create(dirfd: int, where: Path, name: str, data: bytes, mode: int) -> None:
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dirfd)
    except OSError as error:
        raise PushHooksError(f"cannot create {where / name}: {error}") from error
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass
class PushHooks:
    """The queue push's hooks: the chain copy, the wrappers' directory, and
    what a wrapper names (:func:`landing_queue.gatecall.hook_wrapper`).

    Attributes:
        caller: How the queue reaches the root runner: its commands and
            verdicts.
        chain: The chain copy's directory, the queue's, mode 0750.
        wrappers: The wrappers' directory, the queue's, mode 0700.
        chain_sha256: The pinned digest of the chain copy.
        shell: The ``sh`` the wrapper runs under.
        env_program: The ``env`` the wrapper empties the environment with.
        sudo: The sudo the wrapper calls the runner through.
        chain_group: The chain copy's group (the gate group's id), or
            ``None`` to leave the group unchecked.
        cwd: Where the hook runs: the attempt's clone, below the gate
            root's ``attempt/``.
        halt: Why the queue's pushes stopped: a push landed whose hook the
            runner did not judge passed. While it is set, every queue push
            refuses, until an operator restarts the queue. It lives here,
            not on a gate runner, so a new runner does not clear it.
    """

    caller: gatecall.Caller
    chain: Path
    wrappers: Path
    chain_sha256: str
    shell: Path
    env_program: Path
    sudo: Path
    chain_group: int | None = None
    cwd: str = "work"
    halt: str | None = None

    def check_directories(self) -> None:
        """Both directories as the operator made them: real directories of
        this user's, the chain copy's 0750 (of its group, when given), the
        wrappers' 0700.

        Raises:
            PushHooksError: otherwise.
        """
        for path, mode, group in ((self.chain, CHAIN_MODE, self.chain_group),
                                  (self.wrappers, WRAPPERS_MODE, None)):
            fd = _open_dir(path)
            try:
                _check_dir(fd, path, mode, group)
            finally:
                os.close(fd)

    def check(self) -> None:
        """Both directories as the operator made them, and the chain copy
        hashing to its pin.

        Raises:
            PushHooksError: otherwise.
        """
        self.check_directories()
        if not hmac.compare_digest(chain_digest(self.chain), self.chain_sha256.lower()):
            raise PushHooksError(f"the chain copy in {self.chain} does not hash to "
                                 "--managed-hook-sha256")

    def wrapper_text(self, command_id: str) -> str:
        """The wrapper the push runs for ``command_id``."""
        try:
            return gatecall.hook_wrapper(self.shell, self.env_program, self.sudo,
                                         self.caller.launcher, command_id)
        except gatecall.GateCallError as error:
            raise PushHooksError(str(error)) from error

    def prepare(self, tip: str, tree: str, remote_name: str, remote_url: str) -> str:
        """Ready one push of ``tip``: check, write the commands file and
        the wrapper, and verify the wrapper. The command id.

        Raises:
            PushHooksError: anything is not as it must be; nothing is left
                for a push to run.
        """
        self.check()
        try:
            command_id = gatecall.new_id(tip)
            gatecall.write_commands(self.caller.state_dir, command_id, HOOK, tree,
                                    {"remote_name": remote_name, "remote_url": remote_url},
                                    self.cwd)
        except gatecall.GateCallError as error:
            raise PushHooksError(f"cannot write the push's commands: {error}") from error
        try:
            text = self.wrapper_text(command_id)
            dirfd = _open_dir(self.wrappers)
            try:
                try:
                    os.unlink(HOOK, dir_fd=dirfd)
                except FileNotFoundError:
                    pass
                except OSError as error:
                    raise PushHooksError(f"cannot remove the old wrapper: {error}") from error
                _create(dirfd, self.wrappers, HOOK, text.encode(), WRAPPER_MODE)
            finally:
                os.close(dirfd)
            self.verify(command_id)
        except BaseException:
            self.finish(command_id)
            raise
        return command_id

    def verify(self, command_id: str) -> None:
        """The wrappers' directory holds exactly the wrapper for
        ``command_id``: this user's, mode 0500, one link, byte for byte the
        text :meth:`wrapper_text` gives.

        Raises:
            PushHooksError: otherwise.
        """
        expected = self.wrapper_text(command_id).encode()
        dirfd = _open_dir(self.wrappers)
        try:
            _check_dir(dirfd, self.wrappers, WRAPPERS_MODE, None)
            names = sorted(os.listdir(dirfd))
            if names != [HOOK]:
                raise PushHooksError(f"{self.wrappers} must hold only {HOOK}, not {names}")
            data, info = _read_entry(dirfd, HOOK, self.wrappers)
        finally:
            os.close(dirfd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != WRAPPER_MODE \
                or info.st_nlink != 1:
            raise PushHooksError(f"{self.wrappers / HOOK} is not this user's, mode "
                                 f"{WRAPPER_MODE:04o}, with one link")
        if not hmac.compare_digest(data, expected):
            raise PushHooksError(f"{self.wrappers / HOOK} is not the wrapper the queue wrote")

    def verdict(self, command_id: str, tree: str) -> gatecall.Verdict:
        """What the runner decided about the push's hook.

        Raises:
            gatecall.GateCallError: no trusted verdict.
        """
        return gatecall.read_verdict(self.caller.exchange, command_id, HOOK, tree,
                                     owners=self.caller.owners, group=self.caller.group)

    def finish(self, command_id: str) -> None:
        """Remove the push's commands file and wrapper: neither serves
        another push."""
        gatecall.remove_commands(self.caller.state_dir, command_id)
        try:
            dirfd = _open_dir(self.wrappers)
        except PushHooksError:
            return
        try:
            os.unlink(HOOK, dir_fd=dirfd)
        except OSError:
            pass
        finally:
            os.close(dirfd)


__all__ = ["CHAIN_FILE_MODE", "CHAIN_MODE", "HOOK", "PushHooks", "PushHooksError",
           "WRAPPERS_MODE", "WRAPPER_MODE", "chain_digest", "copy_chain"]
