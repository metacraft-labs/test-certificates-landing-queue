"""Who a process is, and whether it still runs.

A pid alone does not identify a process: pids are reused, are local to a
pid namespace (a container, a sandbox), and two machines can share a host
name. :class:`ProcessIdentity` records enough to tell one process from
another:

* ``machine``: ``/etc/machine-id`` and the boot id
  (``/proc/sys/kernel/random/boot_id``), so another machine, or this one
  after a reboot, never matches;
* ``pidns``: the pid namespace's inode (``/proc/self/ns/pid``);
* ``pid`` and ``start``: the process id and its start time in clock ticks
  since boot (``/proc/<pid>/stat``, field 22; proc(5)), so a reused pid
  never matches.

:func:`is_gone` answers only when it can be sure. Off Linux, where these
files do not exist, the machine identity is empty and nothing is ever
judged gone.
"""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path

# The kernel's limit on pid values is well under this; larger is not a pid.
_MAX_PID = 2**22


@dataclass(frozen=True)
class ProcessIdentity:
    host: str
    machine: str
    pidns: str
    pid: int
    start: int


def local_identity(pid: int | None = None) -> ProcessIdentity:
    """This process's identity (or another local process's, by pid)."""
    pid = os.getpid() if pid is None else pid
    return ProcessIdentity(
        host=socket.gethostname(),
        machine=_machine() if _proc_is_ours() else "",
        pidns=_pidns(),
        pid=pid,
        start=_start_time(pid) or 0,
    )


def is_gone(identity: ProcessIdentity) -> bool:
    """True only on proof that the process no longer runs.

    Proof needs the same machine and boot and the same pid namespace as
    this process, and then either no process with that pid, or one that
    started at another time (the pid was reused). Anything else, including
    a process this one cannot see, is not proof.
    """
    here = local_identity()
    if not here.machine or (identity.machine, identity.pidns) != (here.machine, here.pidns):
        return False
    if not process_exists(identity.pid):
        return True
    started = _start_time(identity.pid)
    return started is not None and identity.start != 0 and started != identity.start


def parent_pid(pid: int) -> int | None:
    """The parent of a local process (``/proc/<pid>/stat``, field 4), or
    ``None`` when it cannot be read, as off Linux."""
    if not _proc_is_ours():
        return None
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return int(stat[stat.rfind(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def environment_holds(pid: int, name: str, value: str) -> bool:
    """Whether a local process was started with ``name=value`` in its
    environment (``/proc/<pid>/environ``, readable for one's own
    processes); ``False`` when it cannot be read, as off Linux."""
    if not _proc_is_ours():
        return False
    try:
        data = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return False
    return f"{name}={value}".encode() in data.split(b"\0")


def process_exists(pid: int) -> bool:
    """Whether a process with this id exists here, under any user (kill(2), signal 0)."""
    if pid <= 0 or pid >= _MAX_PID:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # it exists, under another user
    return True


def _proc_is_ours() -> bool:
    """Whether /proc describes this process's own pid namespace.

    A sandbox can unshare the pid namespace without remounting /proc; then
    /proc/<pid> describes other processes than kill(2) sees, and no proof
    built on it holds. An empty machine identity then disables it.
    """
    try:
        return int(Path("/proc/self/stat").read_text().split()[0]) == os.getpid()
    except (OSError, ValueError, IndexError):
        return False


def _machine() -> str:
    parts = []
    for path in ("/etc/machine-id", "/proc/sys/kernel/random/boot_id"):
        try:
            parts.append(Path(path).read_text().strip().replace("-", ""))
        except OSError:
            return ""
    return ".".join(parts)


def _pidns() -> str:
    try:
        return str(os.stat("/proc/self/ns/pid").st_ino)
    except OSError:
        return ""


def _start_time(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # The command name (field 2) is in parentheses and may hold spaces, so
    # count fields after the last ')'. Field 22 is the 20th after it.
    fields = stat[stat.rfind(")") + 2:].split()
    try:
        return int(fields[19])
    except (IndexError, ValueError):
        return None
