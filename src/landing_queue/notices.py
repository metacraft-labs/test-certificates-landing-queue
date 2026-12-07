"""Notices: telling a session that its snapshot landed or was bounced.

The queue sends each notice through the project's own command, the
plug-in's ``[notify] command`` (``fleet-campaign send`` for reprobuild).
The queue knows nothing of how a message travels; it runs the command
with the address and the message in its arguments, and reads only its
exit status:

* each argument may hold the placeholders :data:`PLACEHOLDERS`, replaced
  in one pass (so a value that itself contains ``{message}`` is never
  expanded again), and the command runs without a shell, so no value is
  ever parsed as shell syntax;
* exit 0 means delivered; any other status, a command that cannot start,
  and one still running after the plug-in's ``timeout`` mean not
  delivered;
* ``argv[0]`` is the plug-in's own, never a placeholder, so no session
  chooses the program that runs.

Delivery is at least once: a round reported again after a restart sends
its notices again.

A notice is one line. What it is about is in a record the session can
read (the registry for a landing, a bounce record for a bounce), so the
notice names that record rather than carrying it.

**Addresses.** The registry's ``session`` is the session's address,
followed by ``@<host>:<window>`` for its manager when it has one. A
session's address is ``<host>:<window>`` or any other handle (an
agent-harbor session id, say); a manager's is always ``<host>:<window>``
(the ``register`` command refuses any other). A window name may itself
hold ``@`` (``land-queue3@agent-upgrades``), so the manager is the part
after the last ``@`` that is a whole ``<host>:<window>`` address, never
just the part after the last ``@``. A host is a host name (letters,
digits, ``.`` and ``-``, not starting with ``-``), and a window does not
start with ``-``. ``{host}`` and ``{window}`` are empty for a handle that
is not ``<host>:<window>``, and the queue sends nothing to an address
that starts with ``-`` or holds a space, a control character or a
bidirectional control, so no address can pass as an option to the
notifier or disguise itself in a terminal.

**When delivery fails**, the notice goes to the manager, prefixed with
whom it was for (policy "Bounces Go to the Author"; the manager can pass
it on). When no one could be reached, the caller raises an alert. The
record is written before the notice either way, so a session that missed
its notice still finds the outcome in the store.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass

#: The placeholders a notify command's arguments may hold.
PLACEHOLDERS = ("{to}", "{host}", "{window}", "{message}")

#: The longest notice line, in characters. A notice names its record, so
#: nothing a session needs is lost to the cut.
MAX_MESSAGE = 1000

# How much of a failed notifier's output an error quotes.
_ERROR_OUTPUT = 300

_PLACEHOLDER = re.compile(r"\{(to|host|window|message)\}")
# "<host>:<window>": a host name, then a window that does not start with
# "-" and holds no space.
_ADDRESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*:[^\s-]\S*")
# What the queue sends to at all: no option-like start, no space or
# control character.
_SENDABLE = re.compile(r"[^\s\x00-\x1f\x7f-][^\s\x00-\x1f\x7f]*")

# Characters a notice never carries as they are: C0 and C1 controls, and
# the bidirectional overrides and isolates (Unicode TR9), which reorder
# how a terminal shows the rest of the line.
_UNSAFE = frozenset(
    [*range(0x00, 0x20), *range(0x7F, 0xA0), *range(0x202A, 0x202F), *range(0x2066, 0x206A)])


@dataclass(frozen=True)
class NotifySettings:
    """The plug-in's ``[notify]`` table.

    Attributes:
        command: The argv, with :data:`PLACEHOLDERS` in its arguments.
        timeout: Seconds one delivery may take.
    """

    command: tuple[str, ...]
    timeout: float = 120


@dataclass(frozen=True)
class Address:
    """Where a notice goes: the whole address, and its two parts when it
    is a ``<host>:<window>`` address (both empty otherwise)."""

    to: str
    host: str = ""
    window: str = ""


@dataclass(frozen=True)
class Delivery:
    """How sending one notice went.

    Attributes:
        delivered_to: The address that took it: the session's, its
            manager's, or ``None`` when no one did.
        errors: One line for each failed attempt.
    """

    delivered_to: str | None
    errors: tuple[str, ...] = ()


def is_address(text: str) -> bool:
    """Whether ``text`` is a ``<host>:<window>`` address."""
    return bool(_ADDRESS.fullmatch(text))


def _address(text: str) -> Address:
    if _ADDRESS.fullmatch(text):
        host, window = text.split(":", 1)
        return Address(text, host, window)
    return Address(text)


def parse_session(session: str) -> tuple[Address | None, Address | None]:
    """The session's address and its manager's, from a registry ``session``.

    Returns ``(None, None)`` for an empty session. See the module notes
    for the form.
    """
    session = session.strip()
    if not session:
        return None, None
    # The manager follows the last "@" that is followed by a whole
    # address. Try each "@" from the right.
    at = len(session)
    while (at := session.rfind("@", 0, at)) > 0:
        own, manager = session[:at], session[at + 1:]
        if _ADDRESS.fullmatch(manager):
            return _address(own), _address(manager)
    return _address(session), None


def one_line(text: str, limit: int = MAX_MESSAGE) -> str:
    """``text`` as one line of printable text, at most ``limit`` characters.

    Line breaks and tabs become spaces; other control characters, and the
    bidirectional controls, are shown escaped (``\\x1b``, ``\\u202e``),
    so no terminal that prints a notice acts on them.
    """
    out = []
    for char in text:
        if char in "\r\n\t":
            out.append(" ")
        else:
            out.append(escape_unsafe(char))
    line = " ".join("".join(out).split())
    return line if len(line) <= limit else line[: limit - 3] + "..."


def escape_unsafe(text: str) -> str:
    """``text`` with each control and bidirectional control character
    written as an escape (``\\x1b``, ``\\u202e``)."""
    return "".join(
        (f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}") if ord(c) in _UNSAFE
        else c for c in text)


def _argv(command: Sequence[str], address: Address, message: str) -> list[str]:
    values = {"to": address.to, "host": address.host, "window": address.window,
              "message": message}
    return [_PLACEHOLDER.sub(lambda match: values[match.group(1)], part) for part in command]


def _deliver(settings: NotifySettings, address: Address, message: str) -> str | None:
    """Run the command once; ``None`` when it delivered, else the error.

    Its output goes to a temporary file, not a pipe, and only the command
    itself is waited for: a child it leaves running cannot hold the
    notice up by keeping a pipe open.
    """
    if not _SENDABLE.fullmatch(address.to) or escape_unsafe(address.to) != address.to:
        return f"{address.to!r} is not an address the queue sends to"
    argv = _argv(settings.command, address, message)
    with tempfile.TemporaryFile() as output:
        try:
            # A session of its own, so a timeout stops the notifier and
            # whatever it started, not just its first process.
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.STDOUT, start_new_session=True)
        except (OSError, ValueError) as error:
            # ValueError: an argument holds a NUL byte.
            return f"cannot run the notify command {argv[0]!r}: {error}"
        try:
            process.wait(timeout=settings.timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            process.wait()
            return f"the notify command did not finish within {settings.timeout:g} s"
        if process.returncode == 0:
            return None
        output.seek(0)
        said = one_line(output.read(64 * 1024).decode("utf-8", errors="replace"), _ERROR_OUTPUT)
    return f"the notify command failed (exit {process.returncode}){': ' + said if said else ''}"


def send(settings: NotifySettings, session: str, message: str) -> Delivery:
    """Send ``message`` to ``session``, or to its manager when that fails.

    ``message`` is made one line first (:func:`one_line`).
    """
    message = one_line(message)
    own, manager = parse_session(session)
    if own is None:
        return Delivery(None, ("the branch has no session to notify",))
    errors = []
    error = _deliver(settings, own, message)
    if error is None:
        return Delivery(own.to)
    errors.append(f"{own.to}: {error}")
    if manager is None:
        errors.append(f"{own.to} has no manager to send a copy to")
        return Delivery(None, tuple(errors))
    copy = one_line(f"could not be delivered to {own.to}: {message}")
    error = _deliver(settings, manager, copy)
    if error is None:
        return Delivery(manager.to, tuple(errors))
    errors.append(f"{manager.to}: {error}")
    return Delivery(None, tuple(errors))


__all__ = ["Address", "Delivery", "MAX_MESSAGE", "NotifySettings", "PLACEHOLDERS",
           "escape_unsafe", "is_address", "one_line", "parse_session", "send"]
