"""The queue's side of the root runner: ask it to run one command, and read
its verdict.

With the gate-user switch on, the queue never runs a gate command itself.
For each one it:

1. makes a fresh id, ``<40-hex tip>-<32-hex nonce>`` (the nonce from
   :mod:`secrets`, so a verdict file names the one call that asked; it is
   fresh, not secret: the gate can learn it, and only root can write a
   verdict);
2. writes the **commands file** ``<state dir>/commands/<id>.json``, its own
   user's, mode 0600, created exclusively without following a link, in a
   directory that is its own user's, mode 0700;
3. runs ``sudo -n <launcher> run <id>``, the only command the sudo rule
   allows its user, with an environment of its own making;
4. reads the **verdict file** ``<exchange>/verdict/<id>`` that root wrote,
   and decides from it alone, never from the runner's exit status or
   output (which can carry what the command printed).

The verdict is read as any root-written file the queue trusts (the parent
chain root's and not writable by others, the file root's, group root,
mode 0444 exactly, one link, opened without following a link, unchanged
while read) and parsed strictly: its schema, an outcome, and the kind,
tip, tree and nonce this call asked about. A verdict that is missing or
says anything else is no verdict, which is a queue error, never a pass.

The runner's file formats are defined in ``gaterun.py``, which imports
nothing of this package; the tests read both sides against each other.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from landing_queue.trusted import TrustedFileError, read_pinned_file

COMMANDS_SCHEMA = "landing-queue.gate-commands.v1"
VERDICT_SCHEMA = "landing-queue.gate-run.verdict.v1"
OUTCOMES = ("passed", "failed", "leftover-killed", "refused")
#: The tip and tree of a command about no commit (the access probe).
NO_COMMIT = "0" * 40
_HEX40 = re.compile(r"[0-9a-f]{40}")
_ID = re.compile(r"([0-9a-f]{40})-([0-9a-f]{32})")
_ARGS = re.compile(r"-|[0-9a-f]{64}")
#: Where sudo is looked for, in order; the first that exists is used.
SUDO_PATHS = (Path("/run/wrappers/bin/sudo"), Path("/usr/bin/sudo"))
#: How long the runner may take beyond the gate's own timeout (its reset,
#: its ending checks).
MARGIN_SECONDS = 300


class GateCallError(Exception):
    """A command could not be asked for, or gave no verdict."""


@dataclass(frozen=True)
class Verdict:
    """A verdict file, parsed and bound to the call that asked."""

    outcome: str
    kind: str
    status: int | None
    tip: str
    tree: str
    nonce: str
    #: The sha256 of the arguments file the command ran from, or "-".
    arguments: str


def new_id(tip: str) -> str:
    """A fresh command id for ``tip``: the tip and a random nonce."""
    if _HEX40.fullmatch(tip) is None:
        raise GateCallError("a command's tip must be 40 lower-case hex digits")
    return f"{tip}-{secrets.token_hex(16)}"


def write_commands(state_dir: Path, command_id: str, kind: str, tree: str,
                   slots: dict[str, str], cwd: str,
                   protected: "list[str] | None" = None) -> Path:
    """Write the commands file for ``command_id``, as the runner reads it.
    The probe's, and only the probe's, names the paths the queue protects
    (``protected``), which the runner checks its configuration covers.

    Raises:
        GateCallError: the commands directory is not the queue user's own,
            the file exists already, or ``protected`` is given for another
            kind than the probe, or not for the probe.
    """
    if (kind == "probe") != (protected is not None):
        raise GateCallError("the probe's commands, and only the probe's, name the paths the "
                            "queue protects")
    directory = Path(state_dir) / "commands"
    try:
        dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise GateCallError(f"cannot open {directory} without following a link: "
                            f"{error}") from error
    try:
        info = os.fstat(dirfd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise GateCallError(f"{directory} must be this user's, mode 0700")
        table = {"schema": COMMANDS_SCHEMA, "id": command_id, "kind": kind, "tree": tree,
                 "slots": slots, "cwd": cwd}
        if protected is not None:
            table["protected"] = [str(path) for path in protected]
        data = json.dumps(table).encode()
        name = f"{command_id}.json"
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dirfd)
        except OSError as error:
            raise GateCallError(f"cannot create {directory / name}: {error}") from error
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
        finally:
            os.close(fd)
    finally:
        os.close(dirfd)
    return directory / name


def remove_commands(state_dir: Path, command_id: str) -> None:
    """Remove a commands file once its verdict has been read."""
    try:
        os.unlink(Path(state_dir) / "commands" / f"{command_id}.json")
    except FileNotFoundError:
        pass


def parse_verdict(data: bytes, command_id: str, kind: str, tree: str) -> Verdict:
    """A verdict line, strictly, bound to the call: its schema, an outcome,
    and exactly the kind, tip, tree and nonce asked about.

    Raises:
        GateCallError: anything else.
    """
    found = _ID.fullmatch(command_id)
    if found is None:
        raise GateCallError("not a command id")
    tip, nonce = found.groups()
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise GateCallError("the verdict is not ASCII") from error
    if not text.endswith("\n") or text.count("\n") != 1:
        raise GateCallError("the verdict must be one line")
    words = text[:-1].split(" ")
    if len(words) != 8 or words[0] != VERDICT_SCHEMA:
        raise GateCallError(f"the verdict is not a {VERDICT_SCHEMA} line")
    outcome, said_kind, status, said_tip, said_tree, said_nonce, arguments = words[1:]
    if outcome not in OUTCOMES:
        raise GateCallError(f"the verdict's outcome {outcome!r} is not one the runner gives")
    if (said_kind, said_tip, said_tree, said_nonce) != (kind, tip, tree, nonce):
        raise GateCallError("the verdict is about another command")
    if status != "-" and re.fullmatch(r"-?[0-9]{1,5}", status) is None:
        raise GateCallError("the verdict's status is not a number")
    if _ARGS.fullmatch(arguments) is None:
        raise GateCallError("the verdict's arguments digest is not one")
    return Verdict(outcome, kind, None if status == "-" else int(status), tip, tree, nonce,
                   arguments)


#: How much of the runner's output a no-verdict error carries: its tail.
_SAID_LIMIT = 4000


def _tail(said: str) -> str:
    """The last :data:`_SAID_LIMIT` characters of what the runner printed,
    each control character but newline and tab shown escaped, so a log line
    of the queue's cannot be rewritten by the runner's output."""
    text = said[-_SAID_LIMIT:].strip()
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}",
                  text) or "(nothing)"


def read_verdict(exchange: Path, command_id: str, kind: str, tree: str, *,
                 owners: tuple[int, ...] = (0,), group: int = 0) -> Verdict:
    """The verdict root wrote for ``command_id``. ``owners`` and ``group``
    are root's in a deployment (tests give their own).

    Raises:
        GateCallError: there is none, or it cannot be trusted or parsed.
    """
    path = Path(exchange) / "verdict" / command_id
    try:
        os.lstat(path)
    except FileNotFoundError as error:
        raise GateCallError(f"the runner wrote no verdict for {command_id}") from error
    except OSError as error:
        raise GateCallError(f"cannot read the verdict {path}: {error}") from error
    try:
        data = read_pinned_file(path, None, owners=owners, group=group, mode=0o444,
                                single_link=True)
    except TrustedFileError as error:
        raise GateCallError(f"the verdict cannot be trusted: {error}") from error
    return parse_verdict(data, command_id, kind, tree)


def sudo_path() -> Path:
    """The first of :data:`SUDO_PATHS` that exists.

    Raises:
        GateCallError: none does.
    """
    for path in SUDO_PATHS:
        if path.exists():
            return path
    raise GateCallError("no sudo at " + " or ".join(str(path) for path in SUDO_PATHS))


@dataclass(frozen=True)
class Caller:
    """How the queue reaches the runner: the launcher the sudo rule names,
    the queue's state directory (commands) and the runner's exchange
    directory (verdicts)."""

    launcher: Path
    state_dir: Path
    exchange: Path
    timeout_seconds: int = 3600
    #: Owners and group of root-written files (root's; tests give their own).
    owners: tuple[int, ...] = (0,)
    group: int = 0

    def call(self, kind: str, tip: str, tree: str, slots: dict[str, str], cwd: str,
             run: "subprocess.run | None" = None,
             protected: "list[str] | None" = None) -> tuple[Verdict, str]:
        """Ask the runner to run one command; its verdict, and what the
        runner printed (for the log only: never for the decision).

        Raises:
            GateCallError: no trusted verdict for this call.
        """
        command_id = new_id(tip)
        write_commands(self.state_dir, command_id, kind, tree, slots, cwd, protected)
        try:
            argv = [str(sudo_path()), "-n", str(self.launcher), "run", command_id]
            try:
                done = (run or subprocess.run)(
                    argv, stdin=subprocess.DEVNULL, capture_output=True,
                    timeout=self.timeout_seconds + MARGIN_SECONDS,
                    env={"PATH": "/run/wrappers/bin:/usr/bin:/bin", "LC_ALL": "C"})
                said = (done.stdout + done.stderr).decode("utf-8", "replace")
            except (OSError, subprocess.SubprocessError) as error:
                said = str(error)
            try:
                verdict = read_verdict(self.exchange, command_id, kind, tree,
                                       owners=self.owners, group=self.group)
            except GateCallError as error:
                # The runner's reason (it refuses before any verdict with a
                # line on stderr) is the only account of why: keep its tail.
                raise GateCallError(f"{error}; the runner said: {_tail(said)}") from error
        finally:
            remove_commands(self.state_dir, command_id)
        return verdict, said

    def probe(self, protected: "list[str]",
              run: "subprocess.run | None" = None) -> tuple[Verdict, str]:
        """The access probe: whether the gate user can read, write or search
        any path the queue protects. Passes only when every one is closed.
        ``protected`` names the queue's own paths; the runner refuses
        unless its configuration covers each.

        Raises:
            GateCallError: no trusted verdict.
        """
        return self.call("probe", NO_COMMIT, NO_COMMIT, {}, "", run, list(protected))

    def canary(self, run: "subprocess.run | None" = None) -> tuple[Verdict, str]:
        """The canary: a service that prints fixed words a command-line
        parser would change, from its ``ExecStartPre=`` and its main
        command. Passes only when both delivered every word unchanged.

        Raises:
            GateCallError: no trusted verdict.
        """
        return self.call("canary", NO_COMMIT, NO_COMMIT, {}, "", run)


#: A path a hook wrapper may name: absolute, plain characters only, so that
#: nothing in the line is expanded, split or quoted by the shell.
_PLAIN_PATH = re.compile(r"/[A-Za-z0-9._+@/-]+")


def hook_wrapper(shell: Path, env_program: Path, sudo: Path, launcher: Path,
                 command_id: str) -> str:
    """The text of one of the queue's hook wrappers: the hook
    the queue's own landing push runs, which hands it to the root runner.

    git runs a hook with the push's environment, which carries the queue's
    credentials (its home, its credential helper's configuration, any
    askpass), so the wrapper's one command is ``env -i`` first: sudo and
    the runner get none of it, and the runner runs the hook as the gate
    user. ``exec`` keeps the hook's standard input (the refs being pushed)
    for the runner and drops git's arguments, which the sudo rule would
    refuse. The shell must be named ``sh``: as ``sh``, bash reads no
    ``BASH_ENV`` before the ``exec``.

    Raises:
        GateCallError: a path is not absolute and plain, the shell is not
            an ``sh``, or the id is not a command id.
    """
    for name, path in (("shell", shell), ("env", env_program), ("sudo", sudo),
                       ("launcher", launcher)):
        if _PLAIN_PATH.fullmatch(str(path)) is None or ".." in str(path).split("/"):
            raise GateCallError(f"the hook wrapper's {name} {str(path)!r} is not an absolute "
                                "path of plain characters")
    if Path(shell).name != "sh":
        raise GateCallError(f"the hook wrapper's shell {shell} is not an sh")
    if _ID.fullmatch(command_id) is None:
        raise GateCallError(f"{command_id!r} is not a command id")
    return f"#!{shell}\nexec {env_program} -i {sudo} -n {launcher} run {command_id}\n"


__all__ = ["COMMANDS_SCHEMA", "Caller", "GateCallError", "NO_COMMIT", "OUTCOMES",
           "VERDICT_SCHEMA", "Verdict", "hook_wrapper", "new_id", "parse_verdict",
           "read_verdict", "remove_commands", "sudo_path", "write_commands"]
