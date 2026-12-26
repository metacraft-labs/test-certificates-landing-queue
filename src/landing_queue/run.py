"""The run loop: one queue instance landing one repository (B8, Q8-Q10).

``landing-queue run`` starts this loop under the unit template
(``deploy/landing-queue@.service``). Each **round**:

1. pings the service watchdog, and takes or renews the queue lease
   (:mod:`landing_queue.lease`). An instance that does not hold it gates
   nothing and writes no status record; it alerts when the holder's
   heartbeat is more than 15 minutes old (Q9). A **standby**
   (``LANDING_ROLE=standby``) takes over only a lease that has expired, or
   one released and left unclaimed for a whole ttl (a primary that
   restarts takes its own released lease back within seconds), and hands
   the lease back as soon as the primary shows it is waiting for it;
2. settles the batches in flight: a gated batch whose landing was not yet
   recorded is recorded now if its tip is on the landing branch, and
   abandoned otherwise;
3. fetches the landing branch, alerting when the forge cannot be reached
   (Q9), and reads the plug-in from its tip, keeping the last valid one
   when the tip's is invalid;
4. collects the registered branches' requests (:mod:`landing_queue.collect`)
   and records a closing tip that origin no longer serves as handled, with
   one report to its session;
5. lands a batch (:func:`landing.land`) through a :class:`gate.GateRunner`,
   each merge phase under its own deadline;
6. bounces a snapshot postponed for an hour (:func:`judge_postponed`), and
   records and announces the round (:func:`report.report_round`);
7. remembers what it handled, and writes the metrics and the status record.

The watchdog is pinged, and the lease renewed when due, before each merge
phase, after each gate, on every poll of a gate, and before the round's
notices. Everything a restart needs is in the state file
(:mod:`landing_queue.state`), saved after each round and around each gate.
A batch stays in flight until its landing is recorded (policy "Never
Stuck"); the only push is the gate's own compare-and-swap, so nothing
half-checked can land.

**Alerts (Q9)** go to the instance's ``LANDING_ALERT_TO`` through the
plug-in's notify command, each **once, until it clears**:

* a candidate waiting with no landing for longer than the plug-in's
  ``gate.stall_alert`` (by default two gate ceilings plus 30 minutes, at
  least 60 minutes; deferred and postponed candidates are not counted: they are not
  waiting on the queue);
* more than 3 restarts in an hour;
* the forge cannot be reached;
* the standby's: the primary's heartbeat is more than 15 minutes old;
* the lease cannot be read or written; the gate checkout cannot be
  trusted; the plug-in is invalid or names another landing branch;
* and the round's own lines: a strike, a queue error, an undelivered
  notice, an unreadable registry entry.

An alert that cannot be delivered is tried again the next round.

**Instance configuration (Q8)** comes from the environment, which the unit
fills from a private instance file (``deploy/instance.env.example``): the
program checkout runs, the target checkout is gated (:class:`InstanceConfig`).
"""

from __future__ import annotations

import dataclasses
import functools
import grp
import json
import os
import pwd
import re
import shlex
import signal
import site
import sys
import socket
import subprocess
import stat
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

from landing_queue import gatecall, gaterun, gitcmd, hookset, keystore, localconfig, pinnedconfig
from landing_queue.installcheck import ownership_problems
from landing_queue.signing import Signer, SigningError
from landing_queue.pushhooks import PushHooks, PushHooksError, chain_spec, copy_chain
from landing_queue.trusted import TrustedFileError, parent_chain_problems, read_pinned_file
from landing_queue.batch import gate_writable_problem
from landing_queue.batch import Postponed
from landing_queue.bounces import BounceRecord, from_postponed
from landing_queue.checks import CandidateChecks
from landing_queue.collect import Candidate, collect, fetch_commits, fetch_tips
from landing_queue.docslane import try_docs_lane
from landing_queue.fastpath import (
    AUDIT_TRIES, HOST_TRIES, FastLanding, audit_one, plugin_paths, read_releases,
    try_fast_path,
)
from landing_queue.gate import (
    CHECKED, GATE_PATH, LANDED, QUEUE_ERROR, RED, STALL_ALERT_FLOOR, TIMEOUT, GateOutcome,
    GateRunner, certificate_store_env,
)
from landing_queue.hold import HoldKeeper
from landing_queue.landing import LandingError, LandingResult, fetch_landing_tip, land
from landing_queue.lease import (
    MAX_RENEW_INTERVAL, Lease, LeaseError, LeaseHeld, LeaseLost, acquire, release, renew,
)
from landing_queue.lease import read as read_lease
from landing_queue.notices import NotifySettings, escape_unsafe, send
from landing_queue.plugin import Plugin, PluginError, load_plugin
from landing_queue.processes import local_identity
from landing_queue.refnames import is_branch_name, is_repo_name
from landing_queue.registry import BranchEntry, RegistryError, entries as registry_entries
from landing_queue.report import report_round
from landing_queue.state import QueueState, StateError, load_state, save_state
from landing_queue.statusrec import RECENT, StatusError, read_status, write_status
from landing_queue.store import RecordStore, StoreError
from landing_queue.tomltext import toml_string

#: How long a snapshot may stay postponed before it is bounced, in seconds.
POSTPONE_LIMIT = 3600
#: The stalled alert's wait before a plug-in is read; the plug-in's
#: ``gate.stall_limit()`` replaces it (Q9).
STALL_LIMIT = STALL_ALERT_FLOOR
#: Restarts in an hour above which the owner is alerted.
RESTART_LIMIT = 3
#: How old the primary's heartbeat may be before the standby alerts.
HEARTBEAT_LIMIT = 900
#: How long each merge phase may take, in seconds. Well inside the
#: watchdog's 15 minutes, which is pinged before and after each phase.
MERGE_BUDGET = 600.0


def _spoken_wait(seconds: int) -> str:
    """A wait as the alert says it: "an hour", "2 hours", "75 minutes",
    "a minute"; whole minutes, rounded down, at least one."""
    minutes = max(1, seconds // 60)
    if minutes % 60:
        return "a minute" if minutes == 1 else f"{minutes} minutes"
    hours = minutes // 60
    return "an hour" if hours == 1 else f"{hours} hours"


#: The shortest lease ttl: longer than a merge phase with its fetches, the
#: longest stretch between two renewals outside a gate.
MIN_LEASE_TTL = 1200
#: How often the status record is rewritten when nothing changed, so a
#: reader can tell a live queue from a dead one.
STATUS_REFRESH = 600

#: After a failed renewal during a gate, seconds before the next try.
RENEW_RETRY = 60
#: Settles of one batch in flight whose landing record keeps failing,
#: after which it is dropped with an alert.
SETTLE_TRIES = 5

ROLES = ("primary", "standby")

# An instance name: it goes into the lease, the hold refs and the waiting
# note, so it holds no quote, space or control character.
_INSTANCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@:._-]*")


#: Environment names of the gate-user switch's flags (run --gate-user,
#: --gate-runner, --gate-exchange, --gate-run-config and its sha256), and
#: the names an earlier design gave them. They are an exact list, not a
#: prefix: the acceptance tests' LAND_QUEUE_GATE_USER_ACCEPTANCE reaches the
#: queues they start, and must not refuse them.
_GATE_ARGV_ONLY = ("LANDING_GATE_USER", "LANDING_GATE_RUNNER", "LANDING_GATE_EXCHANGE",
                   "LANDING_GATE_RUN_CONFIG", "LANDING_GATE_RUN_CONFIG_SHA256",
                   "LAND_QUEUE_GATE_USER", "LAND_QUEUE_GATE_ROOT", "LAND_QUEUE_EXCHANGE")

#: Environment names of the security flags, which are refused if set.
_ARGV_ONLY = ("LANDING_MANAGED_HOOKS", "LANDING_PINNED_GIT_CONFIG",
              "LANDING_PINNED_GIT_CONFIG_SHA256", "LANDING_SIGNING_KEY_SHA256",
              "LANDING_INSTALL_RECORD_SHA256", *_GATE_ARGV_ONLY)


#: The most bytes of a unit file (or drop-in) the queue reads. A larger
#: one refuses: read in part, it could hold settings the queue never sees.
MAX_UNIT_BYTES = 256 * 1024
#: A byte systemd or Python would split or end a line at, other than the
#: newline: NUL (systemd's reader ends a line there), CR, and every other
#: control character (Python's str.splitlines splits at several).
_UNIT_CONTROL = re.compile(rb"[\x00-\x08\x0b-\x1f\x7f]")


def _unit_text(data: bytes, path: Path) -> str:
    """A unit file's bytes as text both readers split alike, or refused:
    UTF-8, no control character but tab and newline, within
    :data:`MAX_UNIT_BYTES`.

    Raises:
        ConfigError: otherwise.
    """
    if len(data) > MAX_UNIT_BYTES:
        raise ConfigError(f"the installed unit {path} is larger than {MAX_UNIT_BYTES} bytes")
    found = _UNIT_CONTROL.search(data)
    if found is not None:
        raise ConfigError(f"the installed unit {path} holds a control character "
                          f"(byte {found.group()[0]:#04x} at offset {found.start()}), which "
                          "systemd and the queue would read differently")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ConfigError(f"the installed unit {path} is not UTF-8: {error}") from error


def _trusted_unit_text(path: Path, owners: tuple[int, ...]) -> str:
    """A unit file's text, read only when ``owners`` alone could have
    written it: an owner among them, no group or other write, a clean
    parent chain, no link. It is read whole, and only as :func:`_unit_text`
    allows.

    Raises:
        ConfigError: it cannot be read that way.
    """
    problems = parent_chain_problems(path, owners)
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            problems.append(f"{path} is not a regular file")
        elif info.st_uid not in owners:
            problems.append(f"{path} is owned by uid {info.st_uid}, not a trusted owner")
        elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            problems.append(f"{path} is writable by its group or others")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            # Until the end, or one byte past the limit: os.read may return
            # less than asked before the end.
            chunks, size = [], 0
            while size <= MAX_UNIT_BYTES:
                chunk = os.read(fd, MAX_UNIT_BYTES + 1 - size)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
        finally:
            os.close(fd)
    except OSError as error:
        raise ConfigError(f"cannot read the installed unit {path}: {error}") from error
    if problems:
        raise ConfigError(f"the installed unit cannot be trusted: {'; '.join(problems)}")
    return _unit_text(b"".join(chunks), path)


#: The interpreter root runs the install check with: pinned by its store path.
# Only plain characters in the name: no "$" or "%" that systemd would expand.
_PINNED_PYTHON = re.compile(r"/nix/store/[0-9a-z]{32}-python3[0-9A-Za-z+._-]*/bin/python3(?:\.\d+)?")
#: Where busctl is looked for, by absolute path only (never through PATH).
BUSCTL_PATHS = ("/run/current-system/sw/bin/busctl", "/usr/bin/busctl", "/bin/busctl")


def _names_install_check(command: str) -> bool:
    """Whether an ExecStartPre= command is (or tries to be) the install
    check, whatever its form or prefix, so that a second one or one in a
    wrong form is seen."""
    return "verify-install" in command or "installcheck" in command


#: The install check's options, each given once but --instance-file.
_INSTALL_CHECK_OPTIONS = ("--install", "--record", "--install-record-sha256", "--work-root",
                          "--git", "--instance-file")
#: A script in the Nix store: a path nobody can change in place.
_STORE_SCRIPT = re.compile(r"/nix/store/[0-9a-z]{32}-[0-9A-Za-z+._-]+(?:/[0-9A-Za-z+._-]+)*"
                           r"/installcheck\.py")


def _install_check_options(words: list[str]) -> dict[str, list[str]] | None:
    """The install check's options (``--name value`` or ``--name=value``),
    or ``None`` when a word is not one of them, a value is missing, or an
    option other than ``--instance-file`` is given twice."""
    options: dict[str, list[str]] = {}
    index = 0
    while index < len(words):
        name, equals, value = words[index].partition("=")
        if name not in _INSTALL_CHECK_OPTIONS:
            return None
        if not equals:
            index += 1
            if index >= len(words):
                return None
            value = words[index]
        if name in options and name != "--instance-file":
            return None
        options.setdefault(name, []).append(value)
        index += 1
    return options


def _argv_runs_install_check(words: list[str]) -> bool:
    """Whether a command's argv runs the install check as it must: by a
    Python pinned by its store path, isolated (``-I``: no user site, no
    working directory, no environment's PYTHON*) and without the site
    module (``-S``: a nixpkgs Python's sitecustomize reads NIX_PYTHONPATH,
    which ``-I`` keeps, and runs the .pth files it names), on a copy of
    ``installcheck.py`` in the Nix store (a path nobody can change in
    place), with the record's sha256, the install and only known options."""
    if len(words) < 5 or _PINNED_PYTHON.fullmatch(words[0]) is None \
            or words[1:3] != ["-I", "-S"]:
        return False
    if _STORE_SCRIPT.fullmatch(words[3]) is None or ".." in words[3].split("/") \
            or words[4] != "verify-install":
        return False
    options = _install_check_options(words[5:])
    if options is None or "--install" not in options:
        return False
    digest = options.get("--install-record-sha256", [""])[0]
    return re.fullmatch(r"[0-9a-f]{64}", digest) is not None


#: The queue unit's commands other than ExecStart=, as systemd's bus names
#: them: with the switch on, each must be in the pinned form.
_OTHER_COMMANDS = ("ExecConditionEx", "ExecStartPreEx", "ExecStartPostEx", "ExecReloadEx",
                   "ExecStopEx", "ExecStopPostEx")


def _pinned_queue_command(entry: tuple[str, list[str], set[str]]) -> bool:
    """Whether a command of the queue's unit loads only what the install
    pins: a Python named by its store path, run as itself (systemd's ``@``
    would let argv[0] differ from the program), with no prefix, as
    ``-s -P -m landing_queue.cli``. ``-s`` keeps the user site and ``-P``
    the working directory off the import path, so nothing the queue's user
    wrote is imported."""
    path, argv, flags = entry
    return (not flags and _PINNED_PYTHON.fullmatch(path) is not None and argv[:1] == [path]
            and argv[1:5] == ["-s", "-P", "-m", "landing_queue.cli"])


#: The only keys the install-check unit's files may set, by section.
#: A key the bus check does not read could still skip the check without
#: failing the queue's Requires= (Condition*=, ExecCondition=), make a
#: refusal count as success (SuccessExitStatus=) or change what it sees
#: (file-system namespace settings), so every other key refuses.
_CHECK_UNIT_KEYS = {"Unit": frozenset({"Description", "Documentation"}),
                    "Service": frozenset({"Type", "RemainAfterExit", "WorkingDirectory",
                                          "ExecStart"})}


#: What systemd strips around a line and a key (its WHITESPACE, but CR and
#: the newline, which a unit cannot hold here): never Python's wider set,
#: which also strips U+0085, U+2028 and others systemd keeps.
_UNIT_SPACE = " \t"


def _unit_lines(text: str) -> list[str]:
    """A unit file's settings and section headers as systemd reads them
    (systemd.syntax(7)), each stripped, comments and blank lines dropped.

    A comment line (``#`` or ``;`` first, after leading space) is dropped
    before continuations are joined, so a backslash ending a comment
    continues nothing, and a comment inside a continued line is skipped. A
    line ending in an odd number of backslashes continues on the next, the
    last backslash read as a space; an even number is literal. Joining
    first would let ``# note \\`` hide the setting on the next line,
    which systemd still applies."""
    lines: list[str] = []
    pending: str | None = None
    # Newlines only: str.splitlines also splits at U+2028, U+0085 and
    # others, which systemd never does.
    for raw in text.split("\n"):
        stripped = raw.strip(_UNIT_SPACE)
        if stripped.startswith(("#", ";")):
            continue
        if pending is None and not stripped:
            continue
        trailing = len(raw) - len(raw.rstrip("\\"))
        if trailing % 2 == 1:
            pending = (pending or "") + raw[:-1] + " "
            continue
        whole = ((pending or "") + raw).strip(_UNIT_SPACE)
        pending = None
        if whole:
            lines.append(whole)
    if pending is not None and pending.strip(_UNIT_SPACE):
        lines.append(pending.strip(_UNIT_SPACE))
    return lines


def _check_unit_key_problem(text: str) -> str | None:
    """What in a unit file's text the install-check unit may not have, or
    ``None``: a section other than [Unit] and [Service], a key outside
    :data:`_CHECK_UNIT_KEYS`, or a line that is neither (systemd.syntax(7):
    ``#`` and ``;`` start comments, a trailing backslash continues a line)."""
    section = None
    for line in _unit_lines(text):
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            if section not in _CHECK_UNIT_KEYS:
                return f"has a [{section}] section"
            continue
        key, equals, _ = line.partition("=")
        key = key.strip(_UNIT_SPACE)
        if not equals or not key:
            return f"has a line that is not a setting: {line[:60]!r}"
        if section is None:
            return f"sets {key}= outside any section"
        if key not in _CHECK_UNIT_KEYS[section]:
            return f"sets {section}.{key}=, which the check unit may not set"
    return None


def _busctl_value(shown: str, signature: str) -> list:
    """The value of a ``busctl --json=short get-property`` answer, which must
    have D-Bus type ``signature``.

    Raises:
        ConfigError: the answer is not that.
    """
    try:
        answer = json.loads(shown)
    except ValueError as error:
        raise ConfigError(f"systemd's answer cannot be read: {error}") from error
    if not isinstance(answer, dict) or answer.get("type") != signature \
            or not isinstance(answer.get("data"), list):
        raise ConfigError(f"systemd's answer is not of type {signature}")
    return answer["data"]


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(word, str) for word in value)


def _exec_entries(shown: str) -> list[tuple[str, list[str], set[str]]]:
    """The ExecStartPreEx property as systemd's bus gives it (type
    ``a(sasasttttuii)``) as ``(path, argv, flags)``: the program systemd
    executes, the argv it passes (whose first word a ``@`` prefix makes
    anything), and the prefix flags (``privileged`` for ``+``,
    ``ignore-failure`` for ``-``), every unit file and drop-in applied.
    Structured, so no argument text can pose as another entry.

    Raises:
        ConfigError: an entry is not of that shape.
    """
    entries = []
    for item in _busctl_value(shown, "a(sasasttttuii)"):
        if not (isinstance(item, list) and len(item) == 10 and isinstance(item[0], str)
                and _strings(item[1]) and _strings(item[2])):
            raise ConfigError("systemd's command property has an entry of another shape")
        entries.append((item[0], list(item[1]), set(item[2])))
    return entries


def _unit_from_cgroup(cgroup: str) -> str:
    """The system service unit a process runs in, from its
    ``/proc/<pid>/cgroup`` (the unified hierarchy's line, ``0::/...``).

    Raises:
        ConfigError: it runs in no service, or under a user manager, where
            ``+`` gives no root and the drop-ins are the user's own.
    """
    lines = [line for line in cgroup.strip().split("\n") if line.startswith("0::")]
    parts = lines[-1][3:].split("/") if lines else []
    units = [part for part in parts if part.endswith(".service")]
    if not units:
        raise ConfigError("the gate-user switch is on, but this queue runs in no service unit")
    if any(part.startswith("user@") for part in parts):
        raise ConfigError(f"the gate-user switch is on, but this queue runs in {units[-1]} "
                          "under a user manager; it must be a system unit")
    return units[-1]


def _own_unit() -> str:
    """The system service unit this process runs in (:func:`_unit_from_cgroup`).

    Raises:
        ConfigError: it cannot be told, or it is not a system unit.
    """
    try:
        cgroup = Path("/proc/self/cgroup").read_text()
    except OSError as error:
        raise ConfigError(f"cannot tell this queue's unit: {error}") from error
    return _unit_from_cgroup(cgroup)


def _unit_object_path(unit: str) -> str:
    """systemd's D-Bus object path for ``unit``: every byte but an ASCII
    letter or digit (and a leading digit) written ``_xx`` in hex, as
    sd_bus_path_encode does."""
    label = "".join(
        char if (char.isascii() and char.isalnum() and not (index == 0 and char.isdigit()))
        else "".join(f"_{byte:02x}" for byte in char.encode())
        for index, char in enumerate(unit))
    return "/org/freedesktop/systemd1/unit/" + (label or "_")


def _environment_file_paths(shown: str) -> list[Path]:
    """The paths in the EnvironmentFiles property as systemd's bus gives it
    (type ``a(sb)``: the path, and whether a missing file is ignored).

    Raises:
        ConfigError: an entry is not of that shape.
    """
    paths = []
    for item in _busctl_value(shown, "a(sb)"):
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str)):
            raise ConfigError("systemd's EnvironmentFiles has an entry of another shape")
        paths.append(Path(item[0]))
    return paths


def _busctl() -> str:
    """busctl, by the first of :data:`BUSCTL_PATHS` that exists.

    Raises:
        ConfigError: none does.
    """
    for path in BUSCTL_PATHS:
        if os.path.isfile(path):
            return path
    raise ConfigError(f"cannot find busctl at any of {', '.join(BUSCTL_PATHS)}")


def busctl_argv(unit: str, prop: str, interface: str = "org.freedesktop.systemd1.Service",
                busctl: str | None = None) -> list[str]:
    """The busctl command that reads ``prop`` of ``unit`` from systemd on the
    system bus, as JSON."""
    return [busctl or _busctl(), "--system", "--json=short", "get-property",
            "org.freedesktop.systemd1", _unit_object_path(unit), interface, prop]


SERVICE = "org.freedesktop.systemd1.Service"
UNIT = "org.freedesktop.systemd1.Unit"


def _busctl_get(unit: str, interface: str, prop: str) -> str:
    """``busctl --system --json=short get-property`` of a property of
    ``unit`` (a system unit), on ``interface``.

    Raises:
        ConfigError: systemd cannot say.
    """
    argv = busctl_argv(unit, prop, interface)
    try:
        # Its own environment: nothing of the unit's (an instance file could
        # name another bus) reaches it; the system bus is its default.
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30,
                              stdin=subprocess.DEVNULL, env={"LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as error:
        raise ConfigError(f"cannot ask systemd about {unit}: {error}") from error
    if done.returncode != 0:
        raise ConfigError(f"cannot ask systemd about {unit}: {done.stderr.strip()}")
    return done.stdout


#: The value :func:`_run_flags` gives a flag the command holds more than once.
_DOUBLED = object()


def _run_flags(command: str, flags: tuple[str, ...]) -> dict[str, str] | None:
    """The values ``flags`` have on a unit's ``ExecStart`` command when it
    is the queue's ``run`` (``... -m landing_queue.cli run ...`` or
    ``.../landing-queue run ...``), as ``--flag value`` or ``--flag=value``
    (:data:`_DOUBLED` for one given more than once); ``None`` when it is
    not the queue's ``run``."""
    try:
        words = shlex.split(command.lstrip("-@:+!"))
    except ValueError:
        return None
    start = None
    for index, word in enumerate(words[:-1]):
        if (word == "landing_queue.cli" or os.path.basename(word) == "landing-queue") \
                and words[index + 1] == "run":
            start = index + 2
            break
    if start is None:
        return None
    values: dict[str, str] = {}
    rest = words[start:]
    for index, word in enumerate(rest):
        name, equals, value = word.partition("=")
        if name in flags:
            if name in values:
                values[name] = _DOUBLED     # type: ignore[assignment]
                continue
            if equals:
                values[name] = value
            elif index + 1 < len(rest):
                values[name] = rest[index + 1]
    return values


class ConfigError(Exception):
    """The instance configuration is missing a value, or holds a bad one."""


@dataclass(frozen=True)
class InstanceConfig:
    """One instance's configuration, from its instance file.

    Attributes:
        repo: The repository's name in the record store (``LANDING_REPO``).
        checkout: The gate checkout (``LANDING_CHECKOUT``), the target.
        store: The record store's clone (``LANDING_STORE``).
        instance: This instance's name (``LANDING_INSTANCE``): stable across
            restarts, different for the primary and the standby.
        state_dir: The state file, gate logs, work directories, the hold
            keeper's own repository (``hold.git``) and the candidate checks'
            (``checks``) (``LANDING_STATE_DIR``).
        role: ``primary`` (the default) or ``standby`` (``LANDING_ROLE``).
        landing_branch: The branch whose tip holds the plug-in
            (``LANDING_BRANCH``, ``agents`` by default); the plug-in's own
            ``landing_branch`` must agree.
        remote: The gate checkout's remote (``LANDING_REMOTE``).
        store_branch: The store's branch (``LANDING_STORE_BRANCH``), or its
            clone's default.
        workspace_root: Where sibling pins are relative to.
        alert_to: Where alerts go (``LANDING_ALERT_TO``), or nowhere.
        metrics_file: The node_exporter textfile, or none.
        interval: Seconds between rounds (``LANDING_INTERVAL``, 60).
        lease_ttl: The lease's time to live (``LANDING_LEASE_TTL``, 1800,
            at least :data:`MIN_LEASE_TTL`); renewed every third of it, at
            most every 10 minutes.
        max_staleness: R3's limit (``LANDING_MAX_STALENESS_HOURS``, 24).
        unit_file: The installed unit, for Q7's check (``LANDING_UNIT_FILE``).
        pinned_git_config: The pinned global git configuration, and
        pinned_git_config_sha256: its recorded digest. Both come only from
            the unit's argv (``run --pinned-git-config``), never from the
            environment, which a hand-started session could have set.
        managed_hooks: The managed-hooks manifest (``run --managed-hooks``):
            with it, each repository's hooks directory must hold exactly
            its managed set before every ref move; without it that check is
            off, and the queue says so at start and in its status.
        gate_runner: The root runner's launcher, the one command the sudo
            rule lets the queue's user run as root, and
        gate_exchange: the runner's exchange directory, where root writes
            its verdicts. Both from the unit's argv only (``run
            --gate-runner``, ``--gate-exchange``), like the pins; the switch
            on needs them.
        gate_user: The gate user's name (``run --gate-user``), from the
            unit's argv only. The checks that a ``file://`` remote or
            submodule URL is out of the gate user's reach judge by its uid
            and groups; without it they judge the queue's own. It needs the
            switch on (the pin flags) and the hooks check on.
        keys: The queue's registered-key store for the certificate fast path
            (``LANDING_KEYS``; ``registered-keys.toml`` in the state
            directory). It must lie outside the gate checkout and the
            workspace root, where a candidate could write it.
    """

    repo: str
    checkout: Path
    store: Path
    instance: str
    state_dir: Path
    role: str = "primary"
    landing_branch: str = "agents"
    remote: str = "origin"
    store_branch: str | None = None
    workspace_root: Path | None = None
    alert_to: str | None = None
    metrics_file: Path | None = None
    interval: int = 60
    lease_ttl: int = 1800
    max_staleness: timedelta = timedelta(hours=24)
    unit_file: Path | None = None
    keys: Path | None = None
    managed_hooks: Path | None = None
    pinned_git_config: Path | None = None
    pinned_git_config_sha256: str | None = None
    signing_key_sha256: str | None = None
    #: The pinned digest of the queue push's chain copy (the switch on).
    managed_hook_sha256: str | None = None
    #: The chain copy's files, the one holding the build line, and its
    #: variable (run --chain-files, --chain-build-file,
    #: --chain-build-variable): the root-pinned unit's, with no default.
    chain_files: str | None = None
    chain_build_file: str | None = None
    chain_build_variable: str | None = None
    gate_runner: Path | None = None
    gate_exchange: Path | None = None
    #: The gate user's name (run --gate-user): the identity the file://
    #: reach checks judge against. Off (None) by default.
    gate_user: str | None = None
    #: The root runner's configuration file and its pinned sha256 (run
    #: --gate-run-config, --gate-run-config-sha256): --gate-user must name
    #: the account that file makes every gate service run as.
    gate_run_config: Path | None = None
    gate_run_config_sha256: str | None = None
    #: The root unit that checks the install (switch on), run's
    #: --install-check-unit.
    install_check_unit: str | None = None

    @property
    def keys_path(self) -> Path:
        return self.keys or self.state_dir / "registered-keys.toml"

    @property
    def renew_every(self) -> int:
        return min(MAX_RENEW_INTERVAL, self.lease_ttl // 3)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "InstanceConfig":
        """Read the configuration from ``LANDING_*`` variables.

        Raises:
            ConfigError: naming the variable at fault.
        """
        # Security flags come only from the unit's argv. One set in the
        # instance file or the environment refuses, so a stale instance
        # file can never silently disagree with the unit.
        for name in _ARGV_ONLY:
            if env.get(name):
                raise ConfigError(f"{name} is set, but it is given only on the unit's run "
                                  "command line, never in the instance file or environment")

        def required(name: str) -> str:
            value = env.get(name, "").strip()
            if not value:
                raise ConfigError(f"{name} is required")
            return value

        def optional(name: str) -> str | None:
            value = env.get(name, "").strip()
            return value or None

        def number(name: str, default: int, minimum: int) -> int:
            value = optional(name)
            if value is None:
                return default
            try:
                parsed = int(value)
            except ValueError:
                raise ConfigError(f"{name} must be a whole number, not {value!r}") from None
            if parsed < minimum:
                raise ConfigError(f"{name} must be at least {minimum}, not {parsed}")
            return parsed

        def path(name: str) -> Path | None:
            value = optional(name)
            return Path(os.path.expanduser(value)) if value else None

        repo = required("LANDING_REPO")
        if not is_repo_name(repo):
            raise ConfigError(f"LANDING_REPO {repo!r} is not a repository name")
        for name in ("LANDING_BRANCH", "LANDING_STORE_BRANCH"):
            value = optional(name)
            if value is not None and not is_branch_name(value):
                raise ConfigError(f"{name} {value!r} is not a branch name")
        remote = optional("LANDING_REMOTE") or "origin"
        if remote.startswith("-"):
            raise ConfigError(f"LANDING_REMOTE {remote!r} is not a remote name")
        instance = required("LANDING_INSTANCE")
        if not _INSTANCE.fullmatch(instance):
            raise ConfigError(f"LANDING_INSTANCE {instance!r} must be letters, digits and "
                              "@ : . _ -, starting with a letter or digit")
        alert_to = optional("LANDING_ALERT_TO")
        if alert_to is not None and (alert_to.startswith("-")
                                     or escape_unsafe(alert_to) != alert_to):
            raise ConfigError(f"LANDING_ALERT_TO {alert_to!r} is not an address")
        role = optional("LANDING_ROLE") or "primary"
        if role not in ROLES:
            raise ConfigError(f"LANDING_ROLE must be one of {', '.join(ROLES)}, not {role!r}")
        return cls(
            repo=repo,
            checkout=Path(os.path.expanduser(required("LANDING_CHECKOUT"))),
            store=Path(os.path.expanduser(required("LANDING_STORE"))),
            instance=instance,
            state_dir=Path(os.path.expanduser(required("LANDING_STATE_DIR"))),
            role=role,
            landing_branch=optional("LANDING_BRANCH") or "agents",
            remote=remote,
            store_branch=optional("LANDING_STORE_BRANCH"),
            workspace_root=path("LANDING_WORKSPACE_ROOT"),
            alert_to=alert_to,
            metrics_file=path("LANDING_METRICS_FILE"),
            interval=number("LANDING_INTERVAL", 60, 1),
            lease_ttl=number("LANDING_LEASE_TTL", 1800, MIN_LEASE_TTL),
            max_staleness=timedelta(hours=number("LANDING_MAX_STALENESS_HOURS", 24, 1)),
            unit_file=path("LANDING_UNIT_FILE"),
            keys=_outside("LANDING_KEYS", path("LANDING_KEYS"),
                          Path(os.path.expanduser(required("LANDING_CHECKOUT"))),
                          path("LANDING_WORKSPACE_ROOT")),
        )


#: Where ``landing-queue fast-release`` leaves its requests, in the state
#: directory.
RELEASES = "fast-release"

#: How long a sampled fast-path landing may wait for its audit before the
#: queue alerts that it is never idle enough to audit.
AUDIT_STARVED = 24 * 3600


def _plugin_commands(plugin: Plugin) -> list[tuple[str, ...]]:
    """Every command the plug-in names, for the files a fast-path candidate
    may not change (:func:`fastpath.plugin_paths`)."""
    gate = plugin.gate
    commands = [gate.step, gate.wrap, gate.verify, plugin.derived.regenerate,
                plugin.sibling_pins, plugin.notify.command if plugin.notify else None,
                *(rule.command for rule in plugin.repairs),
                *(check.command for check in plugin.candidate_checks)]
    return [tuple(command) for command in commands if command]


def _outside(name: str, value: Path | None, *roots: Path | None) -> Path | None:
    """``value``, refused when it lies inside one of ``roots``.

    Raises:
        ConfigError: it does.
    """
    if value is None:
        return None
    resolved = value.resolve()
    for root in roots:
        if root is not None and resolved.is_relative_to(root.resolve()):
            raise ConfigError(f"{name} {value} lies inside {root}, where a candidate could "
                              "write it")
    return value


@dataclass
class RoundReport:
    """What one round did.

    Attributes:
        leased: Whether this instance held the lease and worked.
        landed: The snapshots that landed, as ``(branch, snapshot)``.
        bounced: The snapshots bounced, as ``(branch, snapshot, reason)``.
        alerts: The alert lines the round raised.
    """

    leased: bool = False
    landed: list[tuple[str, str]] = field(default_factory=list)
    bounced: list[tuple[str, str, str]] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)


def sd_notify(message: str, environ: Mapping[str, str] | None = None) -> bool:
    """Send ``message`` (``READY=1``, ``WATCHDOG=1``, ...) to systemd's
    notification socket, as sd_notify(3) does; ``False`` when not run under
    systemd or the send fails. An abstract socket's name starts with ``@``."""
    environ = os.environ if environ is None else environ
    address = environ.get("NOTIFY_SOCKET", "")
    if not address:
        return False
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(address)
            sock.sendall(message.encode("utf-8"))
    except OSError:
        return False
    return True


def judge_postponed(
    state: QueueState, postponed: Sequence[Postponed], now: int,
    handled: Iterable[tuple[str, str]] = (),
) -> tuple[list[tuple[Postponed, str]], list[str]]:
    """Bound how long a snapshot stays postponed (B4's note).

    Each postponed snapshot is remembered with when it was first postponed;
    one postponed for :data:`POSTPONE_LIMIT` seconds is bounced, as
    ``submodule-unreadable`` (a submodule remote that cannot be read) or
    ``gate-error`` (a git failure on it). A ``queue-config`` postponement is
    the queue's configuration at fault, so it alerts instead. A
    ``check-error`` one (a candidate check that gave no answer, Q14) is the
    queue's error too: it alerts at once, once per check rather than per
    candidate, never bounces, and its time is not counted. It is kept in
    ``state.check_errors`` until the snapshot is judged otherwise (it is
    in ``handled``: landed, left out, bounced, merged) or no longer
    requested, so a round that does not reach it keeps its alert. A snapshot
    keeps its first postponement while it is still requested (in
    ``state.arrivals``), even in a round that did not reach it (it was
    left for a later batch); one no longer requested is forgotten.

    Returns:
        The snapshots to bounce, each with its reason, and alert lines.
    """
    current = {(item.branch, item.snapshot): item for item in postponed}
    for key in [key for key in state.postponed_since
                if key not in current and key not in state.arrivals]:
        del state.postponed_since[key]
    bounce: list[tuple[Postponed, str]] = []
    alerts: list[str] = []
    handled = set(handled)
    for key in list(state.check_errors):
        item = current.get(key)
        if (item is not None and item.kind != "check-error") or key in handled or (
                item is None and key not in state.arrivals):
            del state.check_errors[key]
    for key, item in current.items():
        if item.kind == "check-error":
            # The queue's error, so its time is never counted against the
            # snapshot.
            state.postponed_since.pop(key, None)
            state.check_errors[key] = item.detail
    # One alert per broken check, not per candidate, worded the same each
    # round (no output, no times), so it is sent once until it clears.
    for detail in sorted(set(state.check_errors.values())):
        alerts.append(f"candidates wait on a candidate check that gives no answer: {detail}")
    for key, item in current.items():
        if item.kind == "check-error":
            continue
        since = state.postponed_since.setdefault(key, now)
        if now - since < POSTPONE_LIMIT:
            continue
        if item.kind == "queue-config":
            # Worded the same each round, so it is one alert until it clears.
            alerts.append(f"{item.branch} at {item.snapshot[:12]} has been postponed for an "
                          f"hour by the queue's own configuration: {item.detail}")
            continue
        bounce.append((item, "gate-error" if item.kind == "git-failure"
                       else "submodule-unreadable"))
        del state.postponed_since[key]
    return bounce, alerts


def _merges(checkout: Path, base: str, tip: str) -> list[tuple[str, str]]:
    """The candidates a batch tip merged onto ``base``, as ``(branch,
    snapshot)``, from its merge commits (second parent and subject).

    Raises:
        gitcmd.GitError: git failed.
    """
    done = gitcmd.run(checkout, "log", "--first-parent", "--format=%P%x00%B%x01",
                      f"{base}..{tip}", timeout=60)
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot read the merges of {tip[:12]}: {gitcmd.text(done.stderr)}")
    found = []
    for record in gitcmd.text(done.stdout).split("\x01"):
        parents, _, message = record.strip().partition("\0")
        ids = parents.split()
        if len(ids) != 2:
            continue
        subject = message.splitlines()[0] if message else ""
        branch = subject[len("Merge branch '"):].split("' into ", 1)[0] \
            if subject.startswith("Merge branch '") else ""
        if branch:
            found.append((branch, ids[1]))
    return list(reversed(found))


def _contains(checkout: Path, descendant: str, ancestor: str) -> bool:
    done = gitcmd.run(checkout, "merge-base", "--is-ancestor", ancestor, descendant, timeout=60)
    return done.returncode == 0


def gate_user_identity(name: str) -> tuple[int, int, tuple[int, ...]]:
    """The uid, primary gid and group ids of the user ``name``: its passwd
    entry's uid and gid, and its primary group with every group that lists
    it (``getgrouplist(3)``).

    Raises:
        KeyError: there is no such user.
    """
    entry = pwd.getpwnam(name)
    return entry.pw_uid, entry.pw_gid, tuple(os.getgrouplist(name, entry.pw_gid))


def group_id(name: str) -> int:
    """The gid of the group ``name``.

    Raises:
        KeyError: there is no such group.
    """
    return grp.getgrnam(name).gr_gid


class Queue:
    """One instance's loop. See the module notes.

    Args:
        config: The instance configuration.
        clock: The time, in Unix seconds (passed in for tests).
        log: Receives one line per event.
        poll: How often a gate is polled, in seconds.
        environ: The environment (for the systemd socket).
    """

    def __init__(self, config: InstanceConfig, clock: Callable[[], float] = time.time,
                 log: Callable[[str], None] = print, poll: float = 0.5,
                 environ: Mapping[str, str] | None = None,
                 gate_identity: tuple[int, tuple[int, ...]] | None = None) -> None:
        self.config = config
        # Who must not be able to write the gate remote's file:// path
        # (J18-P4): the gate user (uid, group ids); by default this process.
        self.gate_identity = gate_identity or (os.geteuid(), tuple(os.getgroups()))
        # How --gate-user's name becomes (uid, primary gid, group ids), and
        # a group's name its gid; tests replace both.
        self.user_lookup: Callable[[str], tuple[int, int, tuple[int, ...]]] = gate_user_identity
        self.group_lookup: Callable[[str], int] = group_id
        # Who may own a trusted file (root), and the members of a group by
        # id; tests replace both, since they cannot make root-owned files.
        self.trusted_owners: tuple[int, ...] = (0,)
        self.trusted_group: int = 0
        # Whether a start with the switch on may go ahead: not until the
        # queue makes the landing push itself. Tests of the switch's parts
        # set it, since they exercise those parts before that lands.
        self.switch_on_supported = False
        # Whether this process loads the user site (no python -s or -I).
        self.user_site_enabled = bool(site.ENABLE_USER_SITE)
        # Whether this process runs with python -P (no working directory or
        # script directory first on sys.path).
        self.safe_path = bool(sys.flags.safe_path)
        # A property of a unit as systemd's bus gives it (busctl --json):
        # (unit, interface, property) -> answer; tests give it.
        self.systemd_get: Callable[[str, str, str], str] = _busctl_get
        # The system unit this queue runs in; tests give it.
        self.own_unit: Callable[[], str] = _own_unit
        # The install check root runs: compared, byte for byte, with the
        # store copy the root unit runs.
        self.install_check_source = Path(__file__).with_name("installcheck.py")
        # Reads the store copy the root unit runs; tests give it.
        self.read_install_check: Callable[[Path], bytes] = Path.read_bytes
        # The access probe through the root runner (switch on); tests give
        # it. None: the real one, through sudo.
        self.gate_probe: Callable[[], tuple[gatecall.Verdict, str]] | None = None
        # The instance files the installed unit loads (switch on), as
        # systemd reports them; the probe names them among the protected.
        self.instance_files: list[Path] = []
        # The canary through the root runner (switch on), likewise.
        self.gate_canary: Callable[[], tuple[gatecall.Verdict, str]] | None = None
        # The installed program: the checkout this package runs from.
        self.install_dir = Path(__file__).resolve().parents[2]
        self.pinned_settings: dict[str, str] | None = None
        # The queue's signer: built at start only when the pin flags are
        # given (the switch on), never because a file is there.
        self.signer: Signer | None = None
        self._clock = clock
        self._log = log
        self._poll = poll
        self._environ = os.environ if environ is None else environ
        branch = config.store_branch
        if branch is None:
            found = gitcmd.try_git(config.store, "symbolic-ref", "--quiet", "--short",
                                   "refs/remotes/origin/HEAD")
            branch = found[len("origin/"):] if found and found.startswith("origin/") else "latest"
        self.manifest = None
        if config.managed_hooks is not None:
            try:
                self.manifest = hookset.parse_manifest(config.managed_hooks)
            except hookset.HookSetError as error:
                raise ConfigError(str(error)) from error
        self.store = RecordStore(config.store, branch=branch, managed_hooks=self.manifest)
        # The fetches into the gate checkout, bound to the manifest once, so
        # no call can leave it out.
        self._fetch_tips = functools.partial(fetch_tips, managed_hooks=self.manifest)
        self._fetch_commits = functools.partial(fetch_commits, managed_hooks=self.manifest)
        self.state_path = config.state_dir / "state.json"
        self.state = QueueState()
        self.identity = local_identity()
        self.lease: Lease | None = None
        self.plugin: Plugin | None = None
        self._read_plugin: Plugin | None = None
        # Where the plug-in in use was read: the gate step reads it there.
        self._plugin_revision: str | None = None
        self.runner: GateRunner | None = None
        # The queue push's hooks (the switch on): its own landing push runs
        # its hooks only through them, and refuses without them. Built at
        # the start from run's flags (_make_push_hooks); a test may give
        # its own.
        self.push_hooks: PushHooks | None = None
        # What the wrapper names: the system's sh (by that name, so bash
        # runs as sh) and env (resolved into the Nix store), and sudo.
        self.system_sh = Path("/run/current-system/sw/bin/sh")
        self.system_env = Path("/run/current-system/sw/bin/env")
        self.require_store_env = True
        self.sudo_path = gatecall.sudo_path
        # The gate step's PATH with the switch on, handed to the runner
        # (GateRunner.gate_path): the system profile unless a caller on
        # another host gives one of its own.
        self.gate_path: str = GATE_PATH
        self.keeper: HoldKeeper | None = None
        self.host = socket.gethostname()
        self._renewed_at = 0.0
        self._started = False
        self._stopped = False
        self._status: dict = {}
        self._status_key: object = None
        self._status_written = 0
        self._waiting: list[tuple[str, str, datetime]] = []
        self._released_seen: int | None = None

    # --- life cycle ---------------------------------------------------------

    def start(self) -> None:
        """Load the state, count the restart, tell systemd it is ready, and
        take the lease (settling any batch in flight)."""
        self._check_gate_user()
        self._check_remote()
        self._check_pinned_git_config()
        self._make_signer()
        self._check_user_site()
        self._check_install()
        self._check_flag_drift()
        self._probe_gate_access()
        self._make_push_hooks()
        self._refuse_switch_on_without_runner()
        self._status["hooks_check"] = (
            f"on: {self.config.managed_hooks}" if self.manifest is not None
            else hookset.off_message())
        if self.manifest is None:
            self._log(hookset.off_message())
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        now = int(self._clock())
        try:
            self.state = load_state(self.state_path)
            state_error = None
        except StateError as error:
            aside = self.state_path.with_name(f"{self.state_path.name}.bad-{now}")
            os.replace(self.state_path, aside)
            self.state = QueueState()
            state_error = f"{error}; it was moved to {aside}"
        self.state.restarts = [t for t in self.state.restarts if now - t < 3600] + [now]
        self._started = True
        self._save()
        # Ready before anything that reaches the network, so a slow forge
        # cannot make systemd kill the start; the watchdog covers the rest.
        sd_notify("READY=1", self._environ)
        self._read_plugin_at_start()
        self._seed_status()
        if state_error is not None:
            self._alert("state", f"the state file could not be read ({state_error}), and the "
                        "queue starts afresh: strikes and arrivals are lost")
        self._check_restarts(now)
        if self._hold_lease(now):
            self._settle_in_flight(now)
        self._save()

    def stop(self) -> None:
        """Release the hold and the lease, and save the state. Idempotent."""
        if self._stopped or not self._started:
            return
        self._stopped = True
        # A second signal while stopping must not cut the release short.
        try:
            previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        except ValueError:
            previous = None  # not the main thread
        try:
            now = self._clock()
            if self.keeper is not None:
                self.keeper.release(now)
            if self.lease is not None:
                try:
                    release(self.store, self.config.repo, self.lease, self.config.lease_ttl)
                except (LeaseError, StoreError) as error:
                    self._log(f"cannot release the lease: {error}")
                self.lease = None
            self._save()
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)

    def run_forever(self) -> None:
        """Run rounds until SIGTERM or SIGINT, then stop cleanly."""
        stopping = []

        def on_signal(signum, frame):
            stopping.append(signum)
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, on_signal)
        self.start()
        try:
            while not stopping:
                self.round()
                deadline = time.monotonic() + self.config.interval
                while time.monotonic() < deadline and not stopping:
                    sd_notify("WATCHDOG=1", self._environ)
                    time.sleep(min(5.0, max(0.0, deadline - time.monotonic())))
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    # --- one round ----------------------------------------------------------

    def round(self) -> RoundReport:
        """One round; never raises for the queue's own errors, which alert."""
        report = RoundReport()
        sd_notify("WATCHDOG=1", self._environ)
        now = int(self._clock())
        try:
            self._check_restarts(now)
            if self.push_hooks is not None and self.push_hooks.halt is not None:
                self._alert("push-hooks", f"the queue's pushes are stopped: "
                                          f"{self.push_hooks.halt}")
            if self._hold_lease(now):
                report.leased = True
                self._settle_in_flight(now)
                self._round(report, now)
        except Exception as error:  # noqa: BLE001 - never stuck: alert, and go on next round
            self._alert(f"failed:{type(error).__name__}",
                        f"the round failed ({type(error).__name__}): {error}")
            report.alerts.append(str(error))
        else:
            for key in [key for key in self.state.alerts if key.startswith("failed:")]:
                self._clear(key)
        finally:
            self._write_metrics(now)
            self._save()
        return report

    def tick(self) -> None:
        """Called before each merge phase, after each gate, on each poll of a
        gate and before the notices: ping the watchdog, renew the lease."""
        sd_notify("WATCHDOG=1", self._environ)
        now = self._clock()
        if self.lease is not None and now - self._renewed_at >= self.config.renew_every:
            try:
                self.lease = renew(self.store, self.config.repo, self.lease, int(now),
                                   self.config.lease_ttl)
                self._renewed_at = now
            except LeaseLost as error:
                # Another instance holds it now: stop renewing. The gate's own
                # compare-and-swap keeps the landing safe; the next round
                # takes the lease again or stands by.
                self._log(f"lost the lease: {error}")
                self.lease = None
            except (LeaseError, StoreError) as error:
                # Tried again a minute later, not on every poll of a gate.
                self._log(f"cannot renew the lease: {error}")
                self._renewed_at = now - self.config.renew_every + RENEW_RETRY

    def _hold_lease(self, now: int) -> bool:
        config = self.config
        try:
            if self.lease is not None:
                if config.role == "standby" and self._primary_waiting(now):
                    self._log("the primary is waiting: handing the lease back")
                    release(self.store, config.repo, self.lease, config.lease_ttl)
                    self.lease = None
                    return False
                if now - self._renewed_at >= config.renew_every:
                    self.lease = renew(self.store, config.repo, self.lease, now, config.lease_ttl)
                    self._renewed_at = now
                self._clear("lease")
                return True
            if config.role == "standby" and not self._may_take_over(now):
                return False
            self.lease = acquire(self.store, config.repo, config.instance, self.identity,
                                 now, config.lease_ttl)
            self._renewed_at = now
            self._released_seen = None
            if self.lease.reclaimed:
                self.state.count(f"lease_reclaims:{self.lease.reclaimed}")
                self._log(f"took over the lease ({self.lease.reclaimed})")
            self._clear("primary-stale")
            self._clear("lease")
            self._on_first_lease()
            return True
        except LeaseHeld as held:
            self._clear("lease")
            self._standing_by(held.lease, now)
            return False
        except LeaseLost as error:
            self._log(str(error))
            self.lease = None
            return False
        except (LeaseError, StoreError) as error:
            self._alert("lease", f"the lease cannot be read or written: {error}")
            return False

    def _may_take_over(self, now: int) -> bool:
        """For a standby: whether the lease may be taken now. A released
        lease is left to the primary for a whole ttl, since a primary that
        restarts takes it back at once; an expired one may be taken."""
        held = read_lease(self.store, self.config.repo, self.config.lease_ttl)
        if held is None or held.expires_at != 0:
            self._released_seen = None
            return True  # free, or live (refused by acquire), or expired
        if self._released_seen is None:
            self._released_seen = now
        return now - self._released_seen >= self.config.lease_ttl

    def _standing_by(self, other: Lease, now: int) -> None:
        """Not the holder: alert on a stale primary; a primary waiting for
        its lease back says so, for the standby to hand it back."""
        config = self.config
        heartbeat = other.renewed_at if other.renewed_at is not None else (
            other.expires_at - config.lease_ttl)
        if now - heartbeat > HEARTBEAT_LIMIT:
            self._alert("primary-stale",
                        f"{config.role} {config.instance} on {self.host}: the lease holder "
                        f"{other.holder}'s heartbeat is {(now - heartbeat) // 60} min old; it "
                        "is taken over once the lease expires")
        else:
            self._clear("primary-stale")
        if config.role == "primary":
            self._say_waiting(now)

    def _waiting_ref(self) -> str:
        return f"refs/landing/{self.config.repo}/waiting"

    def _say_waiting(self, now: int) -> None:
        data = f"instance = {toml_string(self.config.instance)}\nat = {now}\n".encode("utf-8")
        try:
            self.store.update_ref_file(self._waiting_ref(), "waiting.toml",
                                       lambda old, message: data,
                                       f"landing: {self.config.instance} waits for the lease")
        except StoreError as error:
            self._log(f"cannot say the primary is waiting: {error}")

    def _primary_waiting(self, now: int) -> bool:
        import tomllib
        try:
            found = self.store.read_ref_file(self._waiting_ref(), "waiting.toml")
        except StoreError:
            return False
        if found is None or found[0] is None:
            return False
        try:
            values = tomllib.loads(found[0].decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError):
            return False
        at = values.get("at")
        return (values.get("instance") != self.config.instance and isinstance(at, int)
                and now - at < 3 * self.config.interval + 60)

    def _on_first_lease(self) -> None:
        """Once this process holds the lease: clear what a killed run left,
        and take over the batches in flight the previous holder published
        (another instance, after a takeover or a hand-back)."""
        try:
            self.store.prune_private_refs()
        except StoreError as error:
            self._log(f"cannot prune the store's private refs: {error}")
        try:
            record = read_status(self.store, self.config.repo)
        except (StatusError, StoreError) as error:
            self._log(f"cannot read the status record: {error}")
            return
        known = {(b["tip"], b["base"]) for b in self.state.in_flight}
        for batch in (record or {}).get("in_flight") or []:
            if not (isinstance(batch, dict) and isinstance(batch.get("tip"), str)
                    and isinstance(batch.get("base"), str)):
                continue
            if (batch["tip"], batch["base"]) not in known:
                self.state.in_flight.append({"tip": batch["tip"], "base": batch["base"]})
                known.add((batch["tip"], batch["base"]))

    def _settle_in_flight(self, now: int) -> None:
        """Record the batches gated but not recorded, or abandon them.

        A batch stays in the state until this succeeds: a failure leaves it
        for the next round.
        """
        if not self.state.in_flight:
            return
        config = self.config
        try:
            landing_tip = fetch_landing_tip(config.checkout, config.remote, config.landing_branch)
            first_parent = gitcmd.run(config.checkout, "rev-list", "--first-parent",
                                      landing_tip, timeout=120)
            if first_parent.returncode != 0:
                raise gitcmd.GitError(gitcmd.text(first_parent.stderr))
            on_branch = set(gitcmd.text(first_parent.stdout).split())
            entries, _ = registry_entries(self.store, config.repo)
        except (LandingError, gitcmd.GitError, StoreError, RegistryError) as error:
            self._log(f"cannot settle the batches in flight yet: {error}")
            return
        sessions = {item.branch: item.session for item in entries}
        for batch in list(self.state.in_flight):
            tip, base = batch["tip"], batch["base"]
            if tip not in on_branch:
                self._log(f"the batch {tip[:12]} did not land; its candidates are collected "
                          "again")
                self.state.in_flight.remove(batch)
                continue
            try:
                landed = _merges(config.checkout, base, tip)
                # And what those merges carried: requested snapshots the tip
                # contains and its base does not.
                merged = {snapshot for _, snapshot in landed}
                for branch, snapshot in self.state.arrivals:
                    if snapshot not in merged and _contains(config.checkout, tip, snapshot) \
                            and not _contains(config.checkout, base, snapshot):
                        landed.append((branch, snapshot))
                        merged.add(snapshot)
            except gitcmd.GitError as error:
                self._log(f"cannot read the batch {tip[:12]}: {error}")
                return
            # Only what is not recorded yet: a candidate whose entry already
            # holds this landing was recorded, and told, before.
            by_branch = {item.branch: item for item in entries}
            pending = []
            for branch, snapshot in landed:
                item = by_branch.get(branch)
                if item is None:
                    self._log(f"{branch} at {snapshot[:12]} landed in {tip[:12]}, but is not "
                              "registered: nothing to record")
                elif item.last_landed is None or not _contains(
                        config.checkout, item.last_landed[0], snapshot):
                    # Not recorded yet. One the entry's landing already
                    # contains is recorded, or superseded by a newer landing
                    # that must not be overwritten (an external review).
                    pending.append((branch, snapshot))
            failed: set[tuple[str, str]] = set()
            fast = {}
            if tip == landing_tip:
                # The queue pushed the landing tip: the docs lane may land on it.
                self.state.queue_tip = tip
            if batch.get("fast_key_class"):
                # A fast-path landing the round did not get to record: its
                # record names its path, and its audit sample is kept.
                fast[(batch.get("fast_branch", ""), batch.get("fast_snapshot", ""))] = \
                    (batch.get("fast_lane") or "fast", batch["fast_key_class"])
                key_ids = [k for k in batch.get("fast_key_ids", "").split(",") if k]
                if batch.get("fast_sampled") == "1" and not any(
                        item.get("merge") == tip for item in self.state.fast_pending):
                    self.state.fast_pending.append({
                        "merge": tip, "branch": batch.get("fast_branch", ""),
                        "key_ids": key_ids, "at": now,
                        "lane": batch.get("fast_lane") or "fast"})
                unconfirmed = self.state.fast_unconfirmed
                if unconfirmed is None or self._holds(tip, unconfirmed["merge"]):
                    self.state.fast_unconfirmed = {"merge": tip,
                                                   "branch": batch.get("fast_branch", ""),
                                                   "key_ids": key_ids,
                                                   "lane": batch.get("fast_lane") or "fast"}
            elif self.state.fast_unconfirmed is not None \
                    and tip != self.state.fast_unconfirmed["merge"] \
                    and self._holds(tip, self.state.fast_unconfirmed["merge"]):
                # A gate passed on a tree holding the unchecked landing. Not
                # that landing itself: the status record's copy of it, which
                # a restart reads back, carries none of its facts.
                self._tip_confirmed()
            if pending:
                self._log(f"the batch {tip[:12]} landed; recording "
                          f"{', '.join(branch for branch, _ in pending)}")
                self._report(LandingResult(landed=pending, landed_tip=tip), [], sessions,
                             landing_tip, entries, now, RoundReport(), judge=False,
                             failed=failed, fast=fast)
            if not failed:
                self.state.in_flight.remove(batch)
            else:
                batch["tries"] = str(int(batch.get("tries", "0")) + 1)
                if int(batch["tries"]) >= SETTLE_TRIES:
                    self._alert(f"unrecorded:{tip}",
                                f"the landing of {', '.join(b for b, _ in sorted(failed))} in "
                                f"{tip[:12]} could not be recorded in {SETTLE_TRIES} tries; it "
                                "is dropped, and its registry entries need the operator")
                    self.state.in_flight.remove(batch)
            self._save()

    def _round(self, report: RoundReport, now: int) -> None:
        config = self.config
        self._phase("collecting", now)
        try:
            landing_tip = fetch_landing_tip(config.checkout, config.remote, config.landing_branch)
        except LandingError as error:
            self._alert("forge", f"cannot reach {config.remote} for {config.landing_branch}: "
                        f"{error}")
            self._check_stall(now)
            return
        self._clear("forge")
        plugin = self._load_plugin(landing_tip)
        if plugin is None:
            self._check_stall(now)
            return
        entries, bad = registry_entries(self.store, config.repo)
        self._events("entry:", [f"registry entry {path} cannot be read: {error}"
                                for path, error in bad])
        self._prune(entries)
        sessions = {item.branch: item.session for item in entries}
        now_dt = datetime.fromtimestamp(now, timezone.utc)
        tips = self._fetch_tips(config.checkout, [item.branch for item in entries],
                                config.remote)
        collected = collect(config.checkout, entries, tips, landing_tip, self.state.previous,
                            self.state.arrivals, now_dt, config.max_staleness)
        if collected.missing:
            self._fetch_commits(config.checkout, list(collected.missing.values()),
                                config.remote)
            collected = collect(config.checkout, entries, tips, landing_tip,
                                self.state.previous, self.state.arrivals, now_dt,
                                config.max_staleness)
            self._unserved(collected.missing, entries, sessions, plugin)
        self.state.arrivals = dict(collected.arrivals)
        by_branch = {item.branch: item for item in entries}
        for branch, snapshot in collected.already_landed.items():
            self._handled(by_branch, branch, snapshot)

        self._enrol(entries, now_dt)
        self._apply_releases(now)

        before = {id(batch) for batch in self.state.in_flight}
        result = LandingResult()
        fast_landed: FastLanding | None = None
        candidates = list(collected.candidates)
        # In the queue's own repository, at the plug-in's own revision: its
        # commands are the landing tip's, never a candidate's (checks.py).
        checks = CandidateChecks(config.checkout, config.state_dir / "checks",
                                 self._plugin_revision or landing_tip,
                                 plugin.candidate_checks, tick=self.tick)
        runner = self._runner(plugin) if candidates or self.state.fast_pending else None
        if candidates and runner is not None and plugin.gate.verify is not None:
            fast_landed = self._fast_path(runner, plugin, candidates, sessions, checks)
            if fast_landed is not None:
                candidates = [c for c in candidates
                              if (c.branch, c.snapshot) != (fast_landed.branch,
                                                            fast_landed.snapshot)]
        docs_landed: FastLanding | None = None
        if candidates and runner is not None and plugin.docs_lane_on:
            docs_landed = self._docs_lane(runner, plugin, candidates, sessions, checks)
            if docs_landed is not None:
                candidates = [c for c in candidates
                              if (c.branch, c.snapshot) != (docs_landed.branch,
                                                            docs_landed.snapshot)]
        if not candidates and runner is not None and fast_landed is None \
                and docs_landed is None:
            self._audit(runner, plugin, now_dt)
        for item in self.state.fast_pending:
            if not item.get("at"):
                item["at"] = now  # saved before samples kept their time
        oldest = min((int(item["at"]) for item in self.state.fast_pending), default=now)
        self._events("audit-starved:", [
            f"a fast-path landing has waited {(now - oldest) // 3600} hours for its audit, "
            "which runs only in idle rounds"] if now - oldest >= AUDIT_STARVED else [])
        candidates = self._not_waiting(candidates, landing_tip if fast_landed is None
                                       else fast_landed.merge)
        if candidates:
            if runner is not None:
                result = land(
                    config.checkout, self._gate(runner), candidates, sessions,
                    config.landing_branch, plugin.batch_max, config.state_dir / "cache",
                    self.state.strikes, remote=config.remote,
                    submodule_hosts=plugin.submodule_hosts, diagnostics=plugin.diagnostics,
                    gate_identity=self.gate_identity, signer=self.signer,
                    merge_budget=MERGE_BUDGET, tick=self.tick, derived=plugin.derived,
                    regenerate_base=self._counted(runner, runner.regenerate),
                    repairs=plugin.repairs, repair=self._counted(runner, runner.repair),
                    repairs_tried=self.state.repairs_tried, checks=checks,
                    red_base=self._red_base(runner),
                )
                if result.landed_tip is not None:
                    # A gate passed on the landing tip and everything under it.
                    self._tip_confirmed()
                    self.state.queue_tip = result.landed_tip
                elif self.state.fast_bad_tip is not None:
                    bad_tip = self.state.fast_bad_tip["tip"]
                    known = set(self.state.fast_waiting)
                    self.state.fast_waiting += [
                        (branch, snapshot) for branch, snapshot, tip in result.waiting
                        if tip == bad_tip and (branch, snapshot) not in known]
                for _, kind in result.repairs:
                    self.state.count(f"repairs:{kind}")
        fast: dict[tuple[str, str], tuple[str, str]] = {}
        # The fast path's landing, then the docs lane's, came before the
        # batch's, in that order.
        for landed in (docs_landed, fast_landed):
            if landed is not None:
                key = (landed.branch, landed.snapshot)
                fast[key] = (landed.lane, landed.key_class)
                result.landed.insert(0, key)
        if result.landed_tip is None:
            last = docs_landed or fast_landed
            if last is not None:
                result.landed_tip = last.merge
        failed: set[tuple[str, str]] = set()
        self._report(result, collected.ineligible, sessions, landing_tip, entries, now, report,
                     failed=failed, fast=fast)
        if not failed:
            # Every landing of this round is recorded: its own batches are no
            # longer in flight. Batches the settle left (it could not settle
            # them yet) stay for the next settle.
            self.state.in_flight[:] = [batch for batch in self.state.in_flight
                                       if id(batch) in before]

    def _report(self, result: LandingResult, ineligible, sessions: Mapping[str, str],
                landing_tip: str, entries: Sequence[BranchEntry], now: int,
                report: RoundReport, judge: bool = True,
                failed: set[tuple[str, str]] | None = None,
                fast: Mapping[tuple[str, str], tuple[str, str]] | None = None) -> None:
        config, plugin = self.config, self.plugin
        self._phase("reporting", now)
        self.tick()
        now_dt = datetime.fromtimestamp(now, timezone.utc)
        handled = {*result.landed, *((i.branch, i.snapshot) for i in result.left_out),
                   *((i.branch, i.snapshot) for i in result.deferred),
                   *((b.candidate.branch, b.candidate.snapshot) for b in result.bounces),
                   *((c.branch, c.snapshot) for c in result.already_landed),
                   *((m.branch, m.snapshot) for batch in (result.batch, result.gated)
                     if batch is not None for m in batch.merged)}
        to_bounce, postponed_alerts = (judge_postponed(self.state, result.postponed, now,
                                                       handled)
                                       if judge else ([], []))
        # A postponement by the queue's own configuration is logged the
        # round it starts, naming the conflict; the alert follows after an
        # hour if it does not clear.
        # The status carries the standing ones each round, so whoever reads
        # it sees what the queue waits on.
        self._status["queue_config"] = sorted({item.detail for item in result.postponed
                                               if item.kind == "queue-config"})
        for item in result.postponed:
            if item.kind == "queue-config" and \
                    self.state.postponed_since.get((item.branch, item.snapshot)) == now:
                self._log(f"{item.branch} at {item.snapshot[:12]} is postponed by the "
                          f"queue's own configuration: {item.detail}")
        extra: list[BounceRecord] = []
        for item, reason in to_bounce:
            extra.append(from_postponed(config.repo, item, reason, config.landing_branch,
                                        landing_tip, sessions.get(item.branch, ""), now_dt,
                                        POSTPONE_LIMIT))
        failed = set() if failed is None else failed
        alerts = report_round(
            self.store, config.repo, config.checkout, config.landing_branch, sessions,
            landing_tip, list(ineligible), result, plugin.notify if plugin else None,
            plugin.diagnostics if plugin else (), now_dt, gate_host=self.host,
            extra_records=extra, failed=failed, fast=fast,
            derived=plugin.derived if plugin else None,
        )
        by_branch = {item.branch: item for item in entries}
        landed = [(b, s) for b, s in result.landed if (b, s) not in failed]
        for branch, snapshot in landed:
            self._handled(by_branch, branch, snapshot)
        report.landed += landed
        if landed:
            self.state.last_landing_at = now
            self.state.count("landed", len(landed))
        bounced = [item for item in
                   ([(b.candidate.branch, b.candidate.snapshot, b.reason) for b in result.bounces]
                    + [(i.branch, i.snapshot, i.reason) for i in result.left_out]
                    + [(i.branch, i.snapshot, i.rule) for i in ineligible]
                    + [(r.branch, r.snapshot, r.reason) for r in extra])
                   if (item[0], item[1]) not in failed]
        for branch, snapshot, reason in bounced:
            self._handled(by_branch, branch, snapshot)
            self.state.count(f"bounces:{reason}")
        for item in result.already_landed:
            self._handled(by_branch, item.branch, item.snapshot)
        report.bounced += bounced
        lines = list(result.alerts) + list(alerts) + postponed_alerts
        report.alerts += lines
        if judge:
            self._events("round:", lines)
        else:
            for line in lines:
                self._alert("round:" + line, line)
        if self.runner is not None and self.runner.broken:
            self._alert("broken", f"the gate checkout cannot be trusted: {self.runner.broken}")
        else:
            self._clear("broken")

        deferred = {(i.branch, i.snapshot) for i in result.deferred}
        postponed = {(i.branch, i.snapshot) for i in result.postponed}
        self._waiting = [(branch, snapshot, arrived) for (branch, snapshot), arrived
                         in sorted(self.state.arrivals.items(), key=lambda kv: kv[1])]
        self._not_waiting_on_us = deferred | postponed
        if judge:
            self._check_stall(now)
        self._status["landed"] = (self._status.get("landed", []) + [
            {"branch": b, "snapshot": s, "at": now, "merge": result.landed_tip}
            for b, s in landed])[-RECENT:]
        self._status["bounces"] = (self._status.get("bounces", []) + [
            {"branch": b, "snapshot": s, "reason": r, "at": now} for b, s, r in bounced])[-RECENT:]
        self._status["waiting"] = [
            {"branch": b, "snapshot": s, "arrived_at": int(a.timestamp()),
             "state": ("deferred" if (b, s) in deferred else
                       "postponed" if (b, s) in postponed else "candidate")}
            for b, s, a in self._waiting]
        self._phase("idle", now)

    # --- pieces of a round ----------------------------------------------------

    def _handled(self, by_branch: Mapping[str, BranchEntry], branch: str, snapshot: str) -> None:
        entry = by_branch.get(branch)
        if entry is not None:
            self.state.previous[(branch, entry.registered_at)] = snapshot
        self.state.arrivals.pop((branch, snapshot), None)

    def _prune(self, entries: Sequence[BranchEntry]) -> None:
        """Forget registrations the registry no longer holds."""
        live = {(item.branch, item.registered_at) for item in entries}
        branches = {item.branch for item in entries}
        for key in [key for key in self.state.previous if key not in live]:
            del self.state.previous[key]
        self.state.unserved = {key for key in self.state.unserved if key[0] in branches}

    def _unserved(self, missing: Mapping[str, str], entries: Sequence[BranchEntry],
                  sessions: Mapping[str, str], plugin: Plugin) -> None:
        """A closing tip origin no longer serves: handled, reported once."""
        by_branch = {item.branch: item for item in entries}
        for branch, snapshot in missing.items():
            item = by_branch.get(branch)
            if item is None or item.state != "closed" or item.closed_tip != snapshot:
                continue  # an active branch's tip will be fetched next round
            self._handled(by_branch, branch, snapshot)
            if (branch, snapshot) in self.state.unserved:
                continue
            self.state.unserved.add((branch, snapshot))
            line = (f"{self.config.repo}: {branch} closed at {snapshot[:12]}, which origin no "
                    "longer serves; nothing to land")
            self._log(line)
            if plugin.notify is not None and sessions.get(branch):
                delivery = send(plugin.notify, sessions[branch], line)
                if delivery.delivered_to is None:
                    self._log(f"could not tell {branch}: {'; '.join(delivery.errors)}")

    def _load_plugin(self, landing_tip: str) -> Plugin | None:
        try:
            plugin = load_plugin(self.config.checkout, landing_tip)
        except PluginError as error:
            self._alert("plugin", f"{error}; the queue keeps the last valid plug-in"
                        if self.plugin else f"{error}; the queue cannot run without one")
            return self.plugin
        self._clear("plugin")
        self._read_plugin = plugin
        if plugin.landing_branch != self.config.landing_branch:
            self._alert("plugin-branch", f"the plug-in names {plugin.landing_branch} as the "
                        f"landing branch, but this instance lands {self.config.landing_branch}")
            return None
        self._clear("plugin-branch")
        self.plugin = plugin
        self._plugin_revision = landing_tip
        return plugin

    def _check_pinned_git_config(self) -> None:
        """Read the pinned global git configuration as a trusted file and
        check it against its key list, before the queue reports ready.

        As the gate-user design fixes it: owned by root, group root, mode
        0644 (readable by the gate user, holding no secret, with no group of
        its own), reached through no link or writable directory, and hashing
        to the recorded sha256.

        Raises:
            ConfigError: any check fails; the message names it.
        """
        path = self.config.pinned_git_config
        if path is None:
            return
        try:
            data = read_pinned_file(path, self.config.pinned_git_config_sha256 or "",
                                    owners=self.trusted_owners, group=self.trusted_group,
                                    mode=0o644)
            hosts = tuple(sorted({urlsplit(url).hostname or "" for url in self._remote_urls()}
                                 - {""}))
            self.pinned_settings = pinnedconfig.validate(data, hosts)
        except (TrustedFileError, pinnedconfig.PinnedConfigError) as error:
            raise ConfigError(f"the pinned git configuration: {error}") from error

    #: The security flags of ``run`` whose running values must be the
    #: installed unit's.
    PINNED_FLAGS = ("--pinned-git-config", "--pinned-git-config-sha256", "--managed-hooks",
                    "--signing-key-sha256", "--gate-runner", "--gate-exchange",
                    "--install-check-unit", "--managed-hook-sha256", "--gate-user",
                    "--gate-run-config", "--gate-run-config-sha256", "--chain-files",
                    "--chain-build-file", "--chain-build-variable")

    def _check_flag_drift(self) -> None:
        """Refuse to start when the running security flags differ from the
        installed unit's ``run`` command, flag by flag.

        The unit is the installed file plus its drop-ins (``<unit>.d/*.conf``
        in name order, an empty ``ExecStart=`` resetting the command), which
        is where Q7 puts host settings such as these flags. With the pin
        given (the switch on), the unit and its drop-ins must be root's;
        with the switch off, a unit owned by the queue's own user (a user
        unit) is read too. A unit whose final command is not the queue's
        ``run`` (``... -m landing_queue.cli run`` or ``landing-queue run``)
        refuses, rather than counting as one with no flags.

        Raises:
            ConfigError: naming the flag, or the unit's problem.
        """
        unit = self.config.unit_file
        if unit is None:
            if self.signer is not None:
                # The switch on needs its unit and instance file checked.
                raise ConfigError("the gate-user switch is on, but LANDING_UNIT_FILE does not "
                                  "name the installed unit, so it cannot be checked")
            return
        owners = self.trusted_owners
        if self.config.pinned_git_config is None:
            owners = (*owners, os.geteuid())
        files = [unit]
        dropins = Path(f"{unit}.d")
        if dropins.is_symlink():
            # Never skipped: its drop-ins would be what systemd applies.
            raise ConfigError(f"the installed unit's drop-in directory {dropins} is a link")
        if dropins.is_dir():
            files += sorted(path for path in dropins.iterdir() if path.name.endswith(".conf"))
        commands: list[str] = []
        pre_commands: list[str] = []
        for path in files:
            # Read as systemd reads it (systemd.syntax(7)): comments
            # dropped first, then continued lines joined.
            for line in _unit_lines(_trusted_unit_text(path, owners)):
                if line.startswith("ExecStartPre="):
                    value = line[len("ExecStartPre="):].strip()
                    pre_commands = [] if not value else pre_commands + [value]
                if line.startswith("ExecStart="):
                    value = line[len("ExecStart="):].strip()
                    commands = [] if not value else commands + [value]
        checks = [command for command in pre_commands if _names_install_check(command)]
        own_unit = self.own_unit() if self.signer is not None else ""
        instance_files: list[Path] = []
        if self.signer is not None:
            # As systemd loads them, specifiers (%E, %i, ...) expanded: the
            # unit's own EnvironmentFile= lines name them only through
            # specifiers, so they are never parsed from its text.
            instance_files = _environment_file_paths(
                self.systemd_get(own_unit, SERVICE, "EnvironmentFiles"))
        if self.signer is not None:
            # With the switch on, the instance file is root's like the unit
            # (D2): candidate code must not be able to rewrite what the next
            # start loads.
            for instance in instance_files:
                _trusted_unit_text(instance, owners)
        self.instance_files = instance_files
        installed = _run_flags(commands[-1] if commands else "", self.PINNED_FLAGS)
        if installed is None:
            raise ConfigError(f"the installed unit {unit} (with its drop-ins) does not run "
                              "the queue's run command, so its flags cannot be compared")
        running = {"--pinned-git-config": (str(self.config.pinned_git_config)
                                           if self.config.pinned_git_config else None),
                   "--pinned-git-config-sha256": self.config.pinned_git_config_sha256,
                   "--managed-hooks": (str(self.config.managed_hooks)
                                       if self.config.managed_hooks else None),
                   "--signing-key-sha256": self.config.signing_key_sha256,
                   "--gate-runner": (str(self.config.gate_runner)
                                     if self.config.gate_runner else None),
                   "--gate-exchange": (str(self.config.gate_exchange)
                                       if self.config.gate_exchange else None),
                   "--install-check-unit": self.config.install_check_unit,
                   "--managed-hook-sha256": self.config.managed_hook_sha256,
                   "--gate-user": self.config.gate_user,
                   "--gate-run-config": (str(self.config.gate_run_config)
                                         if self.config.gate_run_config else None),
                   "--gate-run-config-sha256": self.config.gate_run_config_sha256,
                   "--chain-files": self.config.chain_files,
                   "--chain-build-file": self.config.chain_build_file,
                   "--chain-build-variable": self.config.chain_build_variable}
        for flag in self.PINNED_FLAGS:
            if installed.get(flag) is _DOUBLED:
                raise ConfigError(f"{flag} is given more than once in the installed unit "
                                  f"{unit}'s run command: which one counts is not clear")
            if installed.get(flag) != running[flag]:
                raise ConfigError(f"{flag} is {running[flag]!r} here but "
                                  f"{installed.get(flag)!r} in the installed unit {unit}: the "
                                  "queue runs only with the flags its unit gives")
        if self.signer is not None:
            self._check_root_install_unit(own_unit, instance_files, owners)
        if self.signer is None and checks:
            # Not yet: the root install check still loads code from the tree
            # it checks, so root must not run it while the switch is off.
            raise ConfigError(f"the installed unit {unit} runs verify-install, which is not yet "
                              "safe to run as root; remove that line while the switch is off")

    def _check_root_install_unit(self, own_unit: str, instance_files: list[Path],
                                 owners: tuple[int, ...]) -> None:
        """D1 with the switch on: root checks the install against a fresh
        clone before every start, in a unit of its own that no environment
        reaches. Run as the queue unit's ``ExecStartPre=+``, the check would
        get the unit's environment, the instance file's included, and an
        instance file can carry variables (``LD_PRELOAD``) that run code as
        root whatever ``python -I -S`` drops. So, read from what systemd
        will do (its bus properties, every unit file and drop-in applied):

        * the queue's own unit runs no install check, is started by a pinned
          python with ``-s -P``, and ``Requires=`` and ``After=`` the unit
          ``--install-check-unit`` names, so a failed check fails the start;
        * that unit is loaded from root-owned files, a ``oneshot`` that does
          not remain after exit (so it runs again before each start), runs
          as root, has no environment of any kind (no ``EnvironmentFile=``,
          ``Environment=`` or ``PassEnvironment=``), no command but its one
          ``ExecStart=``, which runs the install check exactly, with no
          prefix (``-`` would let the queue start after a failed check),
          on a store copy byte-identical to this install's
          ``installcheck.py``, for this install, with every instance file of
          the queue's unit.

        Raises:
            ConfigError: naming what does not hold.
        """
        name = self.config.install_check_unit
        if name is None or re.fullmatch(r"[A-Za-z0-9:_.\\@-]+\.service", name) is None:
            raise ConfigError("the gate-user switch is on, but run is not given "
                              "--install-check-unit naming the root unit that checks the install "
                              "before each start")
        get = self.systemd_get

        def strings(unit: str, interface: str, prop: str) -> list[str]:
            value = _busctl_value(get(unit, interface, prop), "as")
            if not _strings(value):
                raise ConfigError(f"systemd's {prop} of {unit} is not a list of names")
            return value

        def scalar(unit: str, interface: str, prop: str, signature: str):
            try:
                answer = json.loads(get(unit, interface, prop))
            except ValueError as error:
                raise ConfigError(f"systemd's answer cannot be read: {error}") from error
            if not isinstance(answer, dict) or answer.get("type") != signature \
                    or "data" not in answer:
                raise ConfigError(f"systemd's {prop} of {unit} is not of type {signature}")
            return answer["data"]

        # The queue's own unit.
        if [entry for entry in _exec_entries(get(own_unit, SERVICE, "ExecStartPreEx"))
                if _names_install_check(" ".join([entry[0], *entry[1]]))]:
            raise ConfigError(f"the gate-user switch is on, but {own_unit} runs the install "
                              "check itself, where its environment reaches root: run it in "
                              f"{name} instead")
        for prop in ("Requires", "After"):
            if name not in strings(own_unit, UNIT, prop):
                raise ConfigError(f"the gate-user switch is on, but {own_unit} does not "
                                  f"{prop}= {name}, so the queue could start without its check")
        # Its other commands load nothing the queue's user could write,
        # and it runs from /, never the queue's home.
        for prop in _OTHER_COMMANDS:
            if not all(map(_pinned_queue_command, _exec_entries(get(own_unit, SERVICE, prop)))):
                raise ConfigError(f"the gate-user switch is on, but {own_unit}'s {prop[:-2]}= "
                                  "runs a command not in the form '<python by store path> -s -P "
                                  "-m landing_queue.cli ...' with no prefix")
        if scalar(own_unit, SERVICE, "WorkingDirectory", "s") != "/":
            raise ConfigError(f"the gate-user switch is on, but {own_unit} does not run with "
                              "WorkingDirectory=/")
        started = _exec_entries(get(own_unit, SERVICE, "ExecStartEx"))
        # With no prefix: + would run it with full privileges, ! and !!
        # without dropping them, - would ignore its failure and : its
        # variables; the queue runs as its own user, plainly.
        if len(started) != 1 or started[0][2] \
                or _PINNED_PYTHON.fullmatch(started[0][0]) is None \
                or started[0][1][:1] != [started[0][0]] \
                or started[0][1][1:6] != ["-s", "-P", "-m", "landing_queue.cli", "run"]:
            raise ConfigError(f"the gate-user switch is on, but {own_unit} does not start the "
                              "queue as '<python by store path> -s -P -m landing_queue.cli run' "
                              "with no prefix")
        if not self.safe_path:
            raise ConfigError("the gate-user switch is on, but this queue runs without python "
                              "-P, so its working directory comes first on its import path")
        # The check's unit.
        if scalar(name, UNIT, "LoadState", "s") != "loaded":
            raise ConfigError(f"the install-check unit {name} is not loaded")
        files = [scalar(name, UNIT, "FragmentPath", "s"), *strings(name, UNIT, "DropInPaths")]
        for path in files:
            if not isinstance(path, str) or not path.startswith("/"):
                raise ConfigError(f"systemd names no unit file for {name}")
            problem = _check_unit_key_problem(_trusted_unit_text(Path(path), owners))
            if problem is not None:
                raise ConfigError(f"the install-check unit {name}'s file {path} {problem}")
        wanted = {("Type", "s"): "oneshot", ("RemainAfterExit", "b"): False,
                  ("User", "s"): "", ("Group", "s"): "", ("DynamicUser", "b"): False}
        for (prop, signature), value in wanted.items():
            if scalar(name, SERVICE, prop, signature) != value:
                raise ConfigError(f"the install-check unit {name} must have {prop}= "
                                  f"{value!r} (a oneshot run afresh by root before each start)")
        if _environment_file_paths(get(name, SERVICE, "EnvironmentFiles")) \
                or strings(name, SERVICE, "Environment") \
                or strings(name, SERVICE, "PassEnvironment"):
            raise ConfigError(f"the install-check unit {name} must take no environment: no "
                              "EnvironmentFile=, Environment= or PassEnvironment=")
        for prop in ("ExecStartPreEx", "ExecStartPostEx", "ExecStopEx", "ExecStopPostEx"):
            if _exec_entries(get(name, SERVICE, prop)):
                raise ConfigError(f"the install-check unit {name} must run nothing but its "
                                  f"check ({prop[:-2]}= is set)")
        entries = _exec_entries(get(name, SERVICE, "ExecStartEx"))
        # The program systemd executes is the entry's path; argv[0] is only
        # what it is told it is called ("@" sets it apart), so they agree.
        if len(entries) != 1 or entries[0][2] or not entries[0][1] \
                or entries[0][0] != entries[0][1][0] \
                or not _argv_runs_install_check(entries[0][1]):
            raise ConfigError(f"the install-check unit {name} does not run '<python> -I -S "
                              "<installcheck.py in the store> verify-install ...' as its one "
                              "command, with no prefix")
        # Its last run is this start's, and it passed. A skipped
        # condition, or a failure systemd counts as success, would not fail
        # the Requires= dependent.
        for (interface, prop, signature), want in (
                ((UNIT, "ConditionResult", "b"), True), ((SERVICE, "Result", "s"), "success"),
                ((SERVICE, "ExecMainCode", "i"), 1), ((SERVICE, "ExecMainStatus", "i"), 0)):
            value = scalar(name, interface, prop, signature)
            if type(value) is not type(want) or value != want:
                raise ConfigError(f"the install-check unit {name}'s last run has {prop} "
                                  f"{value!r}, not {want!r}: the check did not pass for this "
                                  "start")
        previous_stop = max(scalar(own_unit, UNIT, "InactiveEnterTimestampMonotonic", "t"),
                            scalar(own_unit, UNIT, "ActiveExitTimestampMonotonic", "t"))
        began = scalar(name, SERVICE, "ExecMainStartTimestampMonotonic", "t")
        ended = scalar(name, SERVICE, "ExecMainExitTimestampMonotonic", "t")
        queue_began = scalar(own_unit, SERVICE, "ExecMainStartTimestampMonotonic", "t")
        if not (0 < began and previous_stop < began <= ended and 0 < ended <= queue_began):
            raise ConfigError(f"the install-check unit {name} did not run for this start: it "
                              f"ran from {began} to {ended} (monotonic), the queue last stopped "
                              f"at {previous_stop} and started at {queue_began}")
        options = _install_check_options(entries[0][1][5:]) or {}
        script = Path(entries[0][1][3])
        try:
            same = self.read_install_check(script) == self.install_check_source.read_bytes()
        except OSError as error:
            raise ConfigError(f"cannot compare the install check {script}: {error}") from error
        if not same:
            raise ConfigError(f"the install check {script} is not this install's "
                              "installcheck.py")
        if options.get("--install") != [str(self.install_dir)]:
            raise ConfigError(f"the install-check unit {name} checks "
                              f"{options.get('--install')}, not this install {self.install_dir}")
        if sorted(options.get("--instance-file", [])) != sorted(map(str, instance_files)):
            raise ConfigError(f"the install-check unit {name} does not check exactly the "
                              f"instance files {own_unit} loads")

    def _check_user_site(self) -> None:
        """With the switch on, refuse to run with the user site loaded: its
        .pth files and modules, which candidate code could write while the
        switch was off, would load with the queue. The unit runs the queue
        with python -s (or -I).

        Raises:
            ConfigError: the switch is on and the user site is loaded.
        """
        if self.signer is not None and self.user_site_enabled:
            raise ConfigError("the gate-user switch is on, but this queue loads the user site; "
                              "run it with python -s (the unit's run line)")

    def _check_install(self) -> None:
        """D2: with the switch on, refuse an installed program that someone
        other than a trusted owner (root) could change: the install, and
        every directory above it up to /, must be a real directory (lstat,
        never a link), owned by a trusted owner, with no group or other
        write. Checked at each start. With the switch off the install is
        the queue user's own checkout, as before.

        Raises:
            ConfigError: naming the directory at fault.
        """
        if self.signer is None:
            return
        install = Path(os.path.abspath(self.install_dir))
        problems = parent_chain_problems(install, self.trusted_owners)
        try:
            info = os.lstat(install)
        except OSError as error:
            raise ConfigError(f"cannot read the install {install}: {error}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            problems.append(f"{install} is not a real directory")
        elif info.st_uid not in self.trusted_owners:
            problems.append(f"{install} is owned by uid {info.st_uid}, not a trusted owner")
        elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            problems.append(f"{install} is writable by its group or others")
        if not problems:
            # Every entry, not only the top: a module others can write
            # would load with the queue.
            problems = ownership_problems(install, self.trusted_owners, self.trusted_group)
        if problems:
            raise ConfigError("the install cannot be trusted: " + "; ".join(problems[:10]))

    def _gate_caller(self) -> gatecall.Caller:
        """The caller of the root runner, from run's --gate-runner and
        --gate-exchange, with the queue's 0700 commands directory made.

        Raises:
            ConfigError: the flags are missing, or the directory cannot be
                made.
        """
        if self.config.gate_runner is None or self.config.gate_exchange is None:
            raise ConfigError("the gate-user switch is on, but run is not given "
                              "--gate-runner and --gate-exchange: the access probe and the "
                              "gate run only through the root runner")
        commands = self.config.state_dir / "commands"
        try:
            self.config.state_dir.mkdir(parents=True, exist_ok=True)
            commands.mkdir(mode=0o700, exist_ok=True)
        except OSError as error:
            raise ConfigError(f"cannot make {commands}: {error}") from error
        return gatecall.Caller(self.config.gate_runner, self.config.state_dir,
                               self.config.gate_exchange)

    def gate_protected(self) -> list[str]:
        """The paths the queue protects from the gate user, as the queue
        alone knows them: its home (from its account, never ``$HOME``,
        which the environment sets), state directory, store clone, the
        instance files its unit loads, its pinned git configuration and its
        signing key. The probe hands them to the runner, which refuses
        unless its configuration covers each, so an operator's list that
        leaves one out refuses the start."""
        import pwd

        paths = [pwd.getpwuid(os.getuid()).pw_dir, str(self.config.state_dir),
                 str(self.config.store), *(str(path) for path in self.instance_files)]
        if self.config.pinned_git_config is not None:
            paths.append(str(self.config.pinned_git_config))
        if self.signer is not None:
            paths.append(str(self.signer.key))
        return list(dict.fromkeys(os.path.normpath(path) for path in paths))

    def _probe_gate_access(self) -> None:
        """With the switch on, ask the root runner for the access probe
        before anything else is trusted to it: as the gate user, it tries
        to read, write and search every path the queue protects (the
        signing key, the queue's home, state, record store, instance file,
        pinned configuration). The start refuses unless its verdict, read
        and bound to this call as any gate verdict is, says every one is
        closed. Then the canary: the start refuses unless a service's
        ``ExecStartPre=`` and main command both delivered words a
        command-line parser would change (``$HOME``, ``%n``, a space,
        quotes) unchanged. Both run before the start's other refusals that
        concern the runner, so that a host that is wrong says so first.

        Raises:
            ConfigError: the runner is not configured, gave no verdict, the
                probe found a path open to the gate user, or the canary
                failed.
        """
        if self.signer is None:
            return
        probe, canary = self.gate_probe, self.gate_canary
        if probe is None or canary is None:
            caller = self._gate_caller()
            probe = probe or (lambda: caller.probe(self.gate_protected()))
            canary = canary or caller.canary
        try:
            verdict, said = probe()
        except gatecall.GateCallError as error:
            raise ConfigError(f"the gate-user switch is on, but the access probe gave no "
                              f"verdict: {error}") from error
        if verdict.outcome != "passed":
            shown = "; ".join(line.strip() for line in said.splitlines()[-10:] if line.strip())
            raise ConfigError(f"the gate user can reach what the queue protects: the access "
                              f"probe's verdict is {verdict.outcome}"
                              + (f" (it said: {shown})" if shown else ""))
        self._log("the access probe passed: the gate user can reach none of the protected paths")
        try:
            verdict, said = canary()
        except gatecall.GateCallError as error:
            raise ConfigError(f"the gate-user switch is on, but the root runner's canary gave "
                              f"no verdict: {error}") from error
        if verdict.outcome != "passed":
            shown = "; ".join(line.strip() for line in said.splitlines()[-10:] if line.strip())
            raise ConfigError(f"the root runner's canary failed: this host's systemd or the "
                              f"exec program changes a command's words (its verdict is "
                              f"{verdict.outcome})" + (f" (it said: {shown})" if shown else ""))
        self._log("the canary passed: both service stages got their words unchanged")

    def _make_push_hooks(self) -> None:
        """With the switch on, the hooks the queue's own landing push runs:
        a wrapper written and checked for each push, handing the hook to
        the root runner, which runs the chain copy in ``<exchange>/chain``
        as the gate user (pushhooks.py). The chain copy is pinned by
        ``--managed-hook-sha256``, which the switch on requires.

        Raises:
            ConfigError: the digest is missing or malformed, the runner is
                not configured, the wrapper's env is not in the Nix store,
                there is no sudo, or a directory is not as the operator
                made it.
        """
        if self.signer is None or self.push_hooks is not None:
            return
        digest = self.config.managed_hook_sha256
        if digest is None or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ConfigError("the gate-user switch is on, but run is not given "
                              "--managed-hook-sha256 (64 lower-case hex digits): the queue's "
                              "push runs its hooks only from the chain copy it pins")
        caller = self._gate_caller()
        env = Path(os.path.realpath(self.system_env))
        if self.require_store_env and not str(env).startswith("/nix/store/"):
            raise ConfigError(f"the hook wrapper's env {self.system_env} resolves to {env}, "
                              "not a file in /nix/store")
        try:
            sudo = self.sudo_path()
        except gatecall.GateCallError as error:
            raise ConfigError(f"the hook wrapper has no sudo: {error}") from error
        exchange = caller.exchange
        try:
            spec = chain_spec(self.config.chain_files, self.config.chain_build_file,
                              self.config.chain_build_variable)
        except PushHooksError as error:
            raise ConfigError(f"the gate-user switch is on, and the queue push's chain "
                              f"copy is not named: {error}") from error
        hooks = PushHooks(caller, exchange / "chain", exchange / "queue-hooks", digest,
                          spec, self.system_sh, env, sudo)
        try:
            hooks.check_directories()
        except PushHooksError as error:
            raise ConfigError(f"the queue push's hooks: {error}") from error
        self.push_hooks = hooks

    def _copy_push_chain(self) -> None:
        """Copy the hold repository's hooks (the checkout's, as the keeper
        captured them) into the chain copy. A copy that fails alerts; the
        check just before each push, against the pin, is what refuses."""
        if self.push_hooks is None or self.keeper is None:
            return
        try:
            if self.keeper.repository is None:
                raise PushHooksError("the hold repository could not be prepared")
            copy_chain(self.keeper.hooks_dir, self.push_hooks.chain, self.push_hooks.spec,
                       self.push_hooks.chain_group)
        except PushHooksError as error:
            self._alert("push-chain", f"the queue push's chain copy could not be made: {error}")
        else:
            self._clear("push-chain")

    def _refuse_switch_on_without_runner(self) -> None:
        """With the switch on, the queue makes the landing push on the
        gate's verdict, so that verdict must come from where candidate code
        cannot write it: the root runner, running the gate as its own user.
        Until the queue runs the gate through it, a start with the switch on
        refuses, saying why, rather than trusting a verdict the gate's own
        status file gives.

        Raises:
            ConfigError: the switch is on.
        """
        if self.signer is not None and not self.switch_on_supported:
            raise ConfigError("the gate-user switch is on (--pinned-git-config is given), but "
                              "this queue does not yet run the gate through the root runner, "
                              "whose verdict the queue's landing push needs: start it without "
                              "the pin flags")

    def _make_signer(self) -> None:
        """With the pin flags given, build the queue's signer from the
        pinned configuration and refuse a key that is not the pinned one;
        hand it to the store (the batch and the step get it per round).

        The pinned configuration may be in the SSH or the OpenPGP form;
        this queue's signer is SSH only, so the OpenPGP form refuses here.

        Raises:
            ConfigError: the pin is given without --signing-key-sha256 or
                the other way round, the pin is in the OpenPGP form, or the
                key is not the pinned one.
        """
        pinned = self.config.pinned_git_config is not None
        if pinned != (self.config.signing_key_sha256 is not None):
            raise ConfigError("give --signing-key-sha256 exactly when the pinned git "
                              "configuration is given")
        if not pinned:
            return
        settings = self.pinned_settings or {}
        if "gpg.ssh.program" not in settings:
            # The pinned configuration may name the OpenPGP form, but this
            # queue signs with its dedicated SSH key only.
            raise ConfigError("the pinned git configuration names OpenPGP signing; this queue "
                              "signs with its dedicated SSH key (the SSH form)")
        signer = Signer(Path(settings["user.signingkey"]), Path(settings["gpg.ssh.program"]),
                        settings["user.email"], self.config.signing_key_sha256 or "",
                        name=settings["user.name"])
        try:
            signer.check_key()
        except SigningError as error:
            raise ConfigError(f"the queue's signing key: {error}") from error
        self.signer = signer
        self.store.signer = signer
        # From now on every git command of the queue reads the pinned file as
        # its global configuration, re-checked before each one.
        path = self.config.pinned_git_config
        digest = self.config.pinned_git_config_sha256 or ""
        owners, group = self.trusted_owners, self.trusted_group

        def check() -> None:
            try:
                read_pinned_file(path, digest, owners=owners, group=group, mode=0o644)
            except TrustedFileError as error:
                raise gitcmd.GitError(f"the pinned git configuration changed: {error}") from error

        gitcmd.pin_global(path, check)

    def _remote_urls(self) -> list[str]:
        """The https remote urls of the gate checkout and the store, read as
        data: the hosts a pinned credential helper may be scoped to."""
        urls = []
        for checkout in (self.config.checkout, self.config.store):
            try:
                pairs = localconfig.read_config(localconfig.find_git_dir(checkout) / "config")
            except localconfig.LocalConfigError:
                continue
            urls += [value for key, value in pairs
                     if key.lower().startswith("remote.") and key.lower().endswith(".url")
                     and value.startswith("https://")]
        return urls

    def _check_gate_user(self) -> None:
        """With ``--gate-user``, refuse a start while the switch is off (gate
        code then runs as the queue user, whose reach is the one to judge)
        or while the hooks check is off, and tie the name to the root
        runner's configuration file (``--gate-run-config``): the file is
        read with the pinned file checks (root's, mode 0444, no link, every
        parent root's), must hash to ``--gate-run-config-sha256``, and is
        parsed by the runner's own parser. The start refuses unless
        ``--gate-user`` is its ``gate_user``, that account's uid and primary
        gid are its ``gate_uid`` and ``gate_gid``, its ``gate_group`` has
        gid ``gate_gid``, its ``queue_uid`` is this process's uid and its
        ``exchange`` is ``--gate-exchange``. A free name would let the reach
        checks judge an account the runner's services never run as.

        Then the gate user's uid and groups become the identity every check
        of the gate user's reach judges against, in place of the queue's
        own: a ``file://`` path the queue user owns is out of the gate
        user's reach. Root, the queue's own uid, or a name with no user
        refuses.

        Raises:
            ConfigError: naming ``--gate-user`` or the file's key, with both
                values.
        """
        name = self.config.gate_user
        if name is None:
            return
        if self.config.pinned_git_config is None:
            # With the switch off, gate code runs as the queue user: what
            # that user can write is what candidate code can write, so the
            # reach checks must keep judging by the queue's own identity.
            raise ConfigError("--gate-user is given but the gate-user switch is off (no "
                              "--pinned-git-config): gate code still runs as the queue user, "
                              "so file:// reach is judged as the queue user")
        if self.config.managed_hooks is None:
            raise ConfigError("--gate-user is given but the hooks check is off (no "
                              "--managed-hooks): a hook planted while it was off would keep "
                              "running as the queue user")
        runner = self._gate_run_config()
        source = f"--gate-run-config {self.config.gate_run_config}"
        if name != runner.gate_user:
            raise ConfigError(f"--gate-user {name!r} differs from gate_user "
                              f"{runner.gate_user!r} in {source}")
        try:
            uid, gid, groups = self.user_lookup(name)
        except KeyError as error:
            raise ConfigError(f"--gate-user {name!r} names no user") from error
        if uid == 0:
            raise ConfigError(f"--gate-user {name!r} is root")
        if uid == os.geteuid():
            raise ConfigError(f"--gate-user {name!r} is the queue's own user")
        if uid != runner.gate_uid:
            raise ConfigError(f"--gate-user {name!r} has uid {uid}, but gate_uid is "
                              f"{runner.gate_uid} in {source}")
        if gid != runner.gate_gid:
            raise ConfigError(f"--gate-user {name!r} has primary gid {gid}, but gate_gid is "
                              f"{runner.gate_gid} in {source}")
        try:
            group_gid = self.group_lookup(runner.gate_group)
        except KeyError as error:
            raise ConfigError(f"gate_group {runner.gate_group!r} in {source} names no "
                              "group") from error
        if group_gid != runner.gate_gid:
            raise ConfigError(f"gate_group {runner.gate_group!r} has gid {group_gid}, but "
                              f"gate_gid is {runner.gate_gid} in {source}")
        if runner.queue_uid != os.geteuid():
            raise ConfigError(f"queue_uid is {runner.queue_uid} in {source}, but this queue "
                              f"runs as uid {os.geteuid()}")
        if self.config.gate_exchange is None or runner.exchange != self.config.gate_exchange:
            raise ConfigError(f"exchange is {str(runner.exchange)!r} in {source}, but "
                              f"--gate-exchange is "
                              f"{str(self.config.gate_exchange) if self.config.gate_exchange else None!r}")
        self.gate_identity = (runner.gate_uid, tuple(groups))

    def _gate_run_config(self) -> gaterun.Config:
        """The root runner's configuration (``--gate-run-config``), read as
        the runner reads it: root's, mode 0444, through no link or writable
        directory, hashing to ``--gate-run-config-sha256``, and parsed by
        the runner's own strict parser.

        Raises:
            ConfigError: the flag is missing, or any check fails; the
                message names it.
        """
        path = self.config.gate_run_config
        if path is None:
            raise ConfigError("--gate-user is given without --gate-run-config: the gate user "
                              "must be the account the root runner's configuration names")
        try:
            data = read_pinned_file(path, self.config.gate_run_config_sha256 or "",
                                    owners=self.trusted_owners, group=self.trusted_group,
                                    mode=0o444)
            return gaterun.parse_config(data)
        except (TrustedFileError, gaterun.GateRunError) as error:
            raise ConfigError(f"the root runner's configuration (--gate-run-config): "
                              f"{error}") from error

    def _check_remote(self) -> None:
        """Refuse to start on a gate remote that breaks the remote rule:
        ``https://`` or ``file://``, without user information.

        A relative submodule url inherits this remote's scheme, so a
        break here would otherwise reach the batch as the queue's own
        fault. The configuration is read as data, before git runs in the
        checkout.

        Raises:
            ConfigError: the remote is missing or breaks the rule.
        """
        name = f"remote.{self.config.remote}.url".lower()
        try:
            pairs = localconfig.read_config(
                localconfig.find_git_dir(self.config.checkout) / "config")
        except localconfig.LocalConfigError as error:
            raise ConfigError(f"cannot read the gate checkout's remote: {error}") from error
        urls = [value for key, value in pairs if key.lower() == name]
        if len(urls) != 1:
            raise ConfigError(f"the gate checkout has no single remote {self.config.remote!r}")
        problem = localconfig.url_problem(urls[0])
        if problem is None and urlsplit(urls[0]).scheme.lower() == "file":
            # The operator's own choice, so file:// is allowed here whatever
            # the submodule file-url switch says; but the repository must be
            # out of the gate user's reach (J18-P4), judged without following
            # any link.
            problem = gate_writable_problem(Path(unquote(urlsplit(urls[0]).path)),
                                            self.gate_identity, follow_links=False)
        if problem is not None:
            raise ConfigError(f"the gate checkout's remote {self.config.remote!r} {problem}")

    def _read_plugin_at_start(self) -> None:
        """At start, the landing tip's plug-in (or, when the forge cannot be
        reached, the one last fetched), so start-up alerts can be delivered;
        each round reads the landing tip's again."""
        config = self.config
        try:
            revision = fetch_landing_tip(config.checkout, config.remote, config.landing_branch)
        except LandingError:
            revision = f"refs/remotes/{config.remote}/{config.landing_branch}"
        try:
            plugin = load_plugin(config.checkout, revision)
        except PluginError:
            return
        self._read_plugin = plugin
        if plugin.landing_branch == config.landing_branch:
            self.plugin = plugin

    def _seed_status(self) -> None:
        """Start from the status record's recent landings and bounces, so a
        restart or a takeover does not empty them."""
        try:
            record = read_status(self.store, self.config.repo)
        except (StatusError, StoreError):
            return
        if record:
            for key in ("landed", "bounces"):
                if isinstance(record.get(key), list):
                    self._status[key] = record[key][-RECENT:]

    def _check_restarts(self, now: int) -> None:
        self.state.restarts = [t for t in self.state.restarts if now - t < 3600]
        if len(self.state.restarts) > RESTART_LIMIT:
            self._alert("restarts", f"the queue restarted {len(self.state.restarts)} times "
                        "in the last hour")
        else:
            self._clear("restarts")

    def _runner(self, plugin: Plugin) -> GateRunner | None:
        config = self.config
        if self.runner is not None and self.runner.broken:
            # A new runner only after the operator's repair: a restart. Not
            # even a new keeper: it would copy a configuration a gate left.
            return None
        if self.keeper is None or self.keeper.settings != plugin.hold:
            first = self.keeper is None
            if self.keeper is not None:
                self.keeper.release(self._clock())
            # Made here, between gates: it copies the checkout's remote
            # settings into a repository of its own (hold.py).
            self.keeper = HoldKeeper(config.checkout, config.remote, config.instance,
                                     plugin.hold, self._log,
                                     repository=config.state_dir / "hold.git",
                                     store=config.store)
            if first and self.lease is not None:
                # Holds a previous run of this instance left (lease holder only).
                self.keeper.release_leftovers()
            self._copy_push_chain()
        if self.runner is None or self.runner.settings != plugin.gate or \
                self.runner.keeper is not self.keeper:
            self.runner = GateRunner(
                config.checkout, config.remote, config.landing_branch, plugin.gate, self.keeper,
                config.state_dir / "work", self._log, workspace_root=config.workspace_root,
                tick=self.tick, poll=self._poll)
            self.runner.managed_hooks = config.managed_hooks
            self.runner.store = config.store
            self.runner.signer = self.signer
            self.runner.push_hooks = self.push_hooks
            self.runner.gate_path = self.gate_path
            # The store's location from the queue's own configuration.
            self.runner.certificate_env = certificate_store_env(self._environ)
        self.runner.plugin_revision = self._plugin_revision
        self.runner.derived = plugin.derived
        return self.runner

    def _enrol(self, entries: Sequence[BranchEntry], now: datetime) -> None:
        """Enrol each registered branch's signing key in the queue's key
        store, for the certificate fast path (N5 (c): session keys,
        self-attested, audited). A revoked key stays revoked."""
        problems = []
        for item in entries:
            if item.key_id is None or item.public_key is None or item.state != "active":
                continue
            try:
                keystore.enrol(self.config.keys_path, item.key_id, item.public_key, item.branch,
                               item.session, now)
            except keystore.KeyStoreError as error:
                problems.append(f"the signing key of {item.branch} is not enrolled: {error}")
        self._events("key:", problems)

    def _fast_path(self, runner: GateRunner, plugin: Plugin, candidates: Sequence[Candidate],
                   sessions: Mapping[str, str], checks: CandidateChecks) -> FastLanding | None:
        """Land at most one candidate on the certificate fast path."""
        config = self.config
        self._phase("fast-path", int(self._clock()))
        try:
            protected = plugin_paths(config.checkout, self._plugin_revision or checks.revision,
                                     _plugin_commands(plugin))
        except gitcmd.GitError as error:
            self._events("fast:", [f"the fast path is off: cannot read the plug-in's files: "
                                   f"{error}"])
            return None
        fast = try_fast_path(
            config.checkout, config.remote, config.landing_branch,
            lambda: fetch_landing_tip(config.checkout, config.remote, config.landing_branch),
            candidates, sessions, plugin.gate, config.keys_path, checks,
            signer=self.signer,
            prepare=self._counted(runner, runner.prepare),
            land=lambda tip, base, facts: self._gate(runner, runner.land_verified,
                                                     facts)(tip, base),
            protected=protected,
            held=self._held_keys(),
        )
        self._events("fast:", fast.alerts)
        for branch, why in fast.passed_over:
            self._log(f"fast path: {branch} waits for a batch: {why}")
        return self._landed_unchecked(fast.landed)

    def _held_keys(self) -> frozenset[str]:
        """Keys that land nothing more without a check: behind a landing
        that awaits its audit, a parked one, or one that left the tip red
        or timing out."""
        return frozenset(key for item in [*self.state.fast_pending, *self.state.fast_held,
                                          *self._bad_landing()]
                         for key in item.get("key_ids", []))

    def _docs_lane(self, runner: GateRunner, plugin: Plugin, candidates: Sequence[Candidate],
                   sessions: Mapping[str, str], checks: CandidateChecks) -> FastLanding | None:
        """Land at most one docs-only candidate on the docs lane."""
        config = self.config
        self._phase("docs-lane", int(self._clock()))
        try:
            protected = plugin_paths(config.checkout, self._plugin_revision or checks.revision,
                                     _plugin_commands(plugin))
        except gitcmd.GitError as error:
            self._events("docs:", [f"the docs lane is off: cannot read the plug-in's files: "
                                   f"{error}"])
            return None
        docs = try_docs_lane(
            config.checkout, config.remote, config.landing_branch,
            lambda: fetch_landing_tip(config.checkout, config.remote, config.landing_branch),
            self.state.queue_tip,
            self.state.fast_unconfirmed is None and self.state.fast_bad_tip is None,
            candidates, sessions, plugin, config.keys_path, checks,
            signer=self.signer,
            prepare=self._counted(runner, runner.prepare),
            land=lambda tip, base, facts: self._gate(runner, runner.land_verified,
                                                     facts)(tip, base),
            protected=protected, held=self._held_keys(),
            refused=frozenset(self.state.docs_refused),
        )
        self._events("docs:", docs.alerts)
        for branch, why in docs.passed_over:
            self._log(f"docs lane: {branch} waits for a batch: {why}")
        self._prune_docs_refused()
        for branch, snapshot, why in docs.refused:
            # It goes to a batch from now on, so one candidate whose landing
            # keeps failing never holds the lane; its owner is told why.
            self.state.docs_refused.append((branch, snapshot))
            line = (f"{config.repo}: {branch} at {snapshot[:12]} did not land on the docs "
                    f"lane ({why}); it waits for a batch instead")
            self._log(line)
            if plugin.notify is not None and sessions.get(branch):
                delivery = send(plugin.notify, sessions[branch], line)
                if delivery.delivered_to is None:
                    self._log(f"could not tell {branch}: {'; '.join(delivery.errors)}")
        return self._landed_unchecked(docs.landed)

    def _prune_docs_refused(self) -> None:
        """Forget a refused docs candidate once its snapshot is no longer
        requested (landed, bounced, or replaced by a newer push), never
        merely because a round did not offer it to the lane."""
        live = set(self.state.arrivals)
        self.state.docs_refused = [pair for pair in self.state.docs_refused if pair in live]

    def _landed_unchecked(self, landed: FastLanding | None) -> FastLanding | None:
        """Keep the books of a landing no gate checked (the fast path's, or
        the docs lane's): its sample for the audit, and the tip it leaves,
        which no gate has passed."""
        if landed is None:
            return None
        self.state.strikes.landed([landed.snapshot])
        self.state.count(f"{landed.lane}_landings:{landed.key_class}")
        below = self.state.fast_unconfirmed
        if below is not None and self.state.fast_bad_tip is not None \
                and not any(item["merge"] == below["merge"] for item in self.state.fast_held):
            # The landing under this one left the tip red or timing out, and
            # its keys were held only while it was the tip's (a red tip that
            # was that landing itself revoked them already): keep them held
            # until the operator decides (the separate review).
            self.state.fast_held.append({"merge": below["merge"],
                                         "branch": below.get("branch", ""),
                                         "key_ids": list(below.get("key_ids", [])),
                                         "lane": below.get("lane", "fast")})
            self._alert(f"audit-parked:{below['merge']}",
                        f"the landing {below['merge'][:12]} of "
                        f"{below.get('branch') or 'an unknown branch'}, which no gate checked, "
                        f"left the landing tip {self.state.fast_bad_tip.get('kind')}, and a "
                        "landing went on top of it; its keys "
                        f"({self._key_owners(below.get('key_ids', []))}) stay held until "
                        f"the operator runs 'landing-queue fast-release "
                        f"{below['merge'][:12]}', or revokes them")
        self.state.queue_tip = landed.merge
        if landed.sampled:
            self.state.fast_pending.append({"merge": landed.merge, "branch": landed.branch,
                                            "key_ids": list(landed.key_ids),
                                            "at": int(self._clock()), "lane": landed.lane})
        # No gate has passed on the landing tip now: until one does, a red
        # gate on it checks the tip alone before bouncing anyone.
        self.state.fast_unconfirmed = {"merge": landed.merge, "branch": landed.branch,
                                       "key_ids": list(landed.key_ids), "lane": landed.lane}
        self.state.fast_bad_tip = None
        self.state.fast_waiting = []
        self._save()
        return landed

    def _audit_at(self, runner: GateRunner, commit: str) -> GateOutcome:
        """The check alone on ``commit``, under the plug-in ``commit``
        carries: a landing is judged by the plug-in it landed under, never
        by one a later batch changed (an external review). What confines
        it, the wrap, is the current plug-in's: the tree is untrusted, and
        an operator who tightened the wrap since meant every step. A
        plug-in that cannot be read there is the queue's error, never the
        tree's."""
        try:
            plugin = load_plugin(self.config.checkout, commit)
        except PluginError as error:
            return GateOutcome(QUEUE_ERROR, "plugin",
                               f"the plug-in at {commit[:12]} cannot be read: {error}")
        if plugin.gate.step is None:
            return GateOutcome(QUEUE_ERROR, "plugin",
                               f"the plug-in at {commit[:12]} has no gate step")
        judged = dataclasses.replace(plugin.gate, wrap=runner.settings.wrap)
        return runner.audit(commit, judged, plugin.derived)

    def _red_base(self, runner: GateRunner) -> Callable[[str], GateOutcome | None]:
        """For :func:`landing.land`: after a red or timed-out gate on
        ``base``, ``None`` when ``base`` is known green; otherwise the
        check's outcome on it alone.

        ``base`` is not known green while it holds a fast-path landing no
        gate has passed since (``fast_unconfirmed``). A red outcome there is
        the fast-path landing's: when ``base`` is that landing itself, its
        claim was false, and its keys are revoked as a red audit would, so
        an unsampled landing is caught too. Either way the owner is alerted,
        and nobody is bounced red on it until a landing passes its gate.
        A tip that times out alone is the fast-path landing's trouble, or
        the host's: nobody is judged on it, and the keys behind the landing
        are held, as for an audit the host failed, never revoked."""
        def red_base(base: str) -> GateOutcome | None:
            item = self.state.fast_unconfirmed
            config = self.config
            if item is None:
                return None
            try:
                if not _contains(config.checkout, base, item["merge"]):
                    return None
            except gitcmd.GitError:
                pass  # unknown: check the tip
            bad = self.state.fast_bad_tip
            if bad is not None and bad["tip"] == base:
                return GateOutcome(bad["kind"], "landing-tip",
                                   f"{config.landing_branch} at {base[:12]} was found "
                                   f"{bad['kind']} alone")
            self._phase("checking-tip", int(self._clock()))
            outcome = self._counted(runner, self._audit_at)(runner, base)
            if outcome.kind == CHECKED:
                if base == item["merge"] and self._audited(base):
                    self.state.count("fast_audits:passed")
                self._tip_confirmed()
                self._save()
                return outcome
            if outcome.kind == TIMEOUT:
                self.state.fast_bad_tip = {"tip": base, "kind": TIMEOUT}
                self._alert(f"red-tip:{base}",
                            f"{config.landing_branch} at {base[:12]} times out with no "
                            f"candidate merged; it holds the fast-path landing "
                            f"{item['merge'][:12]} of {item.get('branch') or 'an unknown branch'}"
                            f", which no gate checked. Its keys "
                            f"({', '.join(item.get('key_ids', [])) or 'none'}) are held, and "
                            f"no candidate is judged on this tip: {outcome.message}")
                self._save()
                return outcome
            if outcome.kind != RED:
                self._save()
                return outcome
            self.state.fast_bad_tip = {"tip": base, "kind": RED}
            revoked: list[str] = []
            problems = ""
            if base == item["merge"] and item.get("lane") == "docs":
                # A docs landing on a tip a gate had passed: held, not
                # revoked, as its audit would (an external review).
                self._hold_docs_keys(base, item.get("branch", ""), item.get("key_ids", []),
                                     "a gate on it was red, and so was its check alone")
                self._audited(base)
                self.state.count("fast_audits:failed")
            elif base == item["merge"]:
                because = (f"the fast-path landing {base} is red: a gate on it was red, and "
                           "so was its check alone")
                for key_id in item.get("key_ids", []):
                    try:
                        if keystore.revoke(config.keys_path, key_id, because,
                                           datetime.fromtimestamp(self._clock(),
                                                                  timezone.utc)) is not None:
                            revoked.append(key_id)
                    except keystore.KeyStoreError as error:
                        problems = f"; a key could not be revoked: {error}"
                self._audited(base)
                self.state.count("fast_audits:failed")
            self._alert(f"red-tip:{base}",
                        f"{config.landing_branch} at {base[:12]} is red with no candidate "
                        f"merged; it holds the fast-path landing {item['merge'][:12]} of "
                        f"{item.get('branch') or 'an unknown branch'}, which no gate checked. "
                        + ("Its keys are held. " if base == item["merge"]
                           and item.get("lane") == "docs" else
                           f"Revoked {', '.join(revoked) or 'no key'}{problems}. "
                           if base == item["merge"] else
                           "The tip has moved since, so no key is revoked. ")
                        + "No candidate is bounced red until one lands that fixes it: "
                        f"{outcome.message}")
            self._save()
            return outcome
        return red_base

    def _holds(self, descendant: str, ancestor: str) -> bool:
        """Whether ``descendant`` contains ``ancestor``; ``False`` when git
        cannot tell, which leaves the fast-path bookkeeping as it was."""
        try:
            return _contains(self.config.checkout, descendant, ancestor)
        except gitcmd.GitError:
            return False

    def _hold_docs_keys(self, merge: str, branch: str, key_ids: Sequence[str],
                        why: str) -> None:
        """Hold the keys behind a docs landing whose whole check failed,
        for the operator: a docs certificate claims only the docs check
        set, and a failing check outside it may read the docs too. Released
        with ``landing-queue fast-release``, or revoked by hand."""
        if not any(item["merge"] == merge for item in self.state.fast_held):
            self.state.fast_held.append({"merge": merge, "branch": branch,
                                         "key_ids": list(key_ids), "lane": "docs"})
        self._alert(f"audit-parked:{merge}",
                    f"the docs-lane landing {merge[:12]} of {branch or 'an unknown branch'} "
                    f"is red: {why}. Its keys ({self._key_owners(key_ids)}) are held, not "
                    "revoked: the failing check may be one outside the docs check set. "
                    f"Run 'landing-queue fast-release {merge[:12]}' to free them, or revoke "
                    "them")

    def _bad_landing(self) -> list[dict]:
        """The unconfirmed fast-path landing, while the tip holding it was
        found red or timing out: its keys land nothing more on the fast
        path (revoked when red, held when it timed out)."""
        item = self.state.fast_unconfirmed
        return [item] if item is not None and self.state.fast_bad_tip is not None else []

    def _audited(self, merge: str) -> bool:
        """Drop ``merge``'s audit sample, if it has one: it was checked."""
        kept = [item for item in self.state.fast_pending if item.get("merge") != merge]
        dropped = len(kept) != len(self.state.fast_pending)
        self.state.fast_pending[:] = kept
        return dropped

    def _tip_confirmed(self) -> None:
        """A gate passed on the landing tip: it is known green again."""
        self.state.fast_unconfirmed = None
        self.state.fast_bad_tip = None
        self.state.fast_waiting = []
        for key in [key for key in self.state.alerts if key.startswith("red-tip:")]:
            self._clear(key)

    def _not_waiting(self, candidates: list[Candidate], tip: str) -> list[Candidate]:
        """The candidates not already gated, with no verdict, on ``tip``
        found red or timing out alone: gating them again there tells
        nothing new, and a fix is gated sooner (an external review). They
        are gated again once the tip changes."""
        bad = self.state.fast_bad_tip
        if bad is None or bad["tip"] != tip:
            self.state.fast_waiting = []
            return candidates
        waiting = set(self.state.fast_waiting)
        kept = [c for c in candidates if (c.branch, c.snapshot) not in waiting]
        self.state.fast_waiting = [pair for pair in self.state.fast_waiting
                                   if pair in {(c.branch, c.snapshot) for c in candidates}]
        for c in candidates:
            if (c.branch, c.snapshot) in waiting:
                self._log(f"{c.branch} at {c.snapshot[:12]} waits: {self.config.landing_branch} "
                          f"at {tip[:12]} is {bad['kind']} alone, and it was gated there")
        return kept

    def _apply_releases(self, now: int) -> None:
        """Apply the operator's ``landing-queue fast-release`` requests: a
        parked landing leaves ``fast_held``, its keys free again, or goes
        back to the audit. Requests are files, so the running queue, the
        state file's only writer, applies them (an edit of the state file
        would be lost at its next save)."""
        directory = self.config.state_dir / RELEASES
        for release in read_releases(directory, self._log):
            matches = [item for item in self.state.fast_held
                       if item["merge"].startswith(release.merge)]
            if len(matches) != 1:
                self._log(f"fast-release {release.merge}: "
                          + ("no parked fast-path landing has that commit" if not matches
                             else "more than one parked landing matches; give more of it"))
            else:
                item = matches[0]
                self.state.fast_held.remove(item)
                self._clear(f"audit-parked:{item['merge']}")
                if release.audit:
                    self.state.fast_pending.append({
                        "merge": item["merge"], "branch": item.get("branch", ""),
                        "key_ids": list(item.get("key_ids", [])), "at": now, "tries": 0,
                        "host_tries": 0, "lane": item.get("lane", "fast")})
                self._log(f"fast-release {item['merge'][:12]}: the parked fast-path landing "
                          + ("goes back to the audit, its keys still held" if release.audit
                             else f"is released; its keys "
                                  f"({', '.join(item.get('key_ids', [])) or 'none'}) "
                                  "may land on the fast path again"))
            release.done()
        self._save()

    def _audit(self, runner: GateRunner, plugin: Plugin, now: datetime) -> None:
        """In idle time, audit one sampled fast-path landing (N5): run the
        check on it, and revoke the keys behind one that fails."""
        if not self.state.fast_pending or plugin.gate.step is None:
            return
        self._phase("auditing", int(self._clock()))
        lane = self.state.fast_pending[0].get("lane", "fast")
        try:
            audited = audit_one(self.state.fast_pending,
                                lambda merge: self._counted(runner, self._audit_at)(runner,
                                                                                     merge),
                                self.config.keys_path, now)
        except keystore.KeyStoreError as error:
            self._events("audit:", [f"the audit cannot revoke a key: {error}"])
            return
        if audited is None:
            self._events("audit:", [])
            return
        self._events("audit:", [
            f"the audit of the fast-path landing {audited.merge[:12]} got no answer from the "
            f"host ({audited.outcome.kind} {audited.outcome.detail}: "
            f"{audited.outcome.message}); it waits, and its keys stay held"]
            if audited.host_failed else [])
        what = "docs-lane landing" if lane == "docs" else "fast-path landing"
        if audited.held_docs:
            # A docs landing whose whole check failed, or never answered:
            # held, not revoked.
            self._hold_docs_keys(
                audited.merge, audited.branch, audited.key_ids,
                f"its audit failed the whole check: {audited.outcome.message}"
                if audited.outcome.kind == RED else
                f"its audit gave no answer {AUDIT_TRIES} times ({audited.outcome.kind} "
                f"{audited.outcome.detail}: {audited.outcome.message})")
        elif audited.parked:
            item = {"merge": audited.merge, "branch": audited.branch,
                    "key_ids": list(audited.key_ids), "lane": lane}
            self.state.fast_held.append(item)
            self._alert(f"audit-parked:{audited.merge}",
                        f"the audit of the {what} {audited.merge[:12]} of "
                        f"{audited.branch or 'an unknown branch'} ended in a host failure "
                        f"{HOST_TRIES} times ({audited.outcome.kind} "
                        f"{audited.outcome.detail}); it is no longer audited, and its keys "
                        f"({self._key_owners(audited.key_ids)}) land nothing more without a "
                        "check until the operator runs 'landing-queue fast-release "
                        f"{audited.merge[:12]}' (add --audit to audit it again), or revokes "
                        "them. A session whose key is held can still register a new key "
                        "pair")
        elif audited.given_up:
            self._alert(f"audit-given-up:{audited.merge}",
                        f"the audit of the {what} {audited.merge[:12]} gave no "
                        f"answer {AUDIT_TRIES} times ({audited.outcome.kind} "
                        f"{audited.outcome.detail}: {audited.outcome.message}); it is no "
                        f"longer audited, and the keys behind it are revoked "
                        f"({', '.join(audited.revoked) or 'none'})")
        kind = audited.outcome.kind
        self.state.count("fast_audits:" + ("passed" if kind == CHECKED else
                                            "failed" if kind == RED else
                                            "host-failed" if audited.host_failed else
                                            "no-answer"))
        if kind == CHECKED and self.state.fast_unconfirmed is not None \
                and self.state.fast_unconfirmed["merge"] == audited.merge:
            # The tip it left passed the check alone: known green again.
            self._tip_confirmed()
        if kind == RED and not audited.held_docs:
            self._alert(f"audit:{audited.merge}",
                        f"the audit of the {what} {audited.merge[:12]} failed its "
                        f"check; revoked {', '.join(audited.revoked) or 'no key'}: "
                        f"{audited.outcome.message}")
        self._save()

    def _key_owners(self, key_ids: Sequence[str]) -> str:
        """Each key id with the session that enrolled it, for an alert."""
        named = []
        for key_id in key_ids:
            try:
                key = keystore.find(self.config.keys_path, key_id)
            except keystore.KeyStoreError:
                key = None
            named.append(f"{key_id} of {key.session}" if key is not None and key.session
                         else key_id)
        return ", ".join(named) or "none"

    def _counted(self, runner: GateRunner, step: Callable) -> Callable:
        """``step`` (a regenerate-only or repair step), its steps and
        unleased steps counted into the metrics as a gate's are (Q13)."""
        def counted(*args):
            before_unleased, before_steps = runner.unleased_total, runner.steps_total
            try:
                return step(*args)
            finally:
                self.state.count("gate_unleased", runner.unleased_total - before_unleased)
                self.state.count("gate_steps", runner.steps_total - before_steps)
                self._save()
        return counted

    def _gate(self, runner: GateRunner,
              step: Callable[[str, str], GateOutcome] | None = None,
              extra: Mapping[str, str] | None = None,
              ) -> Callable[[str, str], GateOutcome]:
        """A gate of ``tip`` on ``base`` by ``step`` (a batch's gate, or a
        fast-path landing), kept in flight until its landing is recorded.
        ``extra`` is kept with it (a fast-path landing's facts), so a
        settle after a crash records the landing as it was."""
        step = step or runner.run

        def gate(tip: str, base: str) -> GateOutcome:
            now = self._clock()
            batch = {"tip": tip, "base": base, **(extra or {})}
            self.state.in_flight.append(batch)
            self._save()
            try:
                merged = _merges(self.config.checkout, base, tip)
            except gitcmd.GitError:
                merged = []
            self._status["gate"] = {"tip": tip, "base": base, "started_at": int(now),
                                    "candidates": [branch for branch, _ in merged]}
            self._phase("gating", int(now))
            before_unleased, before_steps = runner.unleased_total, runner.steps_total
            started = time.monotonic()
            outcome: GateOutcome | None = None
            try:
                outcome = step(tip, base)
                if outcome.detail == "signing":
                    # The queue could not sign its own commit: it alerts,
                    # though after candidate code it counts only as no
                    # verdict (which never stops the queue).
                    self._alert("signing", f"the queue could not sign its own commit "
                                           f"({outcome.kind}): {outcome.message}")
                if outcome.kind == LANDED and outcome.landed_tip:
                    # The derived paths were regenerated: the commit on the
                    # landing branch is the amended tip, which the settle
                    # looks for.
                    batch["tip"] = outcome.landed_tip
                return outcome
            finally:
                self.state.counters["gate_duration_seconds"] = int(time.monotonic() - started)
                self.state.count("gate_unleased", runner.unleased_total - before_unleased)
                self.state.count("gate_steps", runner.steps_total - before_steps)
                # A batch that landed stays in flight until its landing is
                # recorded, and so does one whose gate raised (the settle
                # checks the landing branch); one that did not land leaves.
                if outcome is not None and outcome.kind != LANDED and batch in \
                        self.state.in_flight:
                    self.state.in_flight.remove(batch)
                self._status["gate"] = None
                self._save()
        return gate

    def _check_stall(self, now: int) -> None:
        """Q9: a candidate waiting with no landing for longer than the
        plug-in's stall limit (an hour, or more for a longer gate)."""
        excluded = getattr(self, "_not_waiting_on_us", set())
        counted = [(b, s, a) for b, s, a in self._waiting if (b, s) not in excluded]
        if not counted:
            self._clear("stalled")
            return
        branch, snapshot, arrived = counted[0]
        since = max(int(arrived.timestamp()), self.state.last_landing_at or 0)
        # The plug-in in force now. A gate already running keeps the
        # settings it started with, so a plug-in change that shortens
        # gate.timeout mid-gate could alert early; the limit still exceeds
        # one whole gate of the new plug-in.
        limit = self.plugin.gate.stall_limit() if self.plugin else STALL_LIMIT
        if now - since >= limit:
            # Worded with the limit, not the time waited, so it is one alert
            # until it clears.
            self._alert("stalled", f"{branch} at {snapshot[:12]} has waited "
                        f"{_spoken_wait(limit)} or more with no landing")
        else:
            self._clear("stalled")

    # --- alerts, status, metrics, state -----------------------------------------

    def _alert(self, key: str, text: str) -> None:
        """Raise an alert: sent once, until it clears."""
        if key in self.state.alerts:
            return
        line = f"landing-queue {self.config.repo} ({self.config.instance} on {self.host}): {text}"
        self._log("ALERT " + line)
        if self.config.alert_to:
            # The plug-in in use, or one read but refused (one naming
            # another landing branch): either can deliver an alert.
            channel = self.plugin or self._read_plugin
            if channel is None:
                return  # no plug-in read yet: sent once one is
            notify: NotifySettings | None = channel.notify
            if notify is not None:
                delivery = send(notify, self.config.alert_to, line)
                if delivery.delivered_to is None:
                    self._log(f"the alert could not be delivered: {'; '.join(delivery.errors)}")
                    return  # tried again next round
        self.state.alerts[key] = int(self._clock())

    def _clear(self, key: str) -> None:
        if self.state.alerts.pop(key, None) is not None:
            self._log(f"alert cleared: {key}")

    def _events(self, prefix: str, lines: Sequence[str]) -> None:
        """Alerts for this round's lines; one that does not recur clears."""
        keys = {prefix + line for line in lines}
        for line in lines:
            self._alert(prefix + line, line)
        for key in [key for key in self.state.alerts if key.startswith(prefix)
                    and key not in keys]:
            self._clear(key)

    def _phase(self, phase: str, now: int) -> None:
        """Write the status record when what it says changed (a gate starts
        or ends, the waiting list, landings or bounces), and at least every
        :data:`STATUS_REFRESH` seconds; not for every phase of an idle
        round."""
        if self._status.get("phase") != phase:
            self._status["phase_since"] = now
        self._status.update(instance=self.config.instance, host=self.host, phase=phase)
        self._status.setdefault("gate", None)
        self._status.setdefault("waiting", [])
        # The batches in flight, for the next holder after a takeover.
        self._status["in_flight"] = [{"tip": b["tip"], "base": b["base"]}
                                     for b in self.state.in_flight]
        key = (phase == "gating", repr(self._status.get("in_flight")),
               repr(self._status.get("gate")),
               repr(self._status.get("waiting")), repr(self._status.get("landed")),
               repr(self._status.get("bounces")))
        if key == self._status_key and now - self._status_written < STATUS_REFRESH:
            return
        self._status["written_at"] = now
        try:
            write_status(self.store, self.config.repo, self._status)
            self._status_key, self._status_written = key, now
        except StoreError as error:
            self._log(f"cannot write the status record: {error}")

    def _write_metrics(self, now: int) -> None:
        """The policy's metrics, as a node_exporter textfile; written every
        round, whatever the round did."""
        path = self.config.metrics_file
        if path is None:
            return
        label = f'repo="{self.config.repo}"'
        counted = [(b, s, a) for b, s, a in self._waiting]
        oldest = min((int(a.timestamp()) for _, _, a in counted), default=now)
        last = self.state.last_landing_at
        metrics = [
            ("landing_queue_depth", "gauge", [(label, len(counted))]),
            ("landing_oldest_candidate_age_seconds", "gauge", [(label, now - oldest)]),
            ("landing_last_landed_age_seconds", "gauge",
             [(label, now - last)] if last is not None else []),
            ("landing_gate_duration_seconds", "gauge",
             [(label, self.state.counters.get("gate_duration_seconds", 0))]),
            ("landing_bounces_total", "counter",
             [(f'{label},reason="{key.split(":", 1)[1]}"', value)
              for key, value in sorted(self.state.counters.items())
              if key.startswith("bounces:")]),
            ("landing_fast_path_landings_total", "counter",
             [(f'{label},key_class="{key.split(":", 1)[1]}"', value)
              for key, value in sorted(self.state.counters.items())
              if key.startswith("fast_landings:")]),
            ("landing_docs_lane_landings_total", "counter",
             [(f'{label},key_class="{key.split(":", 1)[1]}"', value)
              for key, value in sorted(self.state.counters.items())
              if key.startswith("docs_landings:")]),
            ("landing_fast_path_audits_total", "counter",
             [(f'{label},result="{key.split(":", 1)[1]}"', value)
              for key, value in sorted(self.state.counters.items())
              if key.startswith("fast_audits:")]),
            ("landing_repairs_total", "counter",
             [(f'{label},result="{key.split(":", 1)[1]}"', value)
              for key, value in sorted(self.state.counters.items())
              if key.startswith("repairs:")]),
            ("landing_lease_reclaims_total", "counter",
             [(label, sum(v for k, v in self.state.counters.items()
                          if k.startswith("lease_reclaims:")))]),
            ("landing_gate_unleased_total", "counter",
             [(label, self.state.counters.get("gate_unleased", 0))]),
            ("landing_gate_steps_total", "counter",
             [(label, self.state.counters.get("gate_steps", 0))]),
            ("landing_landed_total", "counter", [(label, self.state.counters.get("landed", 0))]),
            ("landing_lease_held", "gauge", [(label, int(self.lease is not None))]),
            ("landing_alerts_active", "gauge", [(label, len(self.state.alerts))]),
            ("landing_hold_active", "gauge",
             [(label, int(bool(self.keeper and self.keeper.active)))]),
        ]
        text = []
        for name, kind, samples in metrics:
            text.append(f"# TYPE {name} {kind}")
            text += [f"{name}{{{labels}}} {value}" for labels, value in samples]
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_name(f".{path.name}.{os.getpid()}")
            temporary.write_text("\n".join(text) + "\n")
            os.replace(temporary, path)  # node_exporter never reads half a file
            self._clear("metrics")
        except OSError as error:
            self._alert("metrics", f"cannot write the metrics file {path}: {error}")

    def _save(self) -> None:
        save_state(self.state_path, self.state)


__all__ = ["ConfigError", "InstanceConfig", "MERGE_BUDGET", "MIN_LEASE_TTL", "Queue",
           "RoundReport", "judge_postponed", "sd_notify"]
