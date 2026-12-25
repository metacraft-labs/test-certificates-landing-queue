"""The root runner: runs one command of a gate attempt as the gate user.

This file is self-contained: it imports nothing of ``landing_queue``, only
Python's standard library. Root runs a root-owned copy of it with a Python
pinned by its store path and ``-I`` (no user site, no working directory on
``sys.path``, no ``PYTHON*`` variables), so root never runs the queue's
module code. It is the one program the queue's user may run as root, and
it takes nothing from its caller but its arguments, which it validates
itself.

Usage, through its root-owned launcher (the one path the sudo rule names,
which adds the first four words)::

    gaterun.py --config <file> --config-sha256 <hex> run <id>

The sudo rule allows exactly ``<launcher> run <id>``, the id matching
``^[0-9a-f]{40}-[0-9a-f]{32}$``; the runner refuses any other shape
itself as well. ``<id>`` is ``<40-hex tip>-<32-hex nonce>``, fresh for
each command. What to run is in ``<state dir>/commands/<id>.json``, which
the queue writes and root reads only after checking that the queue's user
alone can change it: exactly one command, of a **kind** the root-owned
configuration allows (``prepare``, ``pins``, ``regenerate``, ``check``,
``repair``, ``candidate-check``, ``pre-push``), with its argv. Root never
parses the plug-in's configuration; the argv is candidate code anyway,
and runs only as the gate user.

``prepare`` first looks, without following anything, at ``<gate
root>/attempt`` (an entry there that is not a directory of the gate user's
is recorded as a security event), runs the reset program as the gate user
(it makes ``attempt/`` again, empty), looks again, and then runs its argv
(the attempt's clones). Every other kind runs on what ``prepare`` laid out.

``pre-push`` is the queue's landing push's hook, run through the queue's
hook wrapper. git gives that hook its ref lines on standard input, which
sudo passes to the runner. For this kind alone, the runner reads them once:
at most :data:`MAX_REFS` bytes, every line ``<ref> <40 hex> <ref> <40
hex>``. Anything else refuses. It keeps them in the root-written
``<exchange>/refs/<id>``, the service's standard input, and removes that
file when the command ends. Every other kind's standard input is
``/dev/null``, and no other kind reads the runner's input.

Each command runs in a transient system service of its own, as the gate
user, in the sandbox the configuration describes (``InaccessiblePaths=``
for what the queue protects, the signing key always among them,
``ReadOnlyPaths=`` for its checkouts, writes only under ``<gate
root>/attempt``, and the hardening listed in :func:`service_argv`), with an
environment built from nothing. No value from a candidate, a remote or the
commands file is on systemd's command line: the command is ``env -i
<allow-list> <python> -I -S <exec program> <arguments file> <id>``, and the
root-written arguments file is read by the exec program, which runs exactly
the words it holds after checking that the file names ``<id>``.

When the service ends, the runner kills whatever is left in its cgroup,
then checks that no process of the gate user remains (by any of the four
uids of ``/proc/<pid>/status``), killing any it finds. Its outcome is a
root-written **verdict file**, ``<exchange>/verdict/<id>``, one line::

    landing-queue.gate-run.verdict.v1 <outcome> <kind> <status> <tip> <tree> <nonce> <args>

``<outcome>`` is ``passed`` (exit 0, nothing left), ``failed`` (another
exit status), ``leftover-killed`` or ``refused``; ``<status>`` is the exit
status or ``-``. ``<tip>`` and ``<nonce>`` are the id's, ``<tree>`` the
tree the commands file names, and ``<args>`` the sha256 of the arguments
file the command ran from (which names the id), or ``-``. The runner
never checks ``<tree>``: it echoes the queue's own claim, so the queue
can tell a verdict for this exact command from one for another tree of
the same tip; that the attempt really holds that tree is the queue's to
check, never the runner's. So a verdict is bound to the exact command,
tip and tree the queue asked about. The nonce makes each id fresh, never
reused, so no verdict can answer another call. It is NOT a secret from
the gate, which can read its id from its own unit name and arguments
file; nothing relies on the gate not knowing it, because only root can
write a verdict. The queue decides only from this file, never from the
runner's exit status or output, which candidate code can shape.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

#: The configuration's schema: it names the implementation that parses the
#: file. The format's key table is specified outside this code; the parser
#: mirrors it (_KEYS, _KIND_KEYS), and a test pins the two together.
SCHEMA = "test-certificates-landing-queue.gate-run.v1"
COMMANDS_SCHEMA = "landing-queue.gate-commands.v1"
VERDICT_SCHEMA = "landing-queue.gate-run.verdict.v1"
EVENT_SCHEMA = "landing-queue.gate-run.event.v1"
_ID = re.compile(r"(?P<tip>[0-9a-f]{40})-(?P<nonce>[0-9a-f]{32})")
_TREE = re.compile(r"[0-9a-f]{40}")
#: Every kind of command a gate runs; the configuration allows a subset.
COMMAND_KINDS = ("prepare", "pins", "regenerate", "check", "repair", "candidate-check",
                 "pre-push", "probe", "canary")
#: The kinds the runner defines itself; a configuration may not.
BUILT_IN_KINDS = ("canary",)
#: The canary's words: what a parser of command lines would change (a
#: variable, a specifier, a space, quotes). printf prints each on its line.
CANARY_WORDS = ("${HOME}", "$HOME", "%n", "a b", '"q"')
#: What the canary's service must print, byte for byte: the words once
#: from its ExecStartPre= and once from its main command.
CANARY_OUTPUT = ("".join(word + "\n" for word in CANARY_WORDS) * 2).encode()
#: A kind's program: a file in the Nix store, by its absolute path (no
#: shell, no PATH lookup).
#: A directory in the Nix store: a store path, or a directory below one.
_STORE_DIR = re.compile(r"/nix/store/[0-9a-z]{32}-[0-9A-Za-z+._-]+(?:/[0-9A-Za-z+._-]+)*")
_STORE_PROGRAM = re.compile(r"/nix/store/[0-9a-z]{32}-[0-9A-Za-z+._-]+(?:/[0-9A-Za-z+._-]+)+")
#: A character systemd or a line reader would treat specially: whitespace,
#: ``$``, ``%``, ``"``, ``\\``, a control character.
_SPECIAL = re.compile(r'[\s$%"\\\x00-\x1f\x7f]')
_MAX_CONFIG = 64 * 1024
#: The most bytes of ref lines a pre-push hook's standard input may hold.
MAX_REFS = 1024 * 1024
#: One of git's ref lines to a pre-push hook
#: (https://git-scm.com/docs/githooks#_pre_push): ``<local ref> <local
#: object> <remote ref> <remote object>``, each ref printable ASCII with no
#: space, each object 40 lower-case hex digits.
_REF_LINE = re.compile(rb"[!-~]+ [0-9a-f]{40} [!-~]+ [0-9a-f]{40}\n")
_MAX_COMMANDS = 1024 * 1024
#: The most paths a probe's commands file may name as the queue's.
_MAX_PROTECTED = 64
_MAX_ARGUMENTS = 1024 * 1024
#: Output copied from the service, in all; past it the rest is dropped.
OUTPUT_CAP = 16 * 1024 * 1024
_OUTCOMES = ("passed", "failed", "leftover-killed", "refused")
#: The nix daemon's socket: inaccessible unless the configuration says the
#: gate builds through it (and then the gate user must not be trusted).
NIX_DAEMON_SOCKET = "/nix/var/nix/daemon-socket"
#: The nix daemon's garbage-collector socket: hidden from every command,
#: when it exists (the gate builds, when it does, through the daemon's).
NIX_GC_SOCKET = "/nix/var/nix/gc-socket"
#: The nix root asks whether the daemon trusts the gate or the queue user:
#: the system's, as for the store-path check (a root-owned profile).
NIX = Path("/run/current-system/sw/bin/nix")
#: A nix command's whole environment, built from nothing, reading no user
#: configuration. Run as a user that does not own HOME (/var/empty), nix
#: falls back to the passwd home, and would read ~/.config/nix/nix.conf
#: there, plugin-files included: a file the queue user could have planted
#: while the switch was off. An empty NIX_USER_CONF_FILES names no file
#: (nix reads it in place of the XDG search), and every directory nix
#: derives from HOME is named as /var/empty, root's and empty.
_NIX_ENV = {"NIX_CONFIG": "experimental-features = nix-command", "HOME": "/var/empty",
            "LC_ALL": "C", "NIX_USER_CONF_FILES": "",
            **{key: "/var/empty" for key in (
                "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_CACHE_HOME", "XDG_DATA_HOME",
                "XDG_STATE_HOME", "NIX_CONFIG_HOME", "NIX_CACHE_HOME", "NIX_DATA_HOME",
                "NIX_STATE_HOME")}}
#: Where the host keeps most of its world-connectable sockets (nscd and
#: resolved, whose name lookups leave the host; the system bus, which
#: reaches privileged services). Every service but the probe gets an empty
#: file system here, into which only the sockets its kind names are bound.
RUN = "/run"
#: What every service but the probe cannot see at all, whatever the
#: configuration: an empty /run (TemporaryFileSystem=), a private /tmp and
#: /var/tmp (PrivateTmp=), a private /dev (PrivateDevices=, with an empty
#: /dev/shm), /home, /root and /run/user (ProtectHome=), and the kernel's
#: and the store's trees, where no socket is bound.
SANDBOX_HIDDEN = ("/run", "/tmp", "/var/tmp", "/dev", "/proc", "/sys", "/home", "/root",
                  "/nix/store")
#: One line of /proc/net/unix (net/unix/af_unix.c, unix_seq_show):
#: "%pK: %08X %08X %08X %04X %02X %5lu", then " " and the name when bound.
_UNIX_LINE = re.compile(rb"[0-9a-f]+: [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{4} "
                        rb"[0-9A-F]{2} +[0-9]+(?: (.+))?")
#: The programs root runs or hands the gate: each a /nix/store path.
_STORE_KEYS = ("python", "exec_program", "reset_program", "env_program", "systemd_run")
_PATH_KEYS = ("gate_root", "exchange", "state_dir", "python", "exec_program", "reset_program",
              "env_program", "systemd_run", "ssl_cert_file", "signing_key", "pinned_git_config")
_LIST_KEYS = ("path", "inaccessible", "read_only")
#: A kind's own table: its keys, exactly.
_KIND_KEYS = ("argv", "network", "sockets")
#: The keys a kind's table may leave out: ``sockets`` (none).
_KIND_OPTIONAL = ("sockets",)
_KEYS = {"schema": str, "gate_user": str, "gate_group": str, "gate_uid": int, "gate_gid": int,
         "queue_uid": int, "gate_timeout_seconds": int, "gate_memory_max": str,
         "nix_daemon": bool, "kinds": dict,
         **{key: str for key in _PATH_KEYS}, **{key: list for key in _LIST_KEYS}}
#: The slots a kind's argv template may hold, each a whole word ``{name}``,
#: and the shape a commands file's value must have. Nothing else of the
#: queue's reaches an argv: a compromised queue user can pick only these
#: values, never the program or its other words.
SLOTS = {
    "tip": re.compile(r"[0-9a-f]{40}"),
    "base": re.compile(r"[0-9a-f]{40}"),
    "tree": re.compile(r"[0-9a-f]{40}"),
    "index": re.compile(r"(?:0|[1-9][0-9]{0,3})"),
    "remote_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    "remote_url": re.compile(r"https://[a-z0-9.-]+(?:/[A-Za-z0-9._-]+)+"),
}
_SLOT_WORD = re.compile(r"\{(?P<name>[a-z_]+)\}")


class GateRunError(Exception):
    """The runner refuses: its arguments, its configuration, the commands
    file or the host is not as it must be. The message never holds a
    value from a candidate."""


# --- What both sides parse ------------------------------------------------
# The queue writes the id and the commands file and reads the verdict; the
# runner reads the first two and writes the third. Each side has its own
# parser (the runner imports nothing of the queue's); a test holds each
# pair to the same behaviour on the same inputs.


def parse_id(text: str) -> tuple[str, str]:
    """``(tip, nonce)`` of a command id.

    Raises:
        GateRunError: it is not ``<40 hex>-<32 hex>``, lower case.
    """
    found = _ID.fullmatch(text)
    if found is None:
        raise GateRunError("the id must be <40-hex tip>-<32-hex nonce>")
    return found.group("tip"), found.group("nonce")


def verdict_line(outcome: str, kind: str, status: int | None, tip: str, tree: str,
                 nonce: str, arguments: str = "-") -> str:
    """The verdict file's one line, newline-ended."""
    if outcome not in _OUTCOMES or kind not in COMMAND_KINDS \
            or (arguments != "-" and re.fullmatch(r"[0-9a-f]{64}", arguments) is None):
        raise GateRunError("not a verdict")
    shown = "-" if status is None else str(status)
    return f"{VERDICT_SCHEMA} {outcome} {kind} {shown} {tip} {tree} {nonce} {arguments}\n"


# --- Trusted reads --------------------------------------------------------


def _chain_problems(path: Path, owners: tuple[int, ...]) -> list[str]:
    """Every directory above ``path`` is a real directory of a trusted owner
    that its group and others cannot write, unless it is sticky and the
    entry below it is a trusted owner's."""
    problems = []
    child = Path(os.path.abspath(path))
    for directory in child.parents:
        try:
            info = os.lstat(directory)
        except OSError as error:
            problems.append(f"cannot read {directory}: {error}")
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            problems.append(f"{directory} is not a real directory")
        elif info.st_uid not in owners:
            problems.append(f"{directory} is owned by uid {info.st_uid}, not a trusted owner")
        elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            sticky_safe = False
            if info.st_mode & stat.S_ISVTX:
                try:
                    sticky_safe = os.lstat(child).st_uid in owners
                except OSError:
                    sticky_safe = False
            if not sticky_safe:
                problems.append(f"{directory} is writable by its group or others")
        child = directory
    return problems


def read_trusted(path: Path, *, owners: tuple[int, ...], parents: tuple[int, ...],
                 modes: tuple[int, ...], limit: int, sha256: str | None = None) -> bytes:
    """A file only a trusted owner can change: a clean parent chain (owned
    by ``parents``), one no-follow non-blocking open, a regular file of an
    owner in ``owners`` with one of ``modes`` exactly and one link, the
    same inode afterwards, not over ``limit`` bytes and (when given) hashing
    to ``sha256``.

    Raises:
        GateRunError: any check fails.
    """
    problems = _chain_problems(path, parents)
    if problems:
        raise GateRunError(f"{path}: " + "; ".join(problems))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise GateRunError(f"cannot open {path} without following a link: {error}") from error
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise GateRunError(f"{path} is not a regular file")
        if before.st_uid not in owners:
            raise GateRunError(f"{path} is owned by uid {before.st_uid}, not a trusted owner")
        if stat.S_IMODE(before.st_mode) not in modes:
            raise GateRunError(f"{path} has mode {stat.S_IMODE(before.st_mode):04o}")
        if before.st_nlink != 1:
            raise GateRunError(f"{path} has {before.st_nlink} links")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise GateRunError(f"{path} is larger than {limit} bytes")
            chunks.append(chunk)
        data = b"".join(chunks)
        after = os.fstat(fd)
        named = os.lstat(path)
    finally:
        os.close(fd)
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) \
            or (named.st_ino, named.st_dev) != (before.st_ino, before.st_dev):
        raise GateRunError(f"{path} changed while it was read")
    if sha256 is not None and not hmac.compare_digest(hashlib.sha256(data).hexdigest(),
                                                      sha256.lower()):
        raise GateRunError(f"{path} does not hash to its pinned sha256")
    return data


# --- The configuration ----------------------------------------------------


@dataclass(frozen=True)
class KindSpec:
    """What a kind of command may be: its argv template (an absolute
    program, words and whole-word ``{slot}`` placeholders), the slots its
    commands file must fill, and the networks it may reach (none: a
    network namespace of its own)."""

    argv: tuple[str, ...]
    slots: frozenset[str]
    network: tuple[str, ...]
    #: The Unix sockets of the host the kind may reach, by path: under
    #: ``/run`` each is bound into the service's empty ``/run``; elsewhere
    #: each is left visible to this kind (and hidden from the others).
    sockets: tuple[str, ...] = ()


def _never_allowed():
    import ipaddress

    return tuple(ipaddress.ip_network(n) for n in (
        "127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128", "::ffff:0:0/96"))


#: What no kind's network may overlap: the host's loopback, the
#: unspecified addresses (which reach the host), and IPv4-mapped IPv6
#: (which can spell either).
_NEVER_ALLOWED = _never_allowed()
#: The widest prefix a kind may name, by IP version: a few prefixes must
#: never add up to all of the internet (0.0.0.0/1 with 128.0.0.0/1).
_SHORTEST_PREFIX = {4: 8, 6: 16}


def _parse_kind(kind: str, table: object) -> KindSpec:
    import ipaddress

    if kind not in COMMAND_KINDS:
        raise GateRunError(f"kinds names an unknown kind {kind!r}")
    if kind in BUILT_IN_KINDS:
        raise GateRunError(f"kinds.{kind} is the runner's own: a configuration cannot define it")
    required = set(_KIND_KEYS) - set(_KIND_OPTIONAL)
    if not isinstance(table, dict) or not required <= set(table) <= set(_KIND_KEYS):
        raise GateRunError(f"kinds.{kind} must hold {' and '.join(sorted(required))}, and "
                           f"may hold {' and '.join(_KIND_OPTIONAL)}, nothing else")
    argv, network = table["argv"], table["network"]
    if not isinstance(argv, list) or not argv or not all(isinstance(w, str) for w in argv):
        raise GateRunError(f"kinds.{kind}.argv must be a list of words")
    if _STORE_PROGRAM.fullmatch(argv[0]) is None or ".." in argv[0].split("/"):
        raise GateRunError(f"kinds.{kind}.argv's program must be a /nix/store path")
    slots = set()
    for word in argv:
        if not word or _SPECIAL.search(word):
            raise GateRunError(f"kinds.{kind}.argv holds an empty word or a special character")
        if "{" in word or "}" in word:
            found = _SLOT_WORD.fullmatch(word)
            if found is None or found.group("name") not in SLOTS:
                raise GateRunError(f"kinds.{kind}.argv: a slot is a whole word naming one of "
                                   f"{', '.join(SLOTS)}")
            slots.add(found.group("name"))
    if not isinstance(network, list) or not all(isinstance(n, str) for n in network):
        raise GateRunError(f"kinds.{kind}.network must be a list of address prefixes")
    for prefix in network:
        try:
            parsed = ipaddress.ip_network(prefix, strict=True)
        except ValueError as error:
            raise GateRunError(f"kinds.{kind}.network: {prefix!r} is not an address "
                               "prefix") from error
        if str(parsed) != prefix:
            raise GateRunError(f"kinds.{kind}.network: {prefix!r} must be written canonically")
        if any(parsed.overlaps(n) for n in _NEVER_ALLOWED if n.version == parsed.version):
            raise GateRunError(f"kinds.{kind}.network: {prefix!r} reaches the host itself "
                               "(loopback, unspecified or IPv4-mapped addresses)")
        if parsed.prefixlen < _SHORTEST_PREFIX[parsed.version]:
            raise GateRunError(f"kinds.{kind}.network: {prefix!r} is wider than "
                               f"/{_SHORTEST_PREFIX[parsed.version]}: name the hosts the "
                               "kind needs, never a share of the internet")
    sockets = table.get("sockets", [])
    if not isinstance(sockets, list) or not all(isinstance(item, str) for item in sockets) \
            or ("sockets" in table and not sockets) or len(set(sockets)) != len(sockets):
        raise GateRunError(f"kinds.{kind}.sockets must be a non-empty list of distinct paths "
                           "(leave it out for none)")
    for item in sockets:
        _plain_path(item, f"kinds.{kind}.sockets")
        if item.count("/") < 2:
            raise GateRunError(f"kinds.{kind}.sockets: {item} names a top directory, not a "
                               "socket")
    return KindSpec(tuple(argv), frozenset(slots), tuple(network), tuple(sockets))


@dataclass(frozen=True)
class Config:
    gate_user: str
    gate_group: str
    gate_uid: int
    gate_gid: int
    queue_uid: int
    gate_root: Path
    exchange: Path
    state_dir: Path
    python: Path
    exec_program: Path
    reset_program: Path
    env_program: Path
    systemd_run: Path
    ssl_cert_file: Path
    signing_key: Path
    pinned_git_config: Path
    path: tuple[str, ...]
    inaccessible: tuple[str, ...]
    read_only: tuple[str, ...]
    kinds: dict[str, "KindSpec"]
    nix_daemon: bool
    gate_timeout_seconds: int
    gate_memory_max: str

    @property
    def attempt_dir(self) -> Path:
        return self.gate_root / "attempt"


def _plain_path(value: str, key: str) -> str:
    """An absolute, normalized path holding nothing systemd, ``env`` or a
    line reader would treat specially."""
    if not value.startswith("/") or os.path.normpath(value) != value or "//" in value \
            or _SPECIAL.search(value) or "=" in value:
        raise GateRunError(f"{key} must be an absolute, normalized path with no whitespace, "
                           "'$', '%', '\"', '\\\\', '=' or control character")
    return value


def parse_config(data: bytes) -> Config:
    """The configuration file, as strict TOML: every key present, none
    other, each of its type; every path plain; every kind known.

    Raises:
        GateRunError: naming the key.
    """
    try:
        table = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise GateRunError(f"the configuration is not TOML: {error}") from error
    for key in table:
        if key not in _KEYS:
            raise GateRunError(f"the configuration has an unknown key {key}")
    for key, kind in _KEYS.items():
        if key not in table:
            raise GateRunError(f"the configuration lacks {key}")
        value = table[key]
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            raise GateRunError(f"the configuration's {key} must be a {kind.__name__}")
    if table["schema"] != SCHEMA:
        raise GateRunError(f"the configuration's schema must be {SCHEMA}")
    for key in ("gate_user", "gate_group"):
        if re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", table[key]) is None:
            raise GateRunError(f"{key} must be a plain user or group name")
    for key in ("gate_uid", "gate_gid", "queue_uid"):
        if table[key] <= 0:
            raise GateRunError(f"{key} must not be root's")
    if table["gate_uid"] == table["queue_uid"]:
        raise GateRunError("the gate user must not be the queue's user")
    if not 0 < table["gate_timeout_seconds"] <= 86400:
        raise GateRunError("gate_timeout_seconds must be between 1 and 86400")
    if re.fullmatch(r"[1-9][0-9]{0,12}[KMGT]?", table["gate_memory_max"]) is None:
        raise GateRunError("gate_memory_max must be a MemoryMax= size such as 8G")
    for key in _PATH_KEYS:
        _plain_path(table[key], key)
    for key in _STORE_KEYS:
        # What root runs, or hands the gate to run, is pinned by its store
        # path: nobody can change a store path's content in place. A ".."
        # that would climb out of the store is already refused above: every
        # store key is a path key, and a path must be normalized.
        if _STORE_PROGRAM.fullmatch(table[key]) is None:
            raise GateRunError(f"{key} must be a program in /nix/store")
    for key in _LIST_KEYS:
        if not all(isinstance(item, str) for item in table[key]):
            raise GateRunError(f"{key} must be a list of strings")
        for item in table[key]:
            _plain_path(item, key)
    if not table["path"]:
        raise GateRunError("path must name at least one directory")
    for item in table["path"]:
        # /run is an empty file system in each service, and only a store
        # path cannot change in place.
        if _STORE_DIR.fullmatch(item) is None:
            raise GateRunError(f"path: {item} is not a directory in /nix/store")
    if not table["kinds"]:
        raise GateRunError(f"kinds must define some of {', '.join(COMMAND_KINDS)}")
    kinds = {kind: _parse_kind(kind, spec) for kind, spec in table["kinds"].items()}
    # The canary runs printf from the pinned coreutils that gives env.
    kinds["canary"] = KindSpec(
        (str(Path(table["env_program"]).parent / "printf"), "%s\\n", *CANARY_WORDS),
        frozenset(), ())
    config = Config(
        gate_user=table["gate_user"], gate_group=table["gate_group"],
        gate_uid=table["gate_uid"], gate_gid=table["gate_gid"], queue_uid=table["queue_uid"],
        **{key: Path(table[key]) for key in _PATH_KEYS},
        path=tuple(table["path"]), inaccessible=tuple(table["inaccessible"]),
        read_only=tuple(table["read_only"]), kinds=kinds,
        nix_daemon=table["nix_daemon"],
        gate_timeout_seconds=table["gate_timeout_seconds"],
        gate_memory_max=table["gate_memory_max"])
    # A kind never names what the queue protects, or the nix daemon's
    # socket, which only nix_daemon opens (for every kind at once).
    closed = [*protected_paths(config), *unwritable_paths(config), NIX_DAEMON_SOCKET]
    for kind, spec in kinds.items():
        for item in spec.sockets:
            if any(_under(item, path) for path in closed):
                raise GateRunError(f"kinds.{kind}.sockets: {item} is something the queue "
                                   "protects, or the nix daemon's socket")
    return config


def _under(path: str, top: str) -> bool:
    """Whether ``path`` is ``top`` or below it, by whole components."""
    return path == top or path.startswith(top.rstrip("/") + "/")


# --- The commands file ----------------------------------------------------


@dataclass(frozen=True)
class Command:
    id: str
    kind: str
    tree: str
    #: The kind's argv, its slots filled.
    argv: tuple[str, ...]
    #: The working directory, relative to the attempt directory.
    cwd: str
    #: The probe's only: the paths the queue says it protects, which the
    #: configuration must cover (:func:`uncovered`).
    protected: tuple[str, ...] = ()


def parse_commands(data: bytes, command_id: str, kinds: dict[str, KindSpec]) -> Command:
    """The commands file, strictly: its schema, this id, one command of a
    kind the configuration defines, the tree being gated, a value of its
    shape for exactly each slot of the kind's template, and a working
    directory relative to the attempt directory. The argv is the
    configuration's template with those values; nothing else of the
    file's reaches it.

    Raises:
        GateRunError: anything else.
    """
    try:
        table = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise GateRunError(f"the commands file is not JSON: {error}") from error
    keys = {"schema", "id", "kind", "tree", "slots", "cwd"}
    if isinstance(table, dict) and table.get("kind") == "probe":
        keys.add("protected")
    if not isinstance(table, dict) or set(table) != keys:
        raise GateRunError("the commands file must hold exactly schema, id, kind, tree, slots "
                           "and cwd, and the probe's also protected")
    if table["schema"] != COMMANDS_SCHEMA:
        raise GateRunError(f"the commands file's schema must be {COMMANDS_SCHEMA}")
    if table["id"] != command_id:
        raise GateRunError("the commands file is another command's")
    spec = kinds.get(table["kind"]) if isinstance(table["kind"], str) else None
    if spec is None:
        raise GateRunError("the command's kind is not one the configuration defines")
    if not isinstance(table["tree"], str) or _TREE.fullmatch(table["tree"]) is None:
        raise GateRunError("the commands file's tree must be 40 lower-case hex digits")
    slots, cwd = table["slots"], table["cwd"]
    if not isinstance(slots, dict) or set(slots) != spec.slots:
        raise GateRunError(f"the command must fill exactly the slots "
                           f"{', '.join(sorted(spec.slots)) or '(none)'}")
    for name, value in slots.items():
        if not isinstance(value, str) or SLOTS[name].fullmatch(value) is None:
            raise GateRunError(f"the slot {name} does not have its shape")
    argv = tuple(slots[found.group("name")] if (found := _SLOT_WORD.fullmatch(word)) else word
                 for word in spec.argv)
    if not isinstance(cwd, str) or cwd.startswith("/") or _SPECIAL.search(cwd) \
            or ".." in cwd.split("/") or (cwd and os.path.normpath(cwd) != cwd):
        raise GateRunError("the command's cwd must be a plain relative path")
    protected = table.get("protected", [])
    if not isinstance(protected, list) or len(protected) > _MAX_PROTECTED or not all(
            isinstance(path, str) and path.startswith("/") and os.path.normpath(path) == path
            and not _SPECIAL.search(path) for path in protected):
        raise GateRunError(f"the probe's protected paths must be at most {_MAX_PROTECTED} "
                           "absolute, normalized paths with no special character")
    return Command(command_id, table["kind"], table["tree"], argv, cwd, tuple(protected))


def uncovered(protected: tuple[str, ...], config: Config) -> list[str]:
    """The queue's protected paths the configuration does not cover. One is
    covered when it is a closed path (:func:`protected_paths`) or below
    one, compared by whole components, or it is the pinned git
    configuration (:func:`unwritable_paths`). The queue knows its own paths
    (home, store clone, instance file) and the runner does not, so a
    configuration that leaves one out is found here, not trusted."""
    closed = [Path(path) for path in protected_paths(config)]
    exact = set(unwritable_paths(config))
    return [path for path in protected
            if path not in exact
            and not any(Path(path) == root or root in Path(path).parents for root in closed)]


# --- The host ---------------------------------------------------------------


@dataclass
class Host:
    """What the runner does to the host, gathered so a test can stand in
    for root and systemd. The defaults are the real host."""

    #: Owners trusted for root-owned files (root only, really).
    root_owners: tuple[int, ...] = (0,)
    #: Runs the service; returns its exit status and copies its output.
    run_service: Callable[[list[str], int], int] | None = None
    #: The service's cgroup directory, by unit name.
    cgroup_root: Path = Path("/sys/fs/cgroup/system.slice")
    proc: Path = Path("/proc")
    #: Kills a process if it is still one of the uid's: ``(pid, uid)``.
    kill: Callable[[int, int], None] = None  # type: ignore[assignment]
    sleep: Callable[[float], None] = time.sleep
    #: The uid that stands on disk for a configured uid (tests only: one
    #: account plays the queue's and the gate's user). Empty for real.
    uid_map: dict[int, int] = field(default_factory=dict)
    #: Runs the service and returns its exit status and its output (the
    #: canary's, which the runner compares); None is the real one.
    run_capturing: Callable[[list[str], int], tuple[int, bytes, bytes]] | None = None
    #: Where systemd-logind records the users that linger.
    linger_dir: Path = Path("/var/lib/systemd/linger")
    #: Where the gate user's lock is: a root directory every instance's
    #: runner shares.
    lock_dir: Path = Path("/run")
    #: Runs a nix command, as root (``None``) or as a uid with its groups;
    #: its exit status and standard output.
    run_nix: Callable[[list[str], "int | None"], tuple[int, bytes]] = None  # type: ignore[assignment]
    #: A uid's user name, and a group's members (primary and
    #: supplementary), from the system's databases.
    user_name: Callable[[int], str] = None  # type: ignore[assignment]
    group_members: Callable[[str], set] = None  # type: ignore[assignment]
    #: The host's POSIX shared-memory folder, which the runner sweeps of
    #: the gate user's entries before each command.
    shm_dir: Path = Path("/dev/shm")
    #: Every network namespace's Unix socket table (:func:`unix_socket_tables`).
    socket_tables: Callable[[], list[bytes]] = None  # type: ignore[assignment]
    #: What the sandbox hides from every service but the probe.
    hidden_roots: tuple[str, ...] = SANDBOX_HIDDEN
    #: The kernel's Landlock ABI (:func:`kernel_landlock_abi`).
    landlock_abi: Callable[[], int] = None  # type: ignore[assignment]
    #: Reads at most that many bytes of the runner's standard input (the
    #: pre-push hook's, through sudo).
    read_input: Callable[[int], bytes] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.kill is None:
            proc = self.proc
            self.kill = lambda pid, uid: kill_if_uid(proc, pid, uid)
        if self.run_nix is None:
            self.run_nix = run_nix_as
        if self.read_input is None:
            self.read_input = _read_input
        if self.user_name is None:
            self.user_name = _user_name
        if self.group_members is None:
            self.group_members = _group_members
        if self.landlock_abi is None:
            self.landlock_abi = kernel_landlock_abi
        if self.socket_tables is None:
            proc = self.proc
            self.socket_tables = lambda: unix_socket_tables(proc)

    def on_disk(self, uid: int) -> int:
        return self.uid_map.get(uid, uid)


def run_nix_as(argv: list[str], uid: int | None) -> tuple[int, bytes]:
    """Run a nix command with an environment built from nothing, as root or
    as ``uid`` with its primary and supplementary groups, from ``/``; its
    exit status and standard output. One that cannot start or runs past a
    minute gives status -1."""
    import pwd

    options: dict = {}
    if uid is not None:
        entry = pwd.getpwuid(uid)
        options = {"user": uid, "group": entry.pw_gid,
                   "extra_groups": os.getgrouplist(entry.pw_name, entry.pw_gid)}
    try:
        done = subprocess.run(argv, env=dict(_NIX_ENV), stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60, cwd="/", **options)
    except (OSError, subprocess.SubprocessError):
        return -1, b""
    return done.returncode, done.stdout


def _user_name(uid: int) -> str:
    import pwd

    return pwd.getpwuid(uid).pw_name


def _group_members(group: str) -> set:
    """Every user in ``group``: its listed members, and the users whose
    primary group it is."""
    import grp
    import pwd

    try:
        entry = grp.getgrnam(group)
    except KeyError:
        return set()
    return set(entry.gr_mem) | {user.pw_name for user in pwd.getpwall()
                                if user.pw_gid == entry.gr_gid}


#: The Landlock ABI the exec program's scope needs (signals and abstract
#: Unix sockets, Linux 6.12).
LANDLOCK_SCOPE_ABI = 6


def kernel_landlock_abi() -> int:
    """The kernel's Landlock ABI version (landlock_create_ruleset with
    LANDLOCK_CREATE_RULESET_VERSION; the same call number on every
    architecture); negative when it has none."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))


def unix_socket_tables(proc: Path) -> list[bytes]:
    """``/proc/<pid>/net/unix`` once for each network namespace a process
    is in: each namespace lists only its own sockets, and a socket bound in
    any of them may have a path the gate sees. A process gone while it is
    read is passed over; its namespace is read through another."""
    tables, seen = [], set()
    try:
        entries = sorted((e for e in os.listdir(proc) if e.isdigit()), key=int)
    except OSError as error:
        raise GateRunError(f"cannot list {proc}: {error}") from error
    for pid in entries:
        try:
            namespace = os.readlink(proc / pid / "ns" / "net")
        except OSError:
            continue
        if namespace in seen:
            continue
        try:
            with open(proc / pid / "net" / "unix", "rb") as table:
                data = table.read()
        except OSError:
            continue
        seen.add(namespace)
        tables.append(data)
    return tables


def unix_socket_paths(tables: list[bytes]) -> list[str]:
    """The path of every bound path socket in ``tables``, read strictly:
    each line as the kernel writes it, or the table refuses. Abstract
    names ("@...") and unbound sockets have no path (the exec program's
    Landlock scope covers the abstract ones).

    A path holding a newline splits its line; the rest is no line of the
    kernel's form, so such a table refuses rather than hides it.

    Raises:
        GateRunError: a line not of the kernel's form, or a relative path
            (bound relative to a directory the table does not say).
    """
    if not tables:
        raise GateRunError("no Unix socket table could be read")
    paths = []
    for data in tables:
        if not data.endswith(b"\n"):
            raise GateRunError("a Unix socket table does not end with a newline")
        lines = data[:-1].split(b"\n")
        if not lines[0].startswith(b"Num "):
            raise GateRunError("a Unix socket table has no header")
        for line in lines[1:]:
            match = _UNIX_LINE.fullmatch(line)
            if match is None:
                raise GateRunError(f"a Unix socket table line is not the kernel's: {line[:120]!r}")
            name = match.group(1)
            if name is None or name.startswith(b"@"):
                continue
            path = os.fsdecode(name)
            if not path.startswith("/"):
                raise GateRunError(f"a Unix socket is bound at a relative path, {path!r}: "
                                   "where it is cannot be told")
            paths.append(path)
    return paths


def exposed_sockets(config: Config, kind: str, paths: list[str],
                    hidden_roots: tuple[str, ...]) -> list[str]:
    """The sockets of ``paths`` that a command of ``kind`` could reach and
    its configuration does not allow: each judged where it really is (its
    path resolved as root sees it), passed over when it is no socket now,
    and allowed when it is under what the service hides
    (``hidden_roots``, its ``InaccessiblePaths=``), under the gate root
    (the gate's own), named by the kind, or the nix daemon's when the gate
    builds through it."""
    def real(path: str) -> str:
        return os.path.realpath(path)

    hidden = [*hidden_roots, str(config.gate_root),
              *(item.lstrip("-") for item in service_inaccessible(config, kind))]
    hidden += [real(item) for item in hidden]
    named = set(config.kinds[kind].sockets)
    if config.nix_daemon:
        named.add(NIX_DAEMON_SOCKET + "/socket")
    named |= {real(item) for item in named}
    exposed = []
    for path in paths:
        where = real(path)
        try:
            if not stat.S_ISSOCK(os.lstat(where).st_mode):
                continue
        except OSError:
            continue
        if where in named or any(_under(where, top) for top in hidden):
            continue
        if where not in exposed:
            exposed.append(where)
    return exposed


def sweep_sockets(config: Config, kind: str, host: Host) -> None:
    """Refuse the command unless every Unix socket bound on the host that
    it could see is hidden from it or named by its kind (:func:`exposed_sockets`).

    Raises:
        GateRunError: naming each socket, or the table that cannot be read.
    """
    exposed = exposed_sockets(config, kind, unix_socket_paths(host.socket_tables()),
                              host.hidden_roots)
    if exposed:
        raise GateRunError(f"the gate could reach these Unix sockets: {', '.join(exposed)} "
                           f"(add each to inaccessible, or name it in kinds.{kind}.sockets)")


def sweep_shm(config: Config, host: Host) -> list[str]:
    """Remove every entry of the gate user's in the host's ``/dev/shm``,
    which the services do not see but the gate user may have written there
    some other way (and which systemd's ``RemoveIPC=`` clears only when a
    service of the user's stops): nothing of an earlier command's waits
    there for the next. Entries are judged by ``lstat`` and removed without
    following a link, folders through descriptors (``shutil.rmtree``'s
    symlink-attack-safe walk); others' entries are kept. The names removed.

    Raises:
        GateRunError: the folder cannot be read, or an entry not removed.
    """
    import shutil

    uid = host.on_disk(config.gate_uid)
    removed = []
    try:
        entries = list(os.scandir(host.shm_dir))
    except OSError as error:
        raise GateRunError(f"cannot read {host.shm_dir}: {error}") from error
    for entry in entries:
        try:
            info = entry.stat(follow_symlinks=False)
            if info.st_uid != uid:
                continue
            if stat.S_ISDIR(info.st_mode):
                shutil.rmtree(entry.path)
            else:
                os.unlink(entry.path)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise GateRunError(f"cannot remove the gate user's {entry.path}: {error}") from error
        removed.append(entry.name)
    return removed


def nix_trust_problems(config: Config, host: Host) -> list[str]:
    """Why the nix daemon may let the gate user or the queue user add store
    paths unsigned, which would break the store-path pin of everything
    root runs; empty when it may not. The running daemon is asked as each
    user (``nix store info --store daemon --json``: its ``trusted`` must be
    ``false``, or ``0``, which nix before 2.34 prints for the same answer), and the configuration is read as a second check: no
    ``trusted-users`` entry may match either user (``*`` matches everyone,
    ``@group`` its members), and ``require-sigs`` must be ``true``. A check
    that cannot run is a problem."""
    problems = []
    users = {}
    for uid in (config.gate_uid, config.queue_uid):
        try:
            users[uid] = host.user_name(uid)
        except KeyError:
            problems.append(f"uid {uid} has no user")
            continue
        status, out = host.run_nix([str(NIX), "store", "info", "--store", "daemon", "--json"],
                                   uid)
        try:
            trusted = json.loads(out.decode("utf-8")).get("trusted") if status == 0 else None
        except (UnicodeDecodeError, ValueError, AttributeError):
            trusted = None
        # false, or the 0 nix before 2.34 prints for its enum; never 0.0,
        # "0" or null. bool is an int subclass, so True must not pass as 1.
        distrusted = trusted is False or (type(trusted) is int and trusted == 0)
        if not distrusted:
            problems.append(f"the nix daemon does not say it distrusts {users[uid]} "
                            f"(nix store info exit {status}, trusted {trusted!r})")
    status, out = host.run_nix([str(NIX), "config", "show", "--json"], None)
    try:
        settings = json.loads(out.decode("utf-8")) if status == 0 else None
        entries = settings["trusted-users"]["value"]
        require_sigs = settings.get("require-sigs", {}).get("value")
    except (UnicodeDecodeError, ValueError, TypeError, KeyError, AttributeError):
        return problems + [f"cannot read nix's configuration (nix config show exit {status})"]
    if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
        return problems + ["nix's trusted-users is not a list of names"]
    for uid, name in users.items():
        for entry in entries:
            if entry == "*" or entry == name or (
                    entry.startswith("@") and name in host.group_members(entry[1:])):
                problems.append(f"nix's trusted-users entry {entry!r} trusts {name}")
    if require_sigs is not True:
        problems.append(f"nix's require-sigs is {require_sigs!r}, not true")
    return problems


class Interrupted(BaseException):
    """The runner was told to stop (SIGTERM, SIGHUP): it ends the service
    and writes a ``refused`` verdict on its way out."""


def _uid_fields(status: str) -> list[str]:
    for line in status.splitlines():
        if line.startswith("Uid:"):
            return line.split()[1:5]
    return []


def kill_if_uid(proc: Path, pid: int, uid: int) -> None:
    """SIGKILL ``pid`` if it is still a process of ``uid``, through a pidfd:
    the pidfd pins the process, so the uid read after opening it is that
    process's, never a later one's that reused the number."""
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        try:
            status = (proc / str(pid) / "status").read_text()
        except OSError:
            return
        if str(uid) in _uid_fields(status):
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
    finally:
        os.close(pidfd)


def _read_input(limit: int) -> bytes:
    """At most ``limit`` bytes of the runner's standard input."""
    kept = bytearray()
    while len(kept) < limit:
        chunk = sys.stdin.buffer.read1(limit - len(kept))
        if not chunk:
            break
        kept += chunk
    return bytes(kept)


def ref_lines(data: bytes) -> bytes:
    """``data`` when it is git's ref lines to a pre-push hook, every line
    of :data:`_REF_LINE`'s shape and no more than :data:`MAX_REFS` bytes.

    Raises:
        GateRunError: anything else. The message holds none of ``data``.
    """
    if len(data) > MAX_REFS:
        raise GateRunError(f"the pre-push hook's ref lines are over {MAX_REFS} bytes")
    for line in data.splitlines(keepends=True):
        if _REF_LINE.fullmatch(line) is None:
            raise GateRunError("the pre-push hook's input is not git's ref lines")
    return data


def _service_runner(argv: list[str], timeout: int, stdin: Path | None = None) -> int:
    """Run ``systemd-run`` and copy its output to the runner's, capped.
    ``stdin`` (the pre-push hook's ref lines) is the service's standard
    input; without it, ``/dev/null``."""
    source = subprocess.DEVNULL
    if stdin is not None:
        source = os.open(stdin, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return _wait_service(argv, timeout, source)
    finally:
        if stdin is not None:
            os.close(source)


def _wait_service(argv: list[str], timeout: int, source: int) -> int:
    with subprocess.Popen(argv, stdin=source, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as process:
        try:
            _copy_output(process)
            return process.wait(timeout=timeout + 120)
        except BaseException:
            # Interrupted: stop waiting for systemd-run (the service goes on
            # until _end kills its cgroup), so leaving the block does not
            # wait the service out.
            process.kill()
            raise


def _service_capture(argv: list[str], timeout: int) -> tuple[int, bytes, bytes]:
    """Run ``systemd-run`` and return its exit status, its output, of which
    the runner keeps no more than :data:`_MAX_CANARY_OUTPUT` bytes, and the
    last :data:`_MAX_CANARY_OUTPUT` bytes of its stderr (kept apart, so that
    a word on stderr never counts as output). The stderr goes to an
    unnamed temporary file, so a full stderr pipe cannot stall the read."""
    with tempfile.TemporaryFile() as errors, \
            subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=errors) as process:
        try:
            assert process.stdout is not None
            kept = bytearray()
            while chunk := process.stdout.read1(65536):
                if len(kept) <= _MAX_CANARY_OUTPUT:
                    kept += chunk
            status = process.wait(timeout=timeout + 120)
        except BaseException:
            process.kill()
            raise
        size = errors.seek(0, os.SEEK_END)
        errors.seek(max(0, size - _MAX_CANARY_OUTPUT))
        return status, bytes(kept[:_MAX_CANARY_OUTPUT + 1]), errors.read()


_MAX_CANARY_OUTPUT = 4096


#: The Unicode categories :func:`_shown` escapes: controls (C0, DEL and
#: C1, where U+009B is a one-character CSI), format characters
#: (bidirectional overrides and isolates, zero-width characters, the BOM),
#: and the line and paragraph separators. See
#: https://www.unicode.org/reports/tr44/#General_Category_Values and, for
#: what format characters do to displayed text,
#: https://www.unicode.org/reports/tr9/ (Trojan Source, CVE-2021-42574).
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def _escaped(character: str) -> str:
    """``character`` as a visible escape: ``\\xNN`` up to U+00FF,
    ``\\uNNNN`` and ``\\UNNNNNNNN`` above."""
    code = ord(character)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def _shown(data: bytes) -> str:
    """``data``'s last :data:`_MAX_CANARY_OUTPUT` bytes as text for one log
    line: decoded leniently, stripped, and every character of
    :data:`_ESCAPED_CATEGORIES` but tab shown escaped (newlines too), so a
    service's stderr can neither rewrite, reorder nor hide the runner's
    own lines. A backslash is shown doubled, so text that reads like an
    escape (a printed ``\\x0a``) cannot pass for one, and every escape
    shown reads back as exactly one character printed."""
    text = data[-_MAX_CANARY_OUTPUT:].decode("utf-8", "replace").strip()
    return "".join(
        "\\\\" if c == "\\" else
        _escaped(c) if c != "\t" and unicodedata.category(c) in _ESCAPED_CATEGORIES else c
        for c in text) or "(nothing)"


def _copy_output(process: subprocess.Popen) -> None:
    """Copy ``process``'s output to the runner's, up to :data:`OUTPUT_CAP`
    bytes, and say how much was dropped."""
    assert process.stdout is not None
    copied = 0
    dropped = 0
    while True:
        chunk = process.stdout.read1(65536)
        if not chunk:
            break
        if copied + len(chunk) <= OUTPUT_CAP:
            sys.stdout.buffer.write(chunk)
            copied += len(chunk)
        else:
            dropped += len(chunk)
    if dropped:
        sys.stdout.buffer.write(f"gaterun: output past {OUTPUT_CAP} bytes dropped "
                                f"({dropped} bytes)\n".encode())
    sys.stdout.flush()


def gate_processes(proc: Path, uid: int) -> list[int]:
    """Every process with ``uid`` as any of its four uids (real, effective,
    saved, filesystem): a process that kept the gate's uid only as its saved
    or filesystem uid is still the gate's."""
    found = []
    try:
        names = os.listdir(proc)
    except OSError as error:
        raise GateRunError(f"cannot list {proc}: {error}") from error
    for name in names:
        if not name.isdigit():
            continue
        try:
            text = (proc / name / "status").read_text()
        except OSError:
            continue
        if str(uid) in _uid_fields(text):
            found.append(int(name))
    return found


def _end(config: Config, unit: str, host: Host) -> bool:
    """End what the service left: its cgroup killed whole, then no gate-uid
    process anywhere, killing every one found on each pass (one forked
    while the last pass killed is found on the next). Returns whether one
    had to be killed after the cgroup was gone.

    Raises:
        GateRunError: the cgroup or a process cannot be ended.
    """
    cgroup = host.cgroup_root / unit
    if cgroup.exists():
        try:
            (cgroup / "cgroup.kill").write_text("1")
        except OSError as error:
            raise GateRunError(f"cannot kill the service's cgroup: {error}") from error
        for _ in range(200):
            if not cgroup.exists():
                break
            host.sleep(0.05)
        else:
            raise GateRunError(f"the service's cgroup {cgroup} did not go")
    killed = False
    for _ in range(100):
        left = gate_processes(host.proc, config.gate_uid)
        if not left:
            return killed
        killed = True
        for pid in left:
            host.kill(pid, config.gate_uid)
        host.sleep(0.05)
    raise GateRunError("a process of the gate user would not end")


# --- Root-written files ---------------------------------------------------


def _root_dir(path: Path, host: Host) -> int:
    """A descriptor on a root-owned directory nobody else can write, below a
    clean chain."""
    problems = _chain_problems(path, host.root_owners)
    if problems:
        raise GateRunError(f"{path}: " + "; ".join(problems))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise GateRunError(f"cannot open {path}: {error}") from error
    info = os.fstat(fd)
    if info.st_uid not in host.root_owners or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        os.close(fd)
        raise GateRunError(f"{path} must be root's, with no group or other write")
    return fd


def write_root_file(directory: Path, name: str, data: bytes, host: Host) -> Path:
    """Create ``directory/name`` (``O_CREAT|O_EXCL|O_NOFOLLOW`` from a
    descriptor on the root-owned directory), mode 0444, holding ``data``."""
    dirfd = _root_dir(directory, host)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o444, dir_fd=dirfd)
        try:
            os.fchmod(fd, 0o444)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as error:
        raise GateRunError(f"cannot write {directory / name}: {error}") from error
    finally:
        os.close(dirfd)
    return directory / name


def _remove_root_file(directory: Path, name: str, host: Host) -> None:
    try:
        dirfd = _root_dir(directory, host)
    except GateRunError:
        return
    try:
        os.unlink(name, dir_fd=dirfd)
    except OSError:
        pass
    finally:
        os.close(dirfd)


def prune(directory: Path, older_than: float, host: Host, now: float | None = None) -> None:
    """Delete root-written files whose change time is older than
    ``older_than`` seconds: never a verdict a concurrent attempt has yet to
    read, since no runner outlives the gate timeout."""
    now = time.time() if now is None else now
    dirfd = _root_dir(directory, host)
    try:
        for name in os.listdir(dirfd):
            try:
                info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                if now - info.st_ctime > older_than:
                    os.unlink(name, dir_fd=dirfd)
            except OSError:
                continue
    finally:
        os.close(dirfd)


# --- The service ------------------------------------------------------------


def allow_list(config: Config) -> list[str]:
    """The service's whole environment, as ``env`` assignments: the gate's
    own home, temporary directory and git configuration under the attempt
    directory, a ``PATH`` of the configured directories, and nothing of the
    caller's."""
    attempt = config.attempt_dir
    home = attempt / "home"
    return [
        f"PATH={':'.join(config.path)}",
        f"HOME={home}",
        f"XDG_CONFIG_HOME={home}/.config",
        f"XDG_CACHE_HOME={home}/.cache",
        f"XDG_DATA_HOME={home}/.local/share",
        f"XDG_STATE_HOME={home}/.local/state",
        f"TMPDIR={attempt}/tmp",
        "LANG=C.UTF-8",
        f"USER={config.gate_user}",
        f"LOGNAME={config.gate_user}",
        f"SSL_CERT_FILE={config.ssl_cert_file}",
        f"NIX_SSL_CERT_FILE={config.ssl_cert_file}",
        "PYTHONNOUSERSITE=1",
        "GIT_CONFIG_NOSYSTEM=1",
        f"GIT_CONFIG_GLOBAL={home}/.gitconfig",
        "GIT_OPTIONAL_LOCKS=0",
        "GIT_TERMINAL_PROMPT=0",
    ]


def arguments_file(command: Command, config: Config) -> bytes:
    """What the exec program reads: the command's id (it refuses a file for
    another), the working directory, then the program and its arguments,
    each ended by NUL. The probe's arguments end with every protected path
    (:func:`protected_paths`), which it must find closed to the gate
    user, then ``--not-writable`` and the paths it must find closed to the
    gate user's writing (:func:`unwritable_paths`)."""
    attempt_dir = config.attempt_dir
    cwd = str(attempt_dir / command.cwd) if command.cwd else str(attempt_dir)
    argv = list(command.argv)
    if command.kind in ("probe", "canary"):
        cwd = "/"
    if command.kind == "probe":
        argv += [*protected_paths(config), "--not-writable", *unwritable_paths(config)]
    data = "".join(word + "\0" for word in (command.id, cwd, *argv)).encode("utf-8")
    if len(data) > _MAX_ARGUMENTS:
        raise GateRunError("the command is larger than the arguments file allows")
    return data


def unit_name(command_id: str, reset: bool = False) -> str:
    return f"lq-gate-{command_id}{'-reset' if reset else ''}.service"


def protected_paths(config: Config) -> list[str]:
    """What the queue protects from the gate user by plain permissions as
    well as by the sandbox: the configured list, then what the
    configuration names itself, always: the signing key, the state
    directory, and the queue's runtime
    directory (``/run/user/<queue_uid>``: from the uid, so a list never
    carries a uid that goes stale on another host). The probe checks these,
    so each must exist."""
    paths = list(config.inaccessible)
    for path in (config.signing_key, config.state_dir,
                 Path("/run/user") / str(config.queue_uid)):
        if str(path) not in paths:
            paths.append(str(path))
    return paths


def unwritable_paths(config: Config) -> list[str]:
    """What the queue keeps the gate user from writing, but not from
    reading: the pinned git configuration, which is root's, mode 0644, and
    holds no secret. The probe checks the gate user cannot write it; the
    sandbox hides it as well, since no gate process needs it."""
    return [str(config.pinned_git_config)]


def inaccessible_paths(config: Config) -> list[str]:
    """What the sandbox hides from every command: the protected paths, the
    ones it must not write (:func:`unwritable_paths`), and the nix daemon's
    socket unless the gate builds through it, and its garbage collector's
    socket always (optional: a host may have none). A gate that builds through
    the nix daemon can reach the network through fixed-output builds:
    turning ``nix_daemon`` on grants that. (What is under :data:`RUN` is
    hidden by the empty ``/run``; :func:`service_inaccessible` leaves it
    out of the service's list.)"""
    paths = protected_paths(config)
    paths += [path for path in unwritable_paths(config) if path not in paths]
    if not config.nix_daemon and NIX_DAEMON_SOCKET not in paths:
        paths.append(NIX_DAEMON_SOCKET)
    if NIX_GC_SOCKET not in paths:
        paths.append(f"-{NIX_GC_SOCKET}")
    return paths


def _under_run(path: str) -> bool:
    return _under(path, RUN)


def service_inaccessible(config: Config, kind: str | None) -> list[str]:
    """The service's ``InaccessiblePaths=``: :func:`inaccessible_paths`
    without what is under ``/run`` (not there: the empty ``/run`` would
    make a listed path a missing one, which fails the service), and every
    other kind's sockets outside ``/run``, each optional (a leading ``-``):
    a socket one kind may reach is hidden from the rest."""
    paths = [path for path in inaccessible_paths(config) if not _under_run(path)]
    own = set(config.kinds[kind].sockets) if kind is not None else set()
    for other, spec in config.kinds.items():
        for item in spec.sockets:
            if item not in own and not _under_run(item) and f"-{item}" not in paths:
                paths.append(f"-{item}")
    return paths


def run_sockets(config: Config, kind: str | None) -> list[str]:
    """The kind's sockets under ``/run``, bound read-only into its empty
    ``/run`` (a socket on a read-only mount still connects)."""
    if kind is None:
        return []
    return [item for item in config.kinds[kind].sockets if _under_run(item)]


def service_argv(config: Config, command_id: str, arguments: Path | None,
                 kind: str | None = None, pre: Path | None = None) -> list[str]:
    """``systemd-run``'s command line, for the command of ``kind``
    (``arguments``) or, with ``None``, for the reset. Every token is fixed,
    chosen here from the configuration and the id; one holding a character
    systemd would treat specially refuses.

    The network: a kind whose configuration names no prefix (and the reset)
    gets a network namespace of its own (``PrivateNetwork=yes``: no LAN, no
    tailnet, no loopback, no abstract socket of the host); one that names
    some gets ``IPAddressDeny=any`` with exactly those allowed.

    Namespaces: ``RestrictNamespaces=yes`` allows the gate to create none
    (no user, mount, network, PID, IPC, UTS or cgroup namespace); a check
    that needs a sandbox of its own builds through the nix daemon instead.

    The probe is the one kind run without the sandbox's file-system
    narrowing (no ``InaccessiblePaths=``, ``ReadOnlyPaths=``,
    ``ProtectSystem=`` or ``ProtectHome=``): it asks whether the plain
    permissions keep the gate user out, which that narrowing would hide.

    ``pre`` (the canary's) is a second arguments file, run as the
    service's ``ExecStartPre=`` through the same exec program.
    """
    reset = arguments is None
    spec = None if reset else config.kinds[kind]
    probe = kind == "probe"
    network = spec.network if spec is not None else ()
    properties = [
        f"User={config.gate_user}",
        f"Group={config.gate_group}",
        "KillMode=control-group",
        "KillSignal=SIGKILL",
        f"RuntimeMaxSec={config.gate_timeout_seconds}",
        f"MemoryMax={config.gate_memory_max}",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        None if probe else "ProtectSystem=strict",
        # /home, /root and /run/user are hidden, not only read-only: the
        # gate's root, its checkouts and its PATH must live elsewhere, or
        # its commands fail (closed).
        None if probe else "ProtectHome=yes",
        "ProtectProc=invisible",
        # No System V IPC or POSIX message queue is shared with the host
        # or kept between attempts (a shared /dev/shm is PrivateTmp='s and
        # PrivateDevices='s), and the kernel's knobs stay out of reach.
        "PrivateIPC=yes",
        "RemoveIPC=yes",
        # PrivateDevices= binds the host's /dev/shm into the private /dev,
        # where any user can leave files and sockets: each service gets an
        # empty one of its own instead, writable by the gate as /tmp is
        # (POSIX shared memory and semaphores live there). Without the
        # mode, systemd mounts it root's, 0755, and the gate can make
        # nothing in it. See systemd.exec(5), TemporaryFileSystem=.
        "TemporaryFileSystem=/dev/shm:mode=1777,nosuid,nodev",
        # The host's /run (nscd, resolved, the system bus, every daemon's
        # socket) is replaced by an empty one; the kind's sockets there are
        # bound back. The probe asks the plain permissions instead.
        None if probe else f"TemporaryFileSystem={RUN}",
        f"BindReadOnlyPaths={' '.join(run_sockets(config, kind))}"
        if not probe and run_sockets(config, kind) else None,
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictRealtime=yes",
        "SystemCallArchitectures=native",
        "CapabilityBoundingSet=",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "RestrictNamespaces=yes",
        "PrivateNetwork=yes" if not network else "IPAddressDeny=any",
        f"IPAddressAllow={' '.join(network)}" if network else None,
        # Unix sockets stay (git and builds use them); which are reachable
        # is the file system's answer, narrowed by InaccessiblePaths= and
        # ProtectSystem=strict. No netlink, no packet sockets.
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" if network
        else "RestrictAddressFamilies=AF_UNIX",
        None if probe else f"InaccessiblePaths={' '.join(service_inaccessible(config, kind))}",
        f"ReadOnlyPaths={' '.join(config.read_only)}" if config.read_only and not probe
        else None,
        # The canary's is optional ("-"): it may run at the queue's start,
        # before any gate made attempt/, and writes nothing. For every
        # other service a missing target fails the service (closed).
        None if probe else
        f"ReadWritePaths={'-' if kind == 'canary' else ''}"
        f"{config.gate_root if reset else config.attempt_dir}",
        "WorkingDirectory=/",
    ]
    argv = [str(config.systemd_run), "--wait", "--pipe", "--collect", "--quiet",
            f"--unit={unit_name(command_id, reset)}"]
    for prop in properties:
        if prop is not None:
            argv += ["-p", prop]
    if pre is not None:
        argv += ["-p", "ExecStartPre=" + " ".join(
            [*_exec_words(config), str(config.exec_program), str(pre), command_id])]
    argv += ["--", *_exec_words(config)]
    if reset:
        # The queue's checkouts, which the attempt clones from, are another
        # user's: the reset writes them into home/.gitconfig as safe.directory.
        argv += [str(config.reset_program), str(config.gate_root), *config.read_only]
    else:
        argv += [str(config.exec_program), str(arguments), command_id]
    lists = ("InaccessiblePaths=", "ReadOnlyPaths=", "RestrictAddressFamilies=",
             "IPAddressAllow=", "ExecStartPre=", "BindReadOnlyPaths=")
    for token in argv:
        # A list property is space-separated on purpose; everything else is
        # one plain word (CapabilityBoundingSet= is empty on purpose).
        words = token.split(" ") if token.startswith(lists) else [token]
        for word in words:
            if not word or _SPECIAL.search(word):
                raise GateRunError("a token of the service's command line holds a character "
                                   "systemd treats specially")
    return argv


def _exec_words(config: Config) -> list[str]:
    """The start of every service command: an environment built from
    nothing, then the pinned python, isolated."""
    return [str(config.env_program), "-i", *allow_list(config), str(config.python), "-I", "-S"]


# --- The planted-entry lookup ----------------------------------------------


def attempt_entry(config: Config, host: Host) -> str | None:
    """Looks (one no-follow ``fstatat`` from a descriptor on the gate root,
    nothing else) at ``<gate root>/attempt``: ``None`` when it is absent or
    a directory of the gate user's, else the kind of the planted entry."""
    gate_uid = host.on_disk(config.gate_uid)
    try:
        dirfd = os.open(config.gate_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                        | os.O_CLOEXEC)
    except OSError as error:
        raise GateRunError(f"cannot open the gate root without following a link: "
                           f"{error}") from error
    try:
        if os.fstat(dirfd).st_uid != gate_uid:
            raise GateRunError("the gate root is not the gate user's")
        try:
            info = os.stat("attempt", dir_fd=dirfd, follow_symlinks=False)
        except FileNotFoundError:
            return None
    finally:
        os.close(dirfd)
    if stat.S_ISDIR(info.st_mode) and info.st_uid == gate_uid:
        return None
    if stat.S_ISLNK(info.st_mode):
        return "symlink"
    if stat.S_ISREG(info.st_mode):
        return "file"
    if stat.S_ISFIFO(info.st_mode):
        return "fifo"
    if stat.S_ISSOCK(info.st_mode):
        return "socket"
    if stat.S_ISDIR(info.st_mode):
        return "foreign-dir"
    return "device"


def check_cwd(config: Config, cwd: str, host: Host) -> None:
    """The working directory, resolved without following a link: every
    component below the gate root a real directory of the gate user's, the
    gate root the gate user's below a root-owned chain. Reads only; root
    does no file-system work in the gate's directories.

    Raises:
        GateRunError: a link, another owner, or anything not a directory.
    """
    problems = _chain_problems(config.gate_root, host.root_owners)
    if problems:
        raise GateRunError(f"{config.gate_root}: " + "; ".join(problems))
    gate_uid = host.on_disk(config.gate_uid)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(config.gate_root, flags)
    except OSError as error:
        raise GateRunError(f"cannot open the gate root without following a link: "
                           f"{error}") from error
    try:
        for name in ["attempt", *(cwd.split("/") if cwd else [])]:
            if os.fstat(fd).st_uid != gate_uid:
                raise GateRunError("the working directory's chain is not the gate user's")
            try:
                child = os.open(name, flags, dir_fd=fd)
            except OSError as error:
                raise GateRunError(f"the working directory is not a real directory inside "
                                   f"the attempt: {error.strerror}") from error
            os.close(fd)
            fd = child
        if os.fstat(fd).st_uid != gate_uid:
            raise GateRunError("the working directory is not the gate user's")
    finally:
        os.close(fd)


# --- Running ----------------------------------------------------------------


@dataclass(frozen=True)
class Outcome:
    outcome: str
    status: int | None
    #: The sha256 of the arguments file the command ran from, or "-".
    arguments: str = "-"


def _service(config: Config, command: Command | None, command_id: str, host: Host,
             refs: Path | None = None) -> Outcome:
    """One service: the command (or, with ``None``, the reset), then the
    ending checks. ``refs`` is the pre-push hook's ref lines, the
    service's standard input."""
    args_dir = config.exchange / "args"
    arguments = None
    digest = "-"
    canary = command is not None and command.kind == "canary"
    pre_name = f"{command_id}-pre"
    pre = None
    output = None
    if command is not None:
        data = arguments_file(command, config)
        digest = hashlib.sha256(data).hexdigest()
        _remove_root_file(args_dir, command_id, host)
        arguments = write_root_file(args_dir, command_id, data, host)
    try:
        if canary:
            _remove_root_file(args_dir, pre_name, host)
            pre = write_root_file(args_dir, pre_name, data, host)
        argv = service_argv(config, command_id, arguments,
                            None if command is None else command.kind, pre)
        try:
            if canary:
                status, output, errors = (host.run_capturing or _service_capture)(
                    argv, config.gate_timeout_seconds)
            else:
                run = host.run_service or _service_runner
                status = run(argv, config.gate_timeout_seconds) if refs is None else \
                    run(argv, config.gate_timeout_seconds, refs)
        except BaseException:
            # Interrupted, or systemd-run failed: whatever the service
            # started still ends before the runner goes.
            try:
                _end(config, unit_name(command_id, command is None), host)
            except GateRunError as error:
                print(f"gaterun: {error}", file=sys.stderr)
            raise
    finally:
        if command is not None:
            _remove_root_file(args_dir, command_id, host)
        if canary:
            _remove_root_file(args_dir, pre_name, host)
    if _end(config, unit_name(command_id, command is None), host):
        return Outcome("leftover-killed", status, digest)
    if canary and output != CANARY_OUTPUT:
        # A systemd or an exec program that changed a word, or ran one
        # stage only: the canary's words did not arrive as they were sent.
        print(f"gaterun: the canary printed {output!r}, not its words twice (exit {status}; "
              f"its stderr: {_shown(errors)})", file=sys.stderr)
        return Outcome("failed", status, digest)
    return Outcome("passed" if status == 0 else "failed", status, digest)


def _ptrace_scope(host: Host) -> None:
    try:
        scope = int((host.proc / "sys/kernel/yama/ptrace_scope").read_text().strip())
    except (OSError, ValueError) as error:
        raise GateRunError(f"cannot read kernel.yama.ptrace_scope: {error}") from error
    if scope < 1:
        # A leftover of one command could trace the next one's processes.
        raise GateRunError("kernel.yama.ptrace_scope must be at least 1")


def execute(config: Config, command_id: str, host: Host) -> Outcome:
    """Run the command ``command_id`` names and write its verdict, on every
    path once the commands file has been read.

    Raises:
        GateRunError: before the verdict could be bound to anything (the
            id, the configuration, the host or the commands file); no
            verdict is written then, and the queue treats its absence as a
            queue error.
    """
    tip, nonce = parse_id(command_id)
    _ptrace_scope(host)
    lock = _lock(config, host)
    try:
        user_lock = _lock(config, host, gate_user=True)
        try:
            return _execute(config, command_id, tip, nonce, host)
        finally:
            os.close(user_lock)
    finally:
        os.close(lock)


def _exists_no_follow(directory: Path, name: str) -> bool:
    """Whether ``directory`` holds an entry ``name``, of any type, looked
    at without following a link; a missing directory holds none."""
    try:
        os.stat(directory / name, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise GateRunError(f"cannot look at {directory / name}: {error}") from error
    return True


def _lock(config: Config, host: Host, gate_user: bool = False) -> int:
    """One of the runner's two locks, each an exclusive ``flock`` on a
    root file made from a descriptor on its root directory without
    following a link, held until the runner exits, so a second runner
    refuses at once rather than running beside the first:

    * the exchange's, ``<exchange>/lock``: one command at a time shares
      the attempt directory;
    * with ``gate_user``, the gate user's, ``<lock dir>/landing-queue-gate-
      <gate uid>.lock``, shared by every instance's runner: a runner kills
      the gate user's leftover processes and its IPC goes with its
      service, so two instances with one gate user must not overlap.

    Raises:
        GateRunError: another runner holds it, or it cannot be taken.
    """
    import fcntl

    directory = host.lock_dir if gate_user else config.exchange
    name = f"landing-queue-gate-{config.gate_uid}.lock" if gate_user else "lock"
    holder = f"another runner is running a command as the gate user {config.gate_user}" \
        if gate_user else "another runner is running a gate command"
    dirfd = _root_dir(directory, host)
    try:
        try:
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=dirfd)
        except OSError as error:
            raise GateRunError(f"cannot open the runner's lock: {error}") from error
    finally:
        os.close(dirfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in host.root_owners \
                or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise GateRunError(f"the runner's lock {directory / name} is not a file only root "
                               "can write")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise GateRunError(holder) from error
    except BaseException:
        os.close(fd)
        raise
    return fd


def _execute(config: Config, command_id: str, tip: str, nonce: str, host: Host) -> Outcome:
    """:func:`execute`, under the runner's lock."""
    queue_uid = host.on_disk(config.queue_uid)
    command = parse_commands(
        read_trusted(config.state_dir / "commands" / f"{command_id}.json", owners=(queue_uid,),
                     parents=(*host.root_owners, queue_uid), modes=(0o600, 0o400),
                     limit=_MAX_COMMANDS),
        command_id, config.kinds)
    if command.kind == "probe":
        missing = uncovered(command.protected, config)
        if missing:
            raise GateRunError("the queue protects what this configuration neither hides nor "
                               f"probes: {', '.join(missing)} (add each to inaccessible)")
    verdict_dir = config.exchange / "verdict"
    events_dir = config.exchange / "events"
    refs_dir = config.exchange / "refs"
    for directory in (verdict_dir, events_dir):
        # Root's, 0755 exactly: the queue reads them, nobody else writes.
        dirfd = _root_dir(directory, host)
        try:
            if stat.S_IMODE(os.fstat(dirfd).st_mode) != 0o755:
                raise GateRunError(f"{directory} must have mode 0755")
        finally:
            os.close(dirfd)
        prune(directory, 2 * config.gate_timeout_seconds, host)
    if _exists_no_follow(verdict_dir, command_id):
        # An id is fresh for each command: one with a verdict already ran.
        raise GateRunError("this id has a verdict already: a command runs once")
    if _exists_no_follow(host.linger_dir, config.gate_user):
        # A lingering user has a user manager of its own, outside the
        # service's cgroup, that would start gate processes between
        # commands.
        raise GateRunError(f"the gate user {config.gate_user} lingers (loginctl "
                           "disable-linger it)")
    result = Outcome("refused", None)
    try:
        abi = host.landlock_abi()
        if abi < LANDLOCK_SCOPE_ABI:
            # The exec program would fail the command, which would read as
            # a verdict on the tree: refuse before anything runs.
            raise GateRunError(f"this kernel has no Landlock ABI {LANDLOCK_SCOPE_ABI} (it "
                               f"reports {abi}): a command could not be kept from abstract "
                               "sockets and signals outside it")
        if command.kind != "probe":
            # The probe runs without the file-system narrowing, on purpose.
            sweep_sockets(config, command.kind, host)
        swept = sweep_shm(config, host)
        if swept:
            print(f"gaterun: removed the gate user's {', '.join(sorted(swept))} from "
                  f"{host.shm_dir}", file=sys.stderr)
        if gate_processes(host.proc, config.gate_uid):
            # A leftover of an earlier command: end it, and go on only if
            # none remains (_end refuses otherwise).
            _end(config, unit_name(command_id), host)
        if command.kind == "prepare":
            planted = attempt_entry(config, host)
            if planted is not None:
                write_root_file(events_dir, command_id,
                                f"{EVENT_SCHEMA} planted-entry {planted}\n".encode(), host)
            reset = _service(config, None, command_id, host)
            if reset.outcome != "passed" or attempt_entry(config, host) is not None:
                return result
        if command.kind == "probe":
            problems = nix_trust_problems(config, host)
            if problems:
                raise GateRunError("; ".join(problems))
        if command.kind not in ("probe", "canary"):
            check_cwd(config, command.cwd, host)
        refs = None
        if command.kind == "pre-push":
            # The hook's ref lines, read once and checked, kept in a root
            # file for the service's standard input; no other kind reads
            # the caller's input.
            data = ref_lines(host.read_input(MAX_REFS + 1))
            _remove_root_file(refs_dir, command_id, host)
            refs = write_root_file(refs_dir, command_id, data, host)
        result = _service(config, command, command_id, host, refs)
        return result
    except GateRunError as error:
        print(f"gaterun: {error}", file=sys.stderr)
        result = Outcome("refused", None)
        return result
    finally:
        if command.kind == "pre-push":
            _remove_root_file(refs_dir, command_id, host)
        write_root_file(verdict_dir, command_id,
                        verdict_line(result.outcome, command.kind, result.status, tip,
                                     command.tree, nonce, result.arguments).encode(), host)


def check_mount_namespace(proc: Path) -> None:
    """Refuse unless this process runs in PID 1's mount namespace: the
    device and inode of ``<proc>/self/ns/mnt`` and ``<proc>/1/ns/mnt`` must
    be equal, which is the kernel's test for one namespace (see
    https://man7.org/linux/man-pages/man7/namespaces.7.html).

    sudo keeps its caller's mount namespace, but every service the runner
    starts through systemd-run runs in PID 1's. In another namespace each
    path the runner checks (its configuration, the commands file, the
    exchange, /proc and /run for the socket sweep) would be a different
    tree from the one the gate's services get, chosen by whoever made the
    namespace. So this runs first, before anything is read.

    Raises:
        GateRunError: the two differ, or either cannot be read; the
            message names both device and inode pairs.
    """
    pairs = {}
    for who in ("self", "1"):
        path = proc / who / "ns" / "mnt"
        try:
            info = os.stat(path)
        except OSError as error:
            raise GateRunError(f"cannot read {path} to check the mount namespace: "
                               f"{error.strerror}") from error
        pairs[who] = (info.st_dev, info.st_ino)
    if pairs["self"] != pairs["1"]:
        raise GateRunError(
            f"the runner is not in PID 1's mount namespace (its own is device "
            f"{pairs['self'][0]} inode {pairs['self'][1]}, PID 1's is device {pairs['1'][0]} "
            f"inode {pairs['1'][1]}): the services it starts would see another tree")


def main(argv: list[str] | None = None, host: Host | None = None) -> int:
    """``gaterun.py --config <file> --config-sha256 <hex> run <id>``, that
    shape exactly; exits 0 only for a ``passed`` verdict. The exit status
    is for people; the queue reads the verdict file."""
    args = list(sys.argv[1:] if argv is None else argv)
    host = Host() if host is None else host
    # SIGTERM and SIGHUP (sudo forwards both) become Interrupted, so the
    # service is ended and a refused verdict written; SIGINT already
    # raises KeyboardInterrupt, which takes the same path.
    previous = {sig: signal.signal(sig, _interrupt) for sig in (signal.SIGTERM, signal.SIGHUP)}
    try:
        if len(args) != 6 or args[0] != "--config" or args[2] != "--config-sha256" \
                or args[4] != "run" or re.fullmatch(r"[0-9a-f]{64}", args[3]) is None:
            raise GateRunError("usage: gaterun.py --config <file> --config-sha256 <64 hex> "
                               "run <id>")
        parse_id(args[5])
        # Before anything is read: every check below reads a path, which
        # means nothing in another mount namespace than the services'
        # (check_mount_namespace). Only the arguments' shape, which reads
        # nothing, comes first, so a copy run by hand as a user (who
        # cannot stat PID 1's namespace) still gets its usage.
        check_mount_namespace(host.proc)
        config = parse_config(read_trusted(Path(args[1]), owners=host.root_owners,
                                           parents=host.root_owners, modes=(0o444,),
                                           limit=_MAX_CONFIG, sha256=args[3]))
        outcome = execute(config, args[5], host)
    except GateRunError as error:
        print(f"gaterun: {error}", file=sys.stderr)
        return 2
    except (Interrupted, KeyboardInterrupt):
        print("gaterun: interrupted; the service was ended", file=sys.stderr)
        return 2
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0 if outcome.outcome == "passed" else 1


def _interrupt(signum: int, frame: object) -> None:
    raise Interrupted(signal.Signals(signum).name)


if __name__ == "__main__":
    sys.exit(main())
