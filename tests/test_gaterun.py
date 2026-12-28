"""The root runner (gaterun.py), without root.

Root, systemd and the gate user are stood in for, and that is this file's
one fake, justified because the real ones need root: a ``Host`` whose
trusted owners include this test's user, which maps the configured queue
and gate uids to this test's user on disk, runs ``systemd-run``'s command
line through a recording stub instead of systemd, and reads a ``/proc``
and a cgroup tree made in the test's scratch directory. Everything else
(the trusted reads, the configuration and commands parsers, the
root-written files, the verdict) runs for real against the real file
system. The same program runs as real root under real systemd in the
gate-user VM test.
"""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import errno
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import envcheck

from landing_queue import gaterun
from landing_queue.gaterun import GateRunError, Host, UnixSocket

ME = os.getuid()


def _unshown(shown: str) -> str:
    """What ``gaterun._shown`` shows, read back: each escape it writes
    (``\\\\``, ``\\xNN``, ``\\uNNNN``, ``\\UNNNNNNNN``) as its character, so
    that a test can check the showing loses nothing and invents nothing."""
    return re.sub(r"\\(\\|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})",
                  lambda m: "\\" if m[1] == "\\" else chr(int(m[1][1:], 16)), shown)
GATE_UID, GATE_GID, QUEUE_UID = 61000, 61000, 61001
TIP = "a" * 40
NONCE = "b" * 32
ID = f"{TIP}-{NONCE}"
ID2 = f"{TIP}-{'e' * 32}"
TREE = "c" * 40
SOURCE = Path(gaterun.__file__)
STORE = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz"
STEP = f"{STORE}-landing-queue/bin/gate-step"
PROBE = f"{STORE}-landing-queue/bin/gate-probe"
KINDS = {kind: {"argv": [STEP, kind, "--tip", "{tip}", "--tree", "{tree}"], "network": []}
         for kind in gaterun.COMMAND_KINDS if kind not in ("probe", "pre-push", *gaterun.BUILT_IN_KINDS)}
KINDS["pre-push"] = {"argv": [STEP, "pre-push", "{remote_name}", "{remote_url}"],
                     "network": ["192.0.2.0/24"]}
KINDS["probe"] = {"argv": [PROBE], "network": []}


def config_text(root: Path, **changes) -> str:
    values = {
        "schema": gaterun.SCHEMA, "gate_user": "lq-gate", "gate_group": "lq-gate",
        "gate_uid": GATE_UID, "gate_gid": GATE_GID, "queue_uid": QUEUE_UID,
        "gate_timeout_seconds": 600, "gate_memory_max": "8G", "nix_daemon": False,
        "gate_root": f"{root}/gate", "exchange": f"{root}/exchange",
        "state_dir": f"{root}/state", "python": f"{STORE}-python3-3.12.8/bin/python3",
        "exec_program": f"{STORE}-landing-queue-root/lib/gateexec.py",
        "reset_program": f"{STORE}-landing-queue-root/lib/gatereset.py",
        "env_program": f"{STORE}-coreutils-9.5/bin/env",
        "systemd_run": f"{STORE}-systemd-257.10/bin/systemd-run",
        "ssl_cert_file": "/etc/ssl/certs/ca-certificates.crt",
        "signing_key": f"{root}/state/keys/signing",
        "pinned_git_config": f"{root}/etc/gitconfig",
        "path": [f"{STORE}-coreutils-9.5/bin"],
        "inaccessible": [f"{root}/queue-home"],
        "read_only": [f"{root}/checkout"],
        "kinds": KINDS,
    }
    values.update(changes)
    lines, tables = [], []
    for key, value in values.items():
        if value is None:
            continue
        if isinstance(value, dict):
            for kind, spec in value.items():
                tables.append(f"[{key}.{kind}]")
                tables += [f"{name} = {json.dumps(item)}" for name, item in spec.items()]
            if not value:
                lines.append(f"{key} = {{}}")
        else:
            lines.append(f"{key} = {json.dumps(value)}")
    return "\n".join(lines + tables) + "\n"


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        self.root = Path(tempfile.mkdtemp(prefix="gaterun-", dir=base))
        self.root.chmod(0o755)
        self.addCleanup(shutil.rmtree, self.root, True)
        # Modes set explicitly: mkdir's are masked by the caller's umask.
        for name in ("gate", "exchange", "state", "state/commands", "install", "proc",
                     "cgroup", "run", "shm"):
            (self.root / name).mkdir()
            (self.root / name).chmod(0o755)
        (self.root / "proc/sys/kernel/yama").mkdir(parents=True)
        # The runner's own namespaces and PID 1's: one file under both
        # names for each, so they are the same namespaces
        # (MountNamespaceTest and PidNamespaceTest make them differ).
        # proc/self names this process, as the kernel's does.
        me = str(os.getpid())
        for who in (me, "1"):
            (self.root / "proc" / who / "ns").mkdir(parents=True)
        (self.root / "proc/self").symlink_to(me)
        for kind in ("mnt", "pid"):
            (self.root / "proc" / me / "ns" / kind).write_text(f"{kind}:[4026531841]\n")
            os.link(self.root / "proc" / me / "ns" / kind, self.root / "proc/1/ns" / kind)
        (self.root / "state/commands").chmod(0o700)
        for name in ("verdict", "events"):
            (self.root / "exchange" / name).mkdir()
            (self.root / "exchange" / name).chmod(0o755)
        (self.root / "exchange/args").mkdir()
        (self.root / "exchange/args").chmod(0o711)
        (self.root / "proc/sys/kernel/yama/ptrace_scope").write_text("1\n")
        (self.root / "proc/sys/fs").mkdir(parents=True, exist_ok=True)
        (self.root / "proc/sys/fs/protected_hardlinks").write_text("1\n")
        (self.root / "gate/attempt/work").mkdir(parents=True)
        self.ran: list[list[str]] = []
        self.status = 0
        self.leftover = False
        self.host = Host(root_owners=(0, ME), run_service=self.run_service,
                         cgroup_root=self.root / "cgroup", proc=self.root / "proc",
                         kill=self.kill, sleep=lambda _: None,
                         uid_map={GATE_UID: ME, QUEUE_UID: ME},
                         linger_dir=self.root / "linger", lock_dir=self.root / "run",
                         run_nix=self.run_nix, user_name=self.user_name,
                         group_members=self.group_members, shm_dir=self.root / "shm",
                         # No socket bound anywhere (SocketSweepTest gives some).
                         unix_sockets=lambda: [], mounts=lambda: [],
                         landlock_abi=lambda: 6,
                         # The fixture's stand-in for the initial PID
                         # namespace (RealPidNamespaceTest checks the
                         # kernel's own inode).
                         initial_pid_namespace=os.stat(
                             self.root / "proc/self/ns/pid").st_ino)
        self.shm_seen: list[list[str]] = []
        # The nix daemon's answers: as each uid, and the configuration.
        self.nix_trusted = {GATE_UID: b'{"trusted":false,"url":"daemon"}',
                            QUEUE_UID: b'{"trusted":false,"url":"daemon"}'}
        self.nix_config = {"trusted-users": {"value": ["root", "@wheel"]},
                           "require-sigs": {"value": True}}
        self.nix_status = 0
        self.nix_calls: list[tuple[list[str], int | None]] = []
        self.groups = {"wheel": {"admin"}, "lq-gate": set(), "lq-queue": set()}
        self.config = gaterun.parse_config(config_text(self.root).encode())

    def run_nix(self, argv: list[str], uid: int | None) -> tuple[int, bytes]:
        self.nix_calls.append((argv, uid))
        status = self.nix_status.get(uid, 0) if isinstance(self.nix_status, dict) \
            else self.nix_status
        if uid is None:
            return status, json.dumps(self.nix_config).encode()
        return status, self.nix_trusted[uid]

    def user_name(self, uid: int) -> str:
        return {GATE_UID: "lq-gate", QUEUE_UID: "lq-queue"}[uid]

    def group_members(self, group: str) -> set[str]:
        return self.groups.get(group, set())

    def run_service(self, argv: list[str], timeout: int, stdin: Path | None = None) -> int:
        self.ran.append(argv)
        # What the service would read as its standard input.
        self.stdin_seen = None if stdin is None else Path(stdin).read_bytes()
        # What the host's /dev/shm holds as each service starts.
        self.shm_seen.append(sorted(os.listdir(self.root / "shm")))
        if "--" in argv and str(self.config.reset_program) not in argv:
            # What the exec program would read, while the service runs.
            self.arguments_seen = Path(argv[-2]).read_bytes()
        if self.leftover:
            pid = self.root / "proc" / "4242"
            pid.mkdir(exist_ok=True)
            (pid / "status").write_text(f"Name:\tx\nUid:\t1\t1\t{GATE_UID}\t1\n")
        return self.status

    def kill(self, pid: int, uid: int) -> None:
        self.assertEqual(uid, GATE_UID)
        shutil.rmtree(self.root / "proc" / str(pid), True)

    def commands(self, kind: str = "check", command_id: str = ID, mode: int = 0o600,
                 **changes) -> Path:
        slots = {"tip": TIP, "tree": TREE}
        if kind == "pre-push":
            slots = {"remote_name": "origin", "remote_url": "https://example.invalid/o/r"}
        if kind in ("probe", "canary"):
            slots = {}
        table = {"schema": gaterun.COMMANDS_SCHEMA, "id": command_id, "kind": kind,
                 "tree": TREE, "slots": slots, "cwd": "" if kind in ("prepare", "probe", "canary")
                 else "work"}
        if kind == "probe":
            # What a queue names: its home, state, store, instance file and
            # pinned configuration, each hidden and probed by this config.
            table["protected"] = [f"{self.root}/queue-home", f"{self.root}/queue-home/.config/gh",
                                  f"{self.root}/state", f"{self.root}/etc/gitconfig"]
        table.update(changes)
        path = self.root / "state/commands" / f"{command_id}.json"
        path.write_text(json.dumps(table))
        path.chmod(mode)
        return path

    def verdict(self, command_id: str = ID) -> str:
        return (self.root / "exchange/verdict" / command_id).read_text()


#: The IPC and kernel protections every service carries.
HARDENING = ("PrivateIPC=yes", "RemoveIPC=yes", "ProtectKernelTunables=yes",
             "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
             "ProtectClock=yes", "ProtectHostname=yes", "RestrictRealtime=yes",
             "SystemCallArchitectures=native",
             # Private and empty, but writable by the gate as /tmp is
             # (POSIX shared memory and semaphores live there): systemd
             # mounts it root's, 0755, unless told the mode.
             "TemporaryFileSystem=/dev/shm:mode=1777,nosuid,nodev")


class IdTest(unittest.TestCase):
    def test_the_form(self) -> None:
        self.assertEqual(gaterun.parse_id(ID), (TIP, NONCE))
        for bad in (ID.upper(), ID[:-1], ID + "0", f"{TIP}_{NONCE}", f"{TIP}-{NONCE}\n", ""):
            with self.subTest(bad=bad), self.assertRaises(GateRunError):
                gaterun.parse_id(bad)


class ConfigFormatTest(unittest.TestCase):
    """The configuration format is specified outside this code: its key
    table (each key and its type) is the authority, and the parser mirrors
    it. This pins the parser to that table, so a key added to, dropped from
    or retyped in either one fails here until both agree."""

    #: The documented table, key by key, as of this format's version.
    DOCUMENTED = {
        "schema": str, "gate_user": str, "gate_group": str, "gate_uid": int,
        "gate_gid": int, "queue_uid": int, "gate_timeout_seconds": int,
        "gate_memory_max": str, "nix_daemon": bool, "gate_root": str, "exchange": str,
        "state_dir": str, "python": str, "exec_program": str, "reset_program": str,
        "env_program": str, "systemd_run": str, "ssl_cert_file": str, "signing_key": str,
        "pinned_git_config": str, "path": list, "inaccessible": list, "read_only": list, "kinds": dict,
    }
    #: A kind's own table; ``sockets`` may be left out (none).
    DOCUMENTED_KIND = {"argv", "network", "sockets"}
    DOCUMENTED_KIND_OPTIONAL = {"sockets"}

    def test_the_schema_names_the_implementation_that_parses_it(self) -> None:
        self.assertEqual(gaterun.SCHEMA, "test-certificates-landing-queue.gate-run.v1")

    def test_the_parser_reads_exactly_the_documented_keys(self) -> None:
        self.assertEqual(gaterun._KEYS, self.DOCUMENTED)

    def test_a_kind_holds_exactly_the_documented_keys(self) -> None:
        self.assertEqual(set(gaterun._KIND_KEYS), self.DOCUMENTED_KIND)
        self.assertEqual(set(gaterun._KIND_OPTIONAL), self.DOCUMENTED_KIND_OPTIONAL)


class ConfigTest(unittest.TestCase):
    root = Path("/var/lib/lq")

    def parse(self, **changes):
        return gaterun.parse_config(config_text(self.root, **changes).encode())

    def test_the_good_file_parses(self) -> None:
        config = self.parse()
        self.assertEqual(config.gate_uid, GATE_UID)
        self.assertEqual(config.attempt_dir, Path("/var/lib/lq/gate/attempt"))

    def test_each_key_is_required(self) -> None:
        for key in gaterun._KEYS:
            with self.subTest(key=key), self.assertRaises(GateRunError) as caught:
                self.parse(**{key: None})
            self.assertIn(key, str(caught.exception))

    def test_what_root_runs_must_be_in_the_store(self) -> None:
        # A path outside the store could be changed in place; a writable
        # exec program could make even the probe "pass".
        for key in ("python", "exec_program", "reset_program", "env_program", "systemd_run"):
            for value in ("/run/current-system/sw/bin/env", "/var/lib/lq/bin/gateexec.py",
                          f"{STORE}-x/../../../var/lib/lq/gateexec.py", f"{STORE}-x"):
                with self.subTest(key=key, value=value), self.assertRaises(GateRunError) as caught:
                    self.parse(**{key: value})
                self.assertIn(key, str(caught.exception))

    def test_an_unknown_key_refuses(self) -> None:
        with self.assertRaises(GateRunError):
            gaterun.parse_config((config_text(self.root) + "extra = 1\n").encode())

    def test_a_value_of_the_wrong_type_refuses(self) -> None:
        for key, value in (("gate_uid", "61000"), ("gate_uid", True), ("path", "/bin"),
                           ("nix_daemon", "no"), ("gate_root", 1)):
            with self.subTest(key=key, value=value), self.assertRaises(GateRunError):
                self.parse(**{key: value})

    def test_a_path_with_a_special_character_refuses(self) -> None:
        for bad in ("relative/x", "/a/../b", "/a/./b", "/a//b", "/a/", "/a b", "/a$b",
                    "/a%n", '/a"b', "/a\\b", "/a=b", "/a\nb", "/a\x7fb"):
            for key in ("gate_root", "inaccessible"):
                value = [bad] if key == "inaccessible" else bad
                with self.subTest(bad=bad, key=key), self.assertRaises(GateRunError):
                    self.parse(**{key: value})

    def test_the_path_is_store_directories_only(self) -> None:
        # /run is an empty file system in each service: a PATH entry there
        # (or anywhere outside the store) would be missing or changeable.
        for bad in (["/run/current-system/sw/bin"], ["/usr/bin"], ["/nix/store"],
                    [f"{STORE}-coreutils-9.5/bin", "/bin"], ["/nix/var/nix/profiles/x/bin"]):
            with self.subTest(path=bad), self.assertRaises(GateRunError) as caught:
                self.parse(path=bad)
            self.assertIn("path", str(caught.exception))
        self.assertEqual(self.parse(path=[f"{STORE}-git-2.47/bin", f"{STORE}-coreutils-9.5/bin"])
                         .path, (f"{STORE}-git-2.47/bin", f"{STORE}-coreutils-9.5/bin"))

    def test_a_kind_may_name_its_sockets(self) -> None:
        kinds = {"check": {"argv": [STEP], "network": [],
                           "sockets": ["/run/nscd/socket", "/var/lib/svc/api.sock"]}}
        self.assertEqual(self.parse(kinds=kinds).kinds["check"].sockets,
                         ("/run/nscd/socket", "/var/lib/svc/api.sock"))
        self.assertEqual(self.parse().kinds["check"].sockets, ())
        for bad in ("relative.sock", "/run/a b", "/run/$x", "/run/../etc/x", "/", "/run",
                    "/var/lib/lq/state/x.sock", "/var/lib/lq/queue-home/agent.sock",
                    f"/run/user/{QUEUE_UID}/bus", "/var/lib/lq/state/keys/signing",
                    "/nix/var/nix/daemon-socket/socket"):
            with self.subTest(socket=bad), self.assertRaises(GateRunError) as caught:
                self.parse(kinds={"check": {"argv": [STEP], "network": [], "sockets": [bad]}})
            self.assertIn("sockets", str(caught.exception))
        for bad in ("/run/x.sock", ["/run/x", 1], [], ["/run/x", "/run/x"]):
            with self.subTest(value=bad), self.assertRaises(GateRunError):
                self.parse(kinds={"check": {"argv": [STEP], "network": [], "sockets": bad}})

    def test_a_socket_s_directory_holds_nothing_else_of_the_configuration(self) -> None:
        # The directory is hidden from every other kind: it must hide
        # nothing a kind needs.
        def kinds(**named):
            table = {kind: {"argv": [STEP], "network": []} for kind in ("check", "pre-push")}
            for kind, sockets in named.items():
                table[kind.replace("_", "-")]["sockets"] = sockets
            return table

        for name, bad in (
            ("directly under a top directory", kinds(check=["/srv/api.sock"])),
            ("above the configuration's paths", kinds(check=["/var/lib/lq/api.sock"])),
            ("under a read-only path", kinds(check=["/var/lib/lq/checkout/sub/x.sock"])),
            ("with another kind's socket", kinds(check=["/srv/a/x.sock"],
                                                 pre_push=["/srv/a/y.sock"])),
            ("above another kind's socket", kinds(check=["/srv/a/x.sock"],
                                                  pre_push=["/srv/a/b/y.sock"])),
        ):
            with self.subTest(name=name), self.assertRaises(GateRunError) as caught:
                self.parse(kinds=bad)
            self.assertIn("directory", str(caught.exception))
        # Controls: a directory of its own each, one shared by the same
        # kinds, and anything under /run (not hidden by directory).
        for good in (kinds(check=["/srv/a/x.sock"], pre_push=["/srv/b/y.sock"]),
                     kinds(check=["/srv/a/x.sock", "/srv/a/y.sock"]),
                     kinds(check=["/srv/a/x.sock", "/srv/a/y.sock"],
                           pre_push=["/srv/a/x.sock", "/srv/a/y.sock"]),
                     kinds(check=["/run/a/x.sock"], pre_push=["/run/a/y.sock"])):
            with self.subTest(good=good):
                self.parse(kinds=good)

    def test_the_nix_daemon_socket_is_the_switch_s_never_a_kind_s(self) -> None:
        # Reaching the daemon grants the network through fixed-output
        # builds: only nix_daemon turns that on, for every kind at once.
        with self.assertRaises(GateRunError):
            self.parse(kinds={"check": {"argv": [STEP], "network": [],
                                        "sockets": ["/nix/var/nix/daemon-socket/socket"]}})

    def test_identities(self) -> None:
        for changes in ({"gate_uid": QUEUE_UID}, {"gate_uid": 0}, {"queue_uid": 0},
                        {"gate_gid": 0}, {"gate_user": "Root Me"}, {"gate_memory_max": "8 G"},
                        {"gate_timeout_seconds": 0}):
            with self.subTest(changes=changes), self.assertRaises(GateRunError):
                self.parse(**changes)

    def test_kinds_are_pinned_templates(self) -> None:
        config = self.parse(kinds={"check": {"argv": [STEP, "{tip}"], "network": []}})
        self.assertEqual(config.kinds["check"].slots, {"tip"})
        # The narrowest allowed widths, and single hosts, pass.
        for network in (["10.0.0.0/8"], ["2001::/16"], ["192.0.2.7/32"],
                        ["2001:db8::1/128"], ["128.0.0.0/8"], ["126.0.0.0/8"]):
            with self.subTest(network=network):
                self.assertEqual(self.parse(kinds={"check": {"argv": [STEP], "network": network}})
                                 .kinds["check"].network, tuple(network))
        bad = [
            {"shell": {"argv": [STEP], "network": []}},
            {"check": {"argv": ["/run/current-system/sw/bin/make"], "network": []}},
            {"check": {"argv": ["make"], "network": []}},
            {"check": {"argv": [f"{STORE}-x/../../bin/sh"], "network": []}},
            {"check": {"argv": [STEP, "--tip={tip}"], "network": []}},
            {"check": {"argv": [STEP, "{argv}"], "network": []}},
            {"check": {"argv": [STEP, "a b"], "network": []}},
            {"check": {"argv": [], "network": []}},
            {"check": {"argv": [STEP]}},
            {"check": {"argv": [STEP], "network": [], "extra": 1}},
            {"check": {"argv": [STEP], "network": ["0.0.0.0/0"]}},
            {"check": {"argv": [STEP], "network": ["::/0"]}},
            {"check": {"argv": [STEP], "network": ["127.0.0.0/8"]}},
            {"check": {"argv": [STEP], "network": ["10.0.0.1/8"]}},
            {"check": {"argv": [STEP], "network": ["any"]}},
            # Wide prefixes that add up to the internet, or reach the host.
            {"check": {"argv": [STEP], "network": ["0.0.0.0/1", "128.0.0.0/1"]}},
            {"check": {"argv": [STEP], "network": ["128.0.0.0/1"]}},
            {"check": {"argv": [STEP], "network": ["126.0.0.0/7"]}},
            {"check": {"argv": [STEP], "network": ["127.0.0.1/32"]}},
            {"check": {"argv": [STEP], "network": ["0.0.0.0/32"]}},
            {"check": {"argv": [STEP], "network": ["::/1"]}},
            {"check": {"argv": [STEP], "network": ["8000::/1"]}},
            {"check": {"argv": [STEP], "network": ["::1/128"]}},
            {"check": {"argv": [STEP], "network": ["::/128"]}},
            {"check": {"argv": [STEP], "network": ["::ffff:127.0.0.1/128"]}},
            {"check": {"argv": [STEP], "network": ["::ffff:0.0.0.0/96"]}},
            {"check": {"argv": [STEP], "network": ["10.0.0.0/7"]}},
            {"check": {"argv": [STEP], "network": ["2001::/15"]}},
            {},
        ]
        for kinds in bad:
            with self.subTest(kinds=kinds), self.assertRaises(GateRunError):
                self.parse(kinds=kinds)


class CommandsTest(unittest.TestCase):
    kinds: dict

    @classmethod
    def setUpClass(cls) -> None:
        # Parsed here, not at import, so a parser change fails these tests
        # rather than the whole module's import.
        cls.kinds = gaterun.parse_config(config_text(Path("/var/lib/lq")).encode()).kinds

    def parse(self, kinds=None, command_id=ID, **changes):
        table = {"schema": gaterun.COMMANDS_SCHEMA, "id": ID, "kind": "check", "tree": TREE,
                 "slots": {"tip": TIP, "tree": TREE}, "cwd": "work/sub"}
        table.update(changes)
        table = {key: value for key, value in table.items() if value is not None}
        return gaterun.parse_commands(json.dumps(table).encode(), command_id,
                                      self.kinds if kinds is None else kinds)

    def test_the_template_is_filled(self) -> None:
        command = self.parse()
        self.assertEqual(command.argv, (STEP, "check", "--tip", TIP, "--tree", TREE))
        self.assertEqual((command.kind, command.tree, command.cwd), ("check", TREE, "work/sub"))
        pushed = self.parse(kind="pre-push", slots={"remote_name": "origin",
                                                    "remote_url": "https://h.invalid/o/r"})
        self.assertEqual(pushed.argv[2:], ("origin", "https://h.invalid/o/r"))

    def test_the_probe_names_what_the_queue_protects_and_nothing_else_does(self) -> None:
        listed = ["/var/lib/lq/queue-home", "/var/lib/lq/state", "/etc/lq/main.env"]
        command = self.parse(kind="probe", slots={}, cwd="", protected=listed)
        self.assertEqual(command.protected, tuple(listed))
        self.assertEqual(self.parse().protected, ())
        for changes in ({"protected": None}, {"protected": "/var/lib/lq"},
                        {"protected": ["relative"]}, {"protected": ["/var/lib/lq/../etc"]},
                        {"protected": ["/var/lib/lq/"]}, {"protected": ["/var/lib/\nlq"]},
                        {"protected": [1]}, {"protected": ["/a"] * 65}):
            with self.subTest(changes=changes), self.assertRaises(GateRunError):
                self.parse(**{"kind": "probe", "slots": {}, "cwd": "", **changes})
        with self.assertRaises(GateRunError):
            self.parse(protected=listed)

    def test_anything_else_refuses(self) -> None:
        for changes in ({"schema": "other"}, {"id": "0" * 40 + "-" + "1" * 32},
                        {"kind": "shell"}, {"kind": 1}, {"tree": "C" * 40},
                        {"slots": {"tip": TIP}}, {"slots": {"tip": TIP, "tree": TREE, "x": "1"}},
                        {"slots": {"tip": TIP, "tree": "x"}},
                        {"slots": {"tip": TIP + "\n", "tree": TREE}},
                        {"slots": {"tip": "/bin/sh", "tree": TREE}},
                        {"argv": ["/bin/sh"]}, {"cwd": "/abs"}, {"cwd": "a/../b"},
                        {"cwd": "a b"}, {"cwd": "a//b"}, {"extra": 1}, {"cwd": None}):
            with self.subTest(changes=changes), self.assertRaises(GateRunError):
                self.parse(**changes)

    def test_each_slot_has_its_shape(self) -> None:
        good = {"tip": TIP, "base": TIP, "tree": TREE, "index": "12",
                "remote_name": "origin", "remote_url": "https://h.invalid/o/r"}
        bad = {"tip": TIP.upper(), "base": TIP[:-1], "tree": TREE + "0", "index": "012",
               "remote_name": "-o", "remote_url": "https://user@h.invalid/o/r"}
        for name in gaterun.SLOTS:
            self.assertIsNotNone(gaterun.SLOTS[name].fullmatch(good[name]), name)
            self.assertIsNone(gaterun.SLOTS[name].fullmatch(bad[name]), name)
        for url in ("http://h.invalid/o/r", "https://h.invalid", "https://h.invalid/o r",
                    "https://h.invalid/o/r?x", "ext::sh -c id", "file:///etc"):
            self.assertIsNone(gaterun.SLOTS["remote_url"].fullmatch(url), url)

    def test_a_kind_the_configuration_does_not_define_refuses(self) -> None:
        with self.assertRaises(GateRunError):
            self.parse(kinds={"pins": self.kinds["pins"]})


class ReadTrustedTest(Fixture):
    def read(self, path: Path, **changes) -> bytes:
        options = {"owners": (ME,), "parents": (0, ME), "modes": (0o600,), "limit": 100}
        options.update(changes)
        return gaterun.read_trusted(path, **options)

    def test_a_good_file_reads(self) -> None:
        path = self.root / "state/f"
        path.write_text("x")
        path.chmod(0o600)
        self.assertEqual(self.read(path, sha256=hashlib.sha256(b"x").hexdigest()), b"x")

    def test_each_problem_refuses(self) -> None:
        path = self.root / "state/f"
        path.write_text("x")
        path.chmod(0o600)
        link = self.root / "state/link"
        link.symlink_to(path)
        cases = {"link": lambda: self.read(link),
                 "mode": lambda: self.read(path, modes=(0o400,)),
                 "owner": lambda: self.read(path, owners=(0,)),
                 "sha": lambda: self.read(path, sha256="0" * 64),
                 "limit": lambda: self.read(path, limit=0)}
        for name, read in cases.items():
            with self.subTest(name=name), self.assertRaises(GateRunError):
                read()

    def test_a_second_link_refuses(self) -> None:
        path = self.root / "state/f"
        path.write_text("x")
        path.chmod(0o600)
        os.link(path, self.root / "state/g")
        with self.assertRaises(GateRunError):
            self.read(path)

    def test_a_writable_parent_refuses(self) -> None:
        path = self.root / "state/f"
        path.write_text("x")
        path.chmod(0o600)
        (self.root / "state").chmod(0o777)
        with self.assertRaises(GateRunError):
            self.read(path)


class ServiceArgvTest(Fixture):
    def argv(self, config=None, arguments=Path("/x/args"), kind="check") -> list[str]:
        return gaterun.service_argv(config or self.config, ID, arguments,
                                    None if arguments is None else kind)

    def properties(self, argv: list[str]) -> list[str]:
        return [argv[i + 1] for i, word in enumerate(argv) if word == "-p"]

    def test_the_sandbox_is_complete(self) -> None:
        properties = self.properties(self.argv())
        for wanted in ("User=lq-gate", "Group=lq-gate", "KillMode=control-group",
                       "KillSignal=SIGKILL", "RuntimeMaxSec=600", "MemoryMax=8G",
                       "PrivateTmp=yes", "PrivateDevices=yes", "NoNewPrivileges=yes",
                       "ProtectSystem=strict", "ProtectHome=yes",
                       "ProtectProc=invisible", "CapabilityBoundingSet=",
                       *HARDENING,
                       "RestrictSUIDSGID=yes", "LockPersonality=yes", "RestrictNamespaces=yes",
                       "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
                       f"ReadWritePaths={self.root}/gate/attempt",
                       f"ReadOnlyPaths={self.root}/checkout"):
            self.assertIn(wanted, properties)

    def test_the_network_is_the_kind_s(self) -> None:
        properties = self.properties(self.argv())
        self.assertNotIn("IPAddressDeny=any", properties)
        self.assertFalse([p for p in properties if p.startswith("IPAddressAllow=")])
        pushing = self.properties(self.argv(kind="pre-push"))
        self.assertIn("IPAddressDeny=any", pushing)
        self.assertIn("IPAddressAllow=192.0.2.0/24", pushing)
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", pushing)
        self.assertNotIn("PrivateNetwork=yes", pushing)
        self.assertIn("PrivateNetwork=yes", self.properties(self.argv(arguments=None)))

    def test_the_canary_may_run_before_any_attempt_exists(self) -> None:
        # The start's canary can come before any gate made attempt/; a
        # missing ReadWritePaths= target fails systemd's namespace setup
        # (226/NAMESPACE) and the canary with it. Its own is optional ("-"),
        # and it writes nothing; every other kind needs attempt/.
        canary = self.properties(gaterun.service_argv(
            self.config, ID, Path("/x/args"), "canary", Path("/x/pre")))
        self.assertIn(f"ReadWritePaths=-{self.root}/gate/attempt", canary)
        self.assertNotIn(f"ReadWritePaths={self.root}/gate/attempt", canary)
        for kind in ("check", "prepare", "pre-push"):
            with self.subTest(kind=kind):
                properties = self.properties(self.argv(kind=kind))
                self.assertIn(f"ReadWritePaths={self.root}/gate/attempt", properties)
                self.assertFalse([p for p in properties if p.startswith("ReadWritePaths=-")])
        self.assertIn(f"ReadWritePaths={self.root}/gate",
                      self.properties(self.argv(arguments=None)))

    def test_the_probe_sees_plain_permissions(self) -> None:
        properties = self.properties(self.argv(kind="probe"))
        for prefix in ("InaccessiblePaths=", "ReadOnlyPaths=", "ProtectSystem=", "ProtectHome=",
                       "ReadWritePaths="):
            self.assertFalse([p for p in properties if p.startswith(prefix)], prefix)
        for kept in ("User=lq-gate", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                     "PrivateNetwork=yes", *HARDENING):
            self.assertIn(kept, properties)

    def test_every_service_is_hardened_alike(self) -> None:
        # The reset and every kind carry the IPC and kernel protections.
        for argv in (self.argv(arguments=None), self.argv(kind="pre-push"),
                     self.argv(kind="prepare"), self.argv(kind="probe")):
            properties = self.properties(argv)
            for wanted in HARDENING:
                self.assertIn(wanted, properties)

    def test_the_signing_key_and_the_nix_socket_are_inaccessible(self) -> None:
        inaccessible = [p for p in self.properties(self.argv())
                        if p.startswith("InaccessiblePaths=")][0].split("=", 1)[1].split(" ")
        self.assertIn(f"{self.root}/state/keys/signing", inaccessible)
        self.assertIn(gaterun.NIX_DAEMON_SOCKET, inaccessible)
        self.assertIn(f"{self.root}/queue-home", inaccessible)
        building = gaterun.parse_config(config_text(self.root, nix_daemon=True).encode())
        inaccessible = [p for p in self.properties(self.argv(building))
                        if p.startswith("InaccessiblePaths=")][0]
        self.assertNotIn(gaterun.NIX_DAEMON_SOCKET, inaccessible)
        self.assertIn(f"{self.root}/state/keys/signing", inaccessible)

    def socket_config(self):
        kinds = dict(KINDS)
        kinds["check"] = {**KINDS["check"], "sockets": ["/run/nscd/socket", "/srv/api/api.sock"]}
        kinds["pre-push"] = {**KINDS["pre-push"], "sockets": ["/var/lib/agent/agent.sock"]}
        return gaterun.parse_config(config_text(self.root, kinds=kinds).encode())

    def listed(self, properties: list[str], name: str) -> list[str]:
        values = [p.split("=", 1)[1] for p in properties if p.startswith(name + "=")]
        return [word for value in values for word in value.split(" ") if word]

    def test_run_is_empty_but_for_the_kind_s_sockets(self) -> None:
        # nscd and resolved would carry name lookups off the host, the
        # system bus reaches privileged services: under /run, only what
        # the kind's configuration names is there.
        config = self.socket_config()
        for kind, bound in (("check", ["/run/nscd/socket"]), ("pre-push", []),
                            ("prepare", []), ("canary", [])):
            with self.subTest(kind=kind):
                properties = self.properties(self.argv(config, kind=kind))
                self.assertIn("/run", self.listed(properties, "TemporaryFileSystem"))
                self.assertEqual(self.listed(properties, "BindReadOnlyPaths"), bound)
        reset = self.properties(self.argv(config, arguments=None))
        self.assertIn("/run", self.listed(reset, "TemporaryFileSystem"))
        self.assertEqual(self.listed(reset, "BindReadOnlyPaths"), [])

    def test_a_socket_elsewhere_is_hidden_from_every_kind_but_its_own(self) -> None:
        config = self.socket_config()
        # By its directory: a socket bound again, or late, beside the
        # hidden file would otherwise be reachable. Mandatory: an optional
        # entry is skipped while the directory is missing.
        expected = {"check": {"/var/lib/agent"},
                    "pre-push": {"/srv/api"},
                    "prepare": {"/srv/api", "/var/lib/agent"}}
        for kind, hidden in expected.items():
            with self.subTest(kind=kind):
                inaccessible = set(self.listed(self.properties(self.argv(config, kind=kind)),
                                               "InaccessiblePaths"))
                self.assertEqual(inaccessible & {"-/srv/api/api.sock",
                                                 "-/var/lib/agent/agent.sock",
                                                 "/srv/api/api.sock",
                                                 "/var/lib/agent/agent.sock",
                                                 "-/srv/api", "-/var/lib/agent",
                                                 "/srv/api", "/var/lib/agent"}, hidden)

    def test_the_nix_gc_socket_is_hidden_from_every_command(self) -> None:
        # The gate builds, when it does, through the daemon's socket; the
        # garbage collector's is never its own.
        for nix_daemon in (False, True):
            config = gaterun.parse_config(config_text(self.root, nix_daemon=nix_daemon).encode())
            for kind in ("check", "pre-push", "canary"):
                with self.subTest(nix_daemon=nix_daemon, kind=kind):
                    self.assertIn(f"-{gaterun.NIX_GC_SOCKET}", self.listed(
                        self.properties(self.argv(config, kind=kind)), "InaccessiblePaths"))
        self.assertEqual(gaterun.NIX_GC_SOCKET, "/nix/var/nix/gc-socket")

    def test_nothing_under_run_is_listed_on_top_of_the_empty_run(self) -> None:
        # /run/user/<queue uid> is protected, but it is not in the empty
        # /run: listing it there would fail every service on a missing path.
        for kind in ("check", "pre-push", "canary"):
            inaccessible = self.listed(self.properties(self.argv(kind=kind)), "InaccessiblePaths")
            self.assertTrue(inaccessible)
            self.assertFalse([p for p in inaccessible if p.lstrip("-").startswith("/run/")],
                             inaccessible)
        self.assertIn(f"/run/user/{QUEUE_UID}", gaterun.protected_paths(self.config))

    def test_the_probe_sees_the_host_s_run(self) -> None:
        # The probe asks the plain permissions, which an empty /run hides.
        properties = self.properties(self.argv(kind="probe"))
        self.assertNotIn("/run", self.listed(properties, "TemporaryFileSystem"))
        self.assertEqual(self.listed(properties, "BindReadOnlyPaths"), [])

    def test_the_environment_is_built_from_nothing(self) -> None:
        argv = self.argv()
        start = argv.index("--")
        self.assertEqual(argv[start + 1:start + 3], [str(self.config.env_program), "-i"])
        assigned = [w.split("=", 1)[0] for w in argv[start + 3:] if "=" in w]
        self.assertEqual(sorted(assigned), sorted(
            w.split("=", 1)[0] for w in gaterun.allow_list(self.config)))
        self.assertEqual(argv[-6:], [str(self.config.python), "-I", "-S",
                                     str(self.config.exec_program), "/x/args", ID])

    def test_the_reset_service_runs_the_reset_program_only(self) -> None:
        argv = self.argv(arguments=None)
        self.assertEqual(argv[-3:], [str(self.config.reset_program), str(self.config.gate_root),
                                     f"{self.root}/checkout"])
        self.assertIn(f"--unit=lq-gate-{ID}-reset.service", argv)

    def test_a_special_character_in_a_token_refuses(self) -> None:
        import dataclasses
        for change in ({"gate_user": "a%n"}, {"gate_memory_max": "8G$X"},
                       {"python": Path("/a b")}):
            bad = dataclasses.replace(self.config, **change)
            with self.subTest(change=change), self.assertRaises(GateRunError):
                self.argv(bad)


class ExecuteTest(Fixture):
    def test_a_passing_command_gives_a_bound_verdict(self) -> None:
        self.commands()
        outcome = gaterun.execute(self.config, ID, self.host)
        self.assertEqual(outcome.outcome, "passed")
        digest = hashlib.sha256(self.arguments_seen).hexdigest()
        self.assertEqual(self.verdict(), f"{gaterun.VERDICT_SCHEMA} passed check 0 {TIP} "
                                         f"{TREE} {NONCE} {digest}\n")
        info = (self.root / "exchange/verdict" / ID).stat()
        self.assertEqual(info.st_mode & 0o777, 0o444)

    def test_the_arguments_file_names_the_command_and_goes(self) -> None:
        self.commands()
        gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.arguments_seen.split(b"\0"),
                         [ID.encode(), f"{self.root}/gate/attempt/work".encode(),
                          STEP.encode(), b"check", b"--tip", TIP.encode(), b"--tree",
                          TREE.encode(), b""])
        self.assertEqual(list((self.root / "exchange/args").iterdir()), [])

    def test_no_command_word_reaches_systemd_s_command_line(self) -> None:
        self.commands()
        gaterun.execute(self.config, ID, self.host)
        for word in (STEP, "--tip", TIP, "--tree", TREE):
            self.assertNotIn(word, self.ran[-1])

    def test_the_probe_is_given_every_protected_path(self) -> None:
        self.commands(kind="probe")
        gaterun.execute(self.config, ID, self.host)
        words = self.arguments_seen.split(b"\0")
        self.assertEqual(words[:3], [ID.encode(), b"/", PROBE.encode()])
        self.assertEqual([w.decode() for w in words[3:-1]],
                         [*gaterun.protected_paths(self.config), "--not-writable",
                          f"{self.root}/etc/gitconfig"])
        self.assertIn(f"{self.root}/state/keys/signing", gaterun.protected_paths(self.config))
        # The nix daemon's socket is world-reachable by design: only the
        # sandbox keeps the gate from it, so the probe never asks about it.
        self.assertNotIn(gaterun.NIX_DAEMON_SOCKET.encode(), words)

    def test_what_the_runner_knows_is_protected_whatever_the_list_says(self) -> None:
        # The signing key, the state directory and the queue's runtime
        # directory are named by the configuration itself: the probe checks
        # them closed, and the sandbox hides them, even when the list omits
        # them; a path is never given twice. The pinned git configuration is
        # readable by design (it holds no secret): the probe checks it is
        # not writable, and the sandbox hides it too.
        pinned = f"{self.root}/etc/gitconfig"
        forced = [f"{self.root}/state/keys/signing", f"{self.root}/state",
                  f"/run/user/{QUEUE_UID}"]
        for listed in ([], [f"{self.root}/queue-home"], [f"{self.root}/state"], forced):
            with self.subTest(listed=listed):
                config = dataclasses.replace(self.config, inaccessible=tuple(listed))
                protected = gaterun.protected_paths(config)
                self.assertEqual(protected[:len(listed)], listed)
                for path in forced:
                    self.assertIn(path, protected)
                    self.assertIn(path, gaterun.inaccessible_paths(config))
                self.assertEqual(len(protected), len(set(protected)), protected)
                self.assertEqual(gaterun.unwritable_paths(config), [pinned])
                self.assertIn(pinned, gaterun.inaccessible_paths(config))
                hidden = gaterun.inaccessible_paths(config)
                self.assertEqual(len(hidden), len(set(hidden)), hidden)

    def canary(self, output: bytes, status: int = 0):
        seen = {}

        def capturing(argv, timeout):
            self.ran.append(argv)
            # Both stages' arguments files, as the exec program reads them.
            pre = [w for w in argv if w.startswith("ExecStartPre=")][0].split(" ")
            main = argv[argv.index("--") + 1:]
            seen["pre"] = Path(pre[-2]).read_bytes(), pre[-1], os.stat(pre[-2]).st_mode & 0o777
            seen["main"] = Path(main[-2]).read_bytes(), main[-1], os.stat(main[-2]).st_mode & 0o777
            seen["pre_words"], seen["main_words"] = pre[1:-2], main[:-2]
            return status, output, b""

        self.host.run_capturing = capturing
        self.commands(kind="canary")
        return gaterun.execute(self.config, ID, self.host), seen

    def test_the_canary_passes_on_its_words_twice(self) -> None:
        outcome, seen = self.canary(gaterun.CANARY_OUTPUT)
        self.assertEqual(outcome.outcome, "passed")
        self.assertIn(" passed canary 0 ", self.verdict())
        printf = str(self.config.env_program.parent / "printf")
        expected = b"\0".join([ID.encode(), b"/", printf.encode(), b"%s\\n",
                               *(w.encode() for w in gaterun.CANARY_WORDS)]) + b"\0"
        # One arguments file per stage, alike, root's 0444, for this id; the
        # stages start alike, through the exec program.
        self.assertEqual(seen["pre"], (expected, ID, 0o444))
        self.assertEqual(seen["main"], (expected, ID, 0o444))
        self.assertEqual(seen["pre_words"][0], "-i")
        self.assertEqual(seen["pre_words"][1:], seen["main_words"][2:])
        self.assertEqual(seen["main_words"][:2], [str(self.config.env_program), "-i"])
        self.assertEqual(seen["main_words"][-1], str(self.config.exec_program))
        self.assertFalse(list((self.root / "exchange/args").iterdir()))

    def test_the_canary_fails_on_anything_else(self) -> None:
        words = "".join(w + "\n" for w in gaterun.CANARY_WORDS).encode()
        for name, output, status in (
                ("one stage only", words, 0),
                ("a word expanded", gaterun.CANARY_OUTPUT.replace(b"$HOME\n", b"/root\n", 1), 0),
                ("a quote dropped", gaterun.CANARY_OUTPUT.replace(b'"q"', b"q"), 0),
                ("a space split", gaterun.CANARY_OUTPUT.replace(b"a b\n", b"a\nb\n"), 0),
                ("one more line", gaterun.CANARY_OUTPUT + b"x\n", 0),
                ("no output", b"", 0),
                ("a failing status", gaterun.CANARY_OUTPUT, 1)):
            with self.subTest(name):
                command_id = hashlib.sha256(name.encode()).hexdigest()[:40] + "-" + "0" * 32
                self.host.run_capturing = lambda argv, timeout: (status, output, b"")
                self.commands(kind="canary", command_id=command_id)
                self.assertEqual(gaterun.execute(self.config, command_id, self.host).outcome,
                                 "failed")

    def test_a_failed_canary_says_its_status_and_what_it_printed_to_stderr(self) -> None:
        # The runner's own stderr is the only account of why a host's
        # canary fails: its status and the tail of its stderr, escaped.
        self.host.run_capturing = lambda argv, timeout: (
            127, b"", b"x" * 10000 + b"gateexec: cannot enter the scope\x1b[2K\n")
        self.commands(kind="canary")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            outcome = gaterun.execute(self.config, ID, self.host)
        said = stderr.getvalue()
        self.assertEqual(outcome.outcome, "failed")
        self.assertIn("exit 127", said)
        self.assertIn("gateexec: cannot enter the scope\\x1b[2K", said)
        self.assertNotIn("\x1b", said)
        self.assertLess(len(said), 6000)
        # A passing canary says nothing of its stderr.
        self.host.run_capturing = lambda argv, timeout: (0, gaterun.CANARY_OUTPUT, b"noise")
        self.commands(kind="canary", command_id=ID2)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(gaterun.execute(self.config, ID2, self.host).outcome, "passed")
        self.assertNotIn("noise", stderr.getvalue())

    def test_shown_stderr_cannot_reorder_or_hide_the_runner_s_line(self) -> None:
        # Format characters (Unicode Cf: bidirectional overrides and
        # isolates, zero-width ones, the BOM) reorder or hide what a reader
        # sees; C1 controls (U+009B is a one-character CSI) and the Unicode
        # line and paragraph separators act as the C0 ones do. Each comes
        # out escaped; tab and ordinary text, accented included, unchanged.
        hostile = ("ok\u202eevil\u202c|\u2066iso\u2069|zero\u200bwidth\u200d|"
                   "\ufeffbom|\u061c|c1\u009b2K|ls\u2028ps\u2029|tag\U000e0001|tab\there|é")
        said = gaterun._shown(hostile.encode())
        for raw, escaped in (("\u202e", "\\u202e"), ("\u202c", "\\u202c"),
                             ("\u2066", "\\u2066"), ("\u2069", "\\u2069"),
                             ("\u200b", "\\u200b"), ("\u200d", "\\u200d"),
                             ("\ufeff", "\\ufeff"), ("\u061c", "\\u061c"),
                             ("\u009b", "\\x9b"), ("\u2028", "\\u2028"),
                             ("\u2029", "\\u2029"), ("\U000e0001", "\\U000e0001")):
            with self.subTest(character=escaped):
                self.assertNotIn(raw, said)
                self.assertIn(escaped, said)
        self.assertIn("tab\there|é", said)
        self.assertTrue(said.startswith("ok\\u202eevil"), said)
        # Every character left is one a terminal shows as itself.
        import unicodedata
        self.assertFalse([c for c in said if c != "\t" and
                          unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")], said)

    def test_shown_stderr_cannot_pass_text_off_as_an_escape(self) -> None:
        # A literal backslash is escaped too, so the text "\x0a" a service
        # prints cannot pass for the escape of a newline it did not print.
        literal = gaterun._shown(b"one\\x0atwo")
        newline = gaterun._shown(b"one\ntwo")
        self.assertEqual(newline, "one\\x0atwo")
        self.assertEqual(literal, "one\\\\x0atwo")
        self.assertNotEqual(literal, newline)
        # And the shown text reads back as what was printed, both ways.
        for printed in ("one\\x0atwo", "one\ntwo", "a\\\\b\\", "x\\u202ey‮z"):
            with self.subTest(printed=printed):
                self.assertEqual(_unshown(gaterun._shown(printed.encode())), printed)

    def test_the_service_capture_keeps_status_output_and_stderr_apart(self) -> None:
        status, output, errors = gaterun._service_capture(
            ["sh", "-c", "printf out; printf err >&2; exit 3"], 30)
        self.assertEqual((status, output, errors), (3, b"out", b"err"))
        # Its stderr is bounded, by its tail.
        status, _, errors = gaterun._service_capture(
            ["sh", "-c", "head -c 100000 /dev/zero | tr '\\0' y >&2; printf end >&2"], 30)
        self.assertEqual(status, 0)
        self.assertLessEqual(len(errors), gaterun._MAX_CANARY_OUTPUT)
        self.assertTrue(errors.endswith(b"yend"))

    def test_no_configuration_defines_the_canary(self) -> None:
        kinds = dict(KINDS)
        kinds["canary"] = {"argv": [STEP], "network": []}
        with self.assertRaises(GateRunError):
            gaterun.parse_config(config_text(self.root, kinds=kinds).encode())

    def test_the_working_directory_is_a_real_one_inside_the_attempt(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (self.root / "gate/attempt/link").symlink_to(outside)
        (self.root / "gate/attempt/file").write_text("x")
        for cwd in ("link", "file", "missing", "work/../link"):
            with self.subTest(cwd=cwd):
                for name in ("verdict", "events"):
                    for entry in (self.root / "exchange" / name).iterdir():
                        entry.unlink()
                self.ran.clear()
                self.commands(cwd=cwd)
                if cwd == "work/../link":
                    with self.assertRaises(GateRunError):
                        gaterun.execute(self.config, ID, self.host)
                    continue
                self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome,
                                 "refused")
                self.assertEqual(self.ran, [])

    def test_a_failing_command(self) -> None:
        self.commands()
        self.status = 3
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "failed")
        self.assertIn(" failed check 3 ", self.verdict())

    def test_a_leftover_is_killed_and_said(self) -> None:
        self.commands()
        self.leftover = True
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome,
                         "leftover-killed")
        self.assertIn(" leftover-killed check 0 ", self.verdict())
        self.assertFalse((self.root / "proc/4242").exists())

    def test_a_cgroup_left_behind_is_killed_whole(self) -> None:
        self.commands()
        cgroup = self.root / "cgroup" / gaterun.unit_name(ID)
        cgroup.mkdir()
        killed = []

        def sleep(_):
            # The kernel removes the cgroup only once cgroup.kill was written.
            kill = cgroup / "cgroup.kill"
            if kill.exists() and kill.read_text() == "1":
                killed.append(1)
                shutil.rmtree(cgroup, True)

        self.host.sleep = sleep
        gaterun.execute(self.config, ID, self.host)
        self.assertEqual(killed, [1])
        self.assertFalse(cgroup.exists())

    def test_a_process_forked_while_killing_is_killed_on_the_next_pass(self) -> None:
        self.commands()
        self.leftover = True
        forked = []

        def kill(pid, uid):
            shutil.rmtree(self.root / "proc" / str(pid), True)
            if not forked:
                # It forked before it died.
                child = self.root / "proc/4343"
                child.mkdir()
                (child / "status").write_text(f"Uid:\t1\t{GATE_UID}\t1\t1\n")
            forked.append(pid)

        self.host.kill = kill
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "leftover-killed")
        self.assertEqual(forked, [4242, 4343])

    def test_an_interrupted_service_is_ended(self) -> None:
        self.commands()
        cgroup = self.root / "cgroup" / gaterun.unit_name(ID)

        def interrupted(argv, timeout):
            cgroup.mkdir()
            raise gaterun.Interrupted("SIGTERM")

        def sleep(_):
            if (cgroup / "cgroup.kill").exists():
                shutil.rmtree(cgroup, True)

        self.host.run_service = interrupted
        self.host.sleep = sleep
        with self.assertRaises(gaterun.Interrupted):
            gaterun.execute(self.config, ID, self.host)
        self.assertFalse(cgroup.exists())
        self.assertIn(" refused check - ", self.verdict())

    def test_a_cgroup_that_will_not_go_refuses(self) -> None:
        self.commands()
        (self.root / "cgroup" / gaterun.unit_name(ID)).mkdir()
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "refused")

    def test_a_process_that_kept_only_the_gate_s_file_system_uid_is_the_gate_s(self) -> None:
        for fields in ((GATE_UID, 1, 1, 1), (1, GATE_UID, 1, 1), (1, 1, GATE_UID, 1),
                       (1, 1, 1, GATE_UID)):
            with self.subTest(fields=fields):
                pid = self.root / "proc/91"
                pid.mkdir(exist_ok=True)
                (pid / "status").write_text("Uid:\t" + "\t".join(map(str, fields)) + "\n")
                self.assertEqual(gaterun.gate_processes(self.root / "proc", GATE_UID), [91])
                shutil.rmtree(pid)
        pid = self.root / "proc/92"
        pid.mkdir()
        (pid / "status").write_text("Uid:\t1\t1\t1\t1\n")
        self.assertEqual(gaterun.gate_processes(self.root / "proc", GATE_UID), [])

    def test_a_gate_root_below_a_writable_directory_refuses(self) -> None:
        gaterun.check_cwd(self.config, "work", self.host)
        self.root.chmod(0o777)
        self.addCleanup(self.root.chmod, 0o755)
        with self.assertRaises(GateRunError) as caught:
            gaterun.check_cwd(self.config, "work", self.host)
        self.assertIn(str(self.root), str(caught.exception))

    def test_a_second_runner_refuses_while_one_runs(self) -> None:
        import fcntl

        self.commands()
        lock = self.root / "exchange/lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with self.assertRaises(GateRunError) as caught:
            gaterun.execute(self.config, ID, self.host)
        self.assertIn("another runner", str(caught.exception))
        self.assertEqual(self.ran, [])
        self.assertFalse((self.root / "exchange/verdict" / ID).exists())
        # Shared would not do either: two runners must never both hold it.
        fcntl.flock(fd, fcntl.LOCK_SH)
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        fcntl.flock(fd, fcntl.LOCK_UN)
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")

    def test_the_probe_refuses_what_the_queue_protects_and_the_configuration_does_not(self) -> None:
        # The queue names its own paths; a configuration that neither hides
        # and probes one (in inaccessible, or below an entry of it) nor
        # names it as the pinned configuration refuses the probe, before
        # any service, so the start refuses.
        for path in (f"{self.root}/store", f"{self.root}/queue-home2", "/etc/lq/main.env",
                     f"{self.root}/etc", f"{self.root}/etc/gitconfig.d"):
            with self.subTest(path=path):
                (self.root / "state/commands" / f"{ID}.json").unlink(missing_ok=True)
                table = json.loads(self.commands(kind="probe").read_text())
                self.commands(kind="probe", protected=[*table["protected"], path])
                with self.assertRaises(GateRunError) as caught:
                    gaterun.execute(self.config, ID, self.host)
                self.assertIn(path, str(caught.exception))
                self.assertEqual(self.ran, [])
        (self.root / "state/commands" / f"{ID}.json").unlink()
        self.commands(kind="probe")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")

    def test_the_probe_asks_the_nix_daemon_as_each_user(self) -> None:
        self.commands(kind="probe")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        asked = [(argv, uid) for argv, uid in self.nix_calls if uid is not None]
        self.assertEqual(sorted(uid for _, uid in asked), sorted([GATE_UID, QUEUE_UID]))
        for argv, _ in asked:
            self.assertEqual(argv, [str(gaterun.NIX), "store", "info", "--store", "daemon",
                                    "--json"])
        self.assertIn(([str(gaterun.NIX), "config", "show", "--json"], None), self.nix_calls)
        # Not for another kind.
        self.nix_calls.clear()
        self.commands(command_id=ID2)
        gaterun.execute(self.config, ID2, self.host)
        self.assertEqual(self.nix_calls, [])

    def test_an_older_nix_s_numeric_distrust_is_distrust(self) -> None:
        # Nix before 2.34 prints the flag as a number: 0 for not trusted.
        self.nix_trusted = {GATE_UID: b'{"trusted":0,"url":"daemon","version":"2.31.3"}',
                            QUEUE_UID: b'{"trusted":0,"url":"daemon","version":"2.31.3"}'}
        self.commands(kind="probe")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            outcome = gaterun.execute(self.config, ID, self.host)
        self.assertNotIn("distrusts", stderr.getvalue())
        self.assertNotEqual(outcome.outcome, "refused")
        self.assertNotEqual(self.ran, [])

    def test_a_user_the_nix_daemon_trusts_refuses_the_probe(self) -> None:
        # Either can add store paths unsigned, which breaks the store-path
        # pin of everything root runs; asked of the running daemon.
        cases = [
            ("the gate user trusted", lambda: self.nix_trusted.update(
                {GATE_UID: b'{"trusted":true,"url":"daemon"}'}), "lq-gate"),
            ("the queue user trusted", lambda: self.nix_trusted.update(
                {QUEUE_UID: b'{"trusted":1}'}), "lq-queue"),
            ("no answer", lambda: self.nix_trusted.update({GATE_UID: b'{"url":"daemon"}'}),
             "lq-gate"),
            # Only false, or the 0 an older nix prints for it, says distrust.
            ("a string zero", lambda: self.nix_trusted.update({GATE_UID: b'{"trusted":"0"}'}),
             "lq-gate"),
            ("a float zero", lambda: self.nix_trusted.update({GATE_UID: b'{"trusted":0.0}'}),
             "lq-gate"),
            ("another number", lambda: self.nix_trusted.update({QUEUE_UID: b'{"trusted":2}'}),
             "lq-queue"),
            ("null", lambda: self.nix_trusted.update({QUEUE_UID: b'{"trusted":null}'}),
             "lq-queue"),
            ("not JSON", lambda: self.nix_trusted.update({QUEUE_UID: b"trusted: false"}),
             "lq-queue"),
            ("nix failed", lambda: setattr(self, "nix_status", 1), "nix"),
            # An answer from a nix that failed is no answer.
            ("store info failed", lambda: setattr(self, "nix_status", {GATE_UID: 1}),
             "exit 1"),
            ("everyone trusted", lambda: self.nix_config.update(
                {"trusted-users": {"value": ["root", "*"]}}), "trusted-users"),
            ("the gate user by name", lambda: self.nix_config.update(
                {"trusted-users": {"value": ["lq-gate"]}}), "lq-gate"),
            ("the queue user's group", lambda: (self.nix_config.update(
                {"trusted-users": {"value": ["@builders"]}}),
                self.groups.update({"builders": {"lq-queue"}})), "lq-queue"),
            ("signatures not required", lambda: self.nix_config.update(
                {"require-sigs": {"value": False}}), "require-sigs"),
            ("no require-sigs", lambda: self.nix_config.pop("require-sigs"), "require-sigs"),
        ]
        for number, (name, change, said) in enumerate(cases):
            with self.subTest(name=name):
                saved = (dict(self.nix_trusted), json.loads(json.dumps(self.nix_config)),
                         self.nix_status, {k: set(v) for k, v in self.groups.items()})
                command_id = f"{TIP}-{number:032x}"
                self.commands(kind="probe", command_id=command_id)
                change()
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    outcome = gaterun.execute(self.config, command_id, self.host)
                self.assertEqual(outcome.outcome, "refused")
                self.assertIn(said, stderr.getvalue())
                self.assertEqual(self.ran, [])
                self.nix_trusted, self.nix_config, self.nix_status, self.groups = saved

    def plant_shm(self) -> Path:
        """Gate-owned entries in the host's /dev/shm, as an earlier command
        could leave them: a file, a nested folder, a socket, and a link to
        a file outside, which must survive the sweep."""
        import socket

        shm = self.root / "shm"
        outside = self.root / "outside"
        outside.write_text("keep")
        (shm / "segment").write_text("x")
        (shm / "folder/nested").mkdir(parents=True)
        (shm / "folder/nested/file").write_text("x")
        (shm / "link").symlink_to(outside)
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(shm / "sock"))
        return outside

    def test_the_gate_user_s_shm_is_swept_before_each_command(self) -> None:
        # The services see a private /dev/shm; the host's must hold nothing
        # of the gate user's when any command starts, the reset included.
        outside = self.plant_shm()
        self.commands(kind="prepare")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        self.assertGreaterEqual(len(self.shm_seen), 2)
        self.assertEqual(self.shm_seen, [[]] * len(self.shm_seen))
        self.assertEqual(outside.read_text(), "keep")
        # Again before the next command.
        self.plant_shm()
        self.shm_seen.clear()
        self.commands(command_id=ID2)
        gaterun.execute(self.config, ID2, self.host)
        self.assertEqual(self.shm_seen, [[]])

    def test_the_shm_sweep_keeps_what_is_not_the_gate_user_s(self) -> None:
        self.plant_shm()
        host = dataclasses.replace(self.host, uid_map={GATE_UID: ME + 1, QUEUE_UID: ME})
        self.assertEqual(gaterun.sweep_shm(self.config, host), [])
        self.assertEqual(sorted(os.listdir(self.root / "shm")),
                         ["folder", "link", "segment", "sock"])
        # Control: as the gate user's, all four go.
        self.assertEqual(sorted(gaterun.sweep_shm(self.config, self.host)),
                         ["folder", "link", "segment", "sock"])
        self.assertEqual(os.listdir(self.root / "shm"), [])

    def test_one_runner_at_a_time_per_gate_user(self) -> None:
        # Another instance (its own exchange and gate root) with the same
        # gate user: its runner kills the gate user's processes and sweeps
        # its IPC, so the two must never run side by side.
        import fcntl

        self.commands()
        lock = self.root / "run" / f"landing-queue-gate-{GATE_UID}.lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with self.assertRaises(GateRunError) as caught:
            gaterun.execute(self.config, ID, self.host)
        self.assertIn("gate user", str(caught.exception))
        self.assertEqual(self.ran, [])
        self.assertFalse((self.root / "exchange/verdict" / ID).exists())
        # The exchange's own lock is free: it is the gate user's that refused.
        probe = os.open(self.root / "exchange/lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
        # Another gate user's lock does not hold this one up.
        fcntl.flock(fd, fcntl.LOCK_UN)
        other = self.root / "run" / f"landing-queue-gate-{GATE_UID + 1}.lock"
        held = os.open(other, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX)
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")

    def test_the_gate_user_s_lock_is_a_file_only_root_can_write(self) -> None:
        self.commands()
        lock = self.root / "run" / f"landing-queue-gate-{GATE_UID}.lock"
        target = self.root / "elsewhere"
        target.write_text("")
        for make in (lambda: lock.symlink_to(target),
                     lambda: (lock.write_text(""), lock.chmod(0o666)),
                     lambda: lock.mkdir()):
            with self.subTest(make=make):
                make()
                with self.assertRaises(GateRunError):
                    gaterun.execute(self.config, ID, self.host)
                self.assertEqual(self.ran, [])
                lock.rmdir() if lock.is_dir() and not lock.is_symlink() else lock.unlink()
        (self.root / "run").chmod(0o777)
        self.addCleanup((self.root / "run").chmod, 0o755)
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.ran, [])

    def test_a_reused_id_refuses_before_its_command_runs(self) -> None:
        self.commands()
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        first = self.verdict()
        ran = len(self.ran)
        self.commands()
        with self.assertRaises(GateRunError) as caught:
            gaterun.execute(self.config, ID, self.host)
        self.assertIn("runs once", str(caught.exception))
        self.assertEqual(len(self.ran), ran)
        self.assertEqual(self.verdict(), first)
        # A link planted in the verdict's place counts as a verdict too.
        other = "c" * 40 + "-" + "d" * 32
        (self.root / "exchange/verdict" / other).symlink_to(self.root / "nowhere")
        self.commands(command_id=other)
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, other, self.host)
        self.assertEqual(len(self.ran), ran)

    def test_a_root_file_is_never_written_over(self) -> None:
        # O_EXCL: a verdict or event file that appeared after the runs-once
        # check (even one writable, where truncating it would succeed) is
        # refused, never replaced.
        verdicts = self.root / "exchange/verdict"
        existing = verdicts / ID
        existing.write_text("theirs\n")
        existing.chmod(0o644)
        with self.assertRaises(GateRunError):
            gaterun.write_root_file(verdicts, ID, b"ours\n", self.host)
        self.assertEqual(existing.read_text(), "theirs\n")

    def test_a_lingering_gate_user_refuses(self) -> None:
        self.commands()
        (self.root / "linger").mkdir()
        (self.root / "linger" / "lq-other").write_text("")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        (self.root / "linger" / "lq-gate").write_text("")
        self.commands(command_id="e" * 40 + "-" + "f" * 32)
        with self.assertRaises(GateRunError) as caught:
            gaterun.execute(self.config, "e" * 40 + "-" + "f" * 32, self.host)
        self.assertIn("lingers", str(caught.exception))

    def test_a_lock_others_can_write_refuses(self) -> None:
        self.commands()
        lock = self.root / "exchange/lock"
        lock.write_text("")
        lock.chmod(0o666)
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.ran, [])

    def test_a_leftover_before_the_command_is_ended_first(self) -> None:
        self.commands()
        pid = self.root / "proc/77"
        pid.mkdir()
        (pid / "status").write_text(f"Uid:\t{GATE_UID}\t{GATE_UID}\t{GATE_UID}\t{GATE_UID}\n")
        gaterun.execute(self.config, ID, self.host)
        self.assertFalse(pid.exists())

    def test_prepare_resets_then_runs(self) -> None:
        self.commands(kind="prepare")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        self.assertIn(str(self.config.reset_program), self.ran[0])
        self.assertEqual(self.ran[1][-1], ID)
        self.assertFalse((self.root / "exchange/events" / ID).exists())

    def test_a_planted_entry_is_an_event(self) -> None:
        self.commands(kind="prepare")
        shutil.rmtree(self.root / "gate/attempt")
        (self.root / "gate/attempt").symlink_to(self.root / "state")

        def reset(argv, timeout):
            self.ran.append(argv)
            if str(self.config.reset_program) in argv:
                (self.root / "gate/attempt").unlink()
                (self.root / "gate/attempt").mkdir()
            return 0

        self.host.run_service = reset
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        self.assertEqual((self.root / "exchange/events" / ID).read_text(),
                         f"{gaterun.EVENT_SCHEMA} planted-entry symlink\n")

    def test_an_entry_that_comes_back_refuses(self) -> None:
        self.commands(kind="prepare")
        shutil.rmtree(self.root / "gate/attempt")
        (self.root / "gate/attempt").write_text("planted")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "refused")
        self.assertEqual(len(self.ran), 1)
        self.assertIn(" refused prepare - ", self.verdict())

    def test_a_failed_reset_refuses(self) -> None:
        self.commands(kind="prepare")
        self.status = 1
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "refused")
        self.assertEqual(len(self.ran), 1)

    def test_no_verdict_without_a_trusted_commands_file(self) -> None:
        cases = {"mode": lambda: self.commands(mode=0o644),
                 "other id": lambda: self.commands(id="0" * 40 + "-" + "1" * 32),
                 "missing": lambda: None}
        for name, make in cases.items():
            with self.subTest(name=name):
                shutil.rmtree(self.root / "state/commands")
                (self.root / "state/commands").mkdir(mode=0o700)
                make()
                with self.assertRaises(GateRunError):
                    gaterun.execute(self.config, ID, self.host)
                self.assertFalse((self.root / "exchange/verdict" / ID).exists())
                self.assertEqual(self.ran, [])

    def test_a_kind_the_configuration_does_not_allow_runs_nothing(self) -> None:
        self.commands(kind="pre-push")
        config = gaterun.parse_config(config_text(self.root,
                                                  kinds={"check": KINDS["check"]}).encode())
        with self.assertRaises(GateRunError):
            gaterun.execute(config, ID, self.host)
        self.assertEqual(self.ran, [])

    def test_ptrace_must_be_restricted(self) -> None:
        self.commands()
        (self.root / "proc/sys/kernel/yama/ptrace_scope").write_text("0\n")
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.ran, [])

    def test_hard_links_must_be_protected(self) -> None:
        # The control is every other test of this class: "1" runs.
        self.commands()
        for value in ("0\n", "2\n", ""):
            with self.subTest(value=value):
                (self.root / "proc/sys/fs/protected_hardlinks").write_text(value)
                with self.assertRaises(GateRunError) as caught:
                    gaterun.execute(self.config, ID, self.host)
                self.assertIn("protected_hardlinks", str(caught.exception))
        (self.root / "proc/sys/fs/protected_hardlinks").unlink()
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.ran, [])

    def test_the_verdict_directory_must_be_0755(self) -> None:
        self.commands()
        # Not writable by others (which the directory check refuses on its
        # own), but not readable by the queue either: 0755 exactly.
        (self.root / "exchange/verdict").chmod(0o700)
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.ran, [])

    def test_a_verdict_is_never_replaced(self) -> None:
        self.commands()
        (self.root / "exchange/verdict" / ID).write_text("forged\n")
        with self.assertRaises(GateRunError):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(self.verdict(), "forged\n")

    def test_old_verdicts_are_pruned_and_recent_ones_kept(self) -> None:
        old = self.root / "exchange/verdict/old"
        recent = self.root / "exchange/verdict/recent"
        old.write_text("x")
        recent.write_text("x")
        gaterun.prune(self.root / "exchange/verdict", 1200, self.host,
                      now=recent.stat().st_ctime + 1199)
        self.assertTrue(recent.exists())
        self.assertTrue(old.exists())
        gaterun.prune(self.root / "exchange/verdict", 1200, self.host,
                      now=old.stat().st_ctime + 1201)
        self.assertFalse(old.exists())


REFS = (b"refs/heads/main " + b"a" * 40 + b" refs/heads/main " + b"b" * 40 + b"\n"
        b"refs/tags/v1 " + b"c" * 40 + b" refs/tags/v1 " + b"0" * 40 + b"\n")


def at(path: str) -> UnixSocket:
    """A socket as the dump gives one bound at ``path``: its file the one
    there now, as root resolves it, or none when nothing is."""
    try:
        info = os.stat(path)
    except OSError:
        return UnixSocket(path.encode(), None)
    return UnixSocket(path.encode(), (info.st_dev, info.st_ino & 0xFFFFFFFF))


def dumped(name: bytes) -> UnixSocket:
    """This process's socket bound at ``name``, from the real kernel's dump."""
    found = [unix for _, unix in gaterun._parse_chunks(gaterun._dump_here())
             if unix.name == name]
    assert len(found) == 1, (name, found)
    return found[0]


class SocketSweepTest(Fixture):
    """Before each command (the probe's aside), root lists every bound Unix
    socket of the host, in every network namespace, and refuses unless each
    the gate could see is hidden from the command or named by its kind.
    Real sockets on the real file system; the list of sockets is given,
    or read from the real kernel."""

    def setUp(self) -> None:
        super().setUp()
        # The fixture lives under the temporary directory, which the
        # sandbox hides: the hidden roots here are the fixture's own.
        self.host.hidden_roots = (f"{self.root}/run", f"{self.root}/home")
        self.sockets: list[UnixSocket] = []
        self.host.unix_sockets = lambda: list(self.sockets)
        # The fixture's device is taken to be mounted at the fixture's
        # root only, so a walk reads the fixture, not the whole disk.
        self.device = os.stat(self.root).st_dev
        self.host.mounts = lambda: [(self.device, "/", str(self.root))]
        for name in ("srv", "home", "queue-home"):
            (self.root / name).mkdir(exist_ok=True)

    def bind(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listening.close)
        listening.bind(str(path))
        return path

    def outcome(self, kind: str = "check", config=None) -> str:
        self.commands(kind=kind)
        if kind == "pre-push":
            self.host.read_input = lambda limit: b""
        return gaterun.execute(config or self.config, ID, self.host).outcome

    def refused_naming(self, *paths: Path) -> str:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(self.outcome(), "refused")
        self.assertEqual(self.ran, [])
        for path in paths:
            self.assertIn(str(path), stderr.getvalue())
        return stderr.getvalue()

    def with_sockets(self, **kinds_sockets):
        kinds = {kind: dict(spec) for kind, spec in KINDS.items()}
        for kind, sockets in kinds_sockets.items():
            kinds[kind.replace("_", "-")]["sockets"] = sockets
        return gaterun.parse_config(config_text(self.root, kinds=kinds).encode())

    def test_a_socket_the_gate_could_reach_refuses_and_nothing_runs(self) -> None:
        exposed = self.bind(self.root / "srv/api.sock")
        self.sockets = [at(str(exposed))]
        self.refused_naming(exposed)
        self.assertIn("refused", self.verdict())

    def test_control_with_no_socket_it_runs(self) -> None:
        self.assertEqual(self.outcome(), "passed")
        self.assertEqual(len(self.ran), 1)

    def test_a_socket_the_kind_names_runs(self) -> None:
        named = self.bind(self.root / "srv/api.sock")
        self.sockets = [at(str(named))]
        self.assertEqual(self.outcome(config=self.with_sockets(check=[str(named)])), "passed")

    def test_a_socket_another_kind_names_is_hidden_from_this_one(self) -> None:
        named = self.bind(self.root / "srv/api.sock")
        self.sockets = [at(str(named))]
        config = self.with_sockets(pre_push=[str(named)])
        self.assertEqual(self.outcome(config=config), "passed")
        self.assertIn(str(named.parent), gaterun.service_inaccessible(config, "check"))

    def test_a_later_socket_in_another_kind_s_directory_is_hidden_with_it(self) -> None:
        # Bound beside the named one (a daemon binding again, or late): the
        # other kinds cannot reach it, the naming kind can.
        named = self.bind(self.root / "srv/api/api.sock")
        late = self.bind(self.root / "srv/api/late.sock")
        self.sockets = [at(str(named)), at(str(late))]
        config = self.with_sockets(pre_push=[str(named)])
        self.assertEqual(self.outcome(config=config), "passed")
        (self.root / "exchange/verdict" / ID).unlink()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(self.outcome(kind="pre-push", config=config), "refused")
        self.assertIn(str(late), stderr.getvalue())
        self.assertNotIn(str(named), stderr.getvalue().replace(str(late), ""))

    def missing_directory_refusal(self, config) -> str:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(self.outcome(config=config), "refused")
        self.assertEqual(self.ran, [])
        return stderr.getvalue()

    def test_a_missing_socket_directory_refuses(self) -> None:
        # Another kind's directory, hidden from this one: missing now, a
        # daemon could make it once the command runs.
        config = self.with_sockets(pre_push=[f"{self.root}/srv/api/api.sock"])
        said = self.missing_directory_refusal(config)
        self.assertIn(f"{self.root}/srv/api", said)
        self.assertIn("is not a directory", said)
        # The control: present as itself, the command runs.
        (self.root / "exchange/verdict" / ID).unlink()
        (self.root / "srv/api").mkdir()
        self.assertEqual(self.outcome(config=config), "passed")

    def test_a_socket_directory_that_is_a_link_refuses(self) -> None:
        (self.root / "srv/real").mkdir()
        (self.root / "srv/api").symlink_to(self.root / "srv/real")
        config = self.with_sockets(pre_push=[f"{self.root}/srv/api/api.sock"])
        self.assertIn(f"{self.root}/srv/api", self.missing_directory_refusal(config))

    def test_a_socket_directory_that_is_a_file_refuses(self) -> None:
        # Not a link, so the path is its own: the file type alone tells.
        (self.root / "srv/api").write_text("")
        config = self.with_sockets(pre_push=[f"{self.root}/srv/api/api.sock"])
        said = self.missing_directory_refusal(config)
        self.assertIn(f"{self.root}/srv/api", said)
        self.assertIn("a link or another file", said)

    def test_a_socket_directory_under_a_link_refuses(self) -> None:
        (self.root / "srv/real/api").mkdir(parents=True)
        (self.root / "srv/via").symlink_to(self.root / "srv/real")
        config = self.with_sockets(pre_push=[f"{self.root}/srv/via/api/api.sock"])
        said = self.missing_directory_refusal(config)
        self.assertIn(f"{self.root}/srv/via/api", said)
        self.assertIn("link", said)

    def test_the_probe_does_not_need_the_socket_directories(self) -> None:
        # The probe hides nothing, so a missing directory is not its.
        config = self.with_sockets(pre_push=[f"{self.root}/srv/api/api.sock"])
        self.commands(kind="probe")
        self.assertEqual(gaterun.execute(config, ID, self.host).outcome, "passed")

    def test_a_socket_under_a_hidden_path_runs(self) -> None:
        for path in (self.root / "queue-home/agent.sock", self.root / "home/u/x.sock",
                     self.root / "run/dbus/system_bus_socket"):
            with self.subTest(path=path):
                self.sockets = [at(str(self.bind(path)))]
                self.ran.clear()
                self.assertEqual(self.outcome(), "passed")
                (self.root / "exchange/verdict" / ID).unlink()

    def test_a_socket_is_judged_where_it_really_is(self) -> None:
        # Bound through a link: the gate reaches it at its real place.
        real = self.bind(self.root / "srv/real/api.sock")
        (self.root / "srv/link").symlink_to(self.root / "srv/real")
        self.sockets = [at(f"{self.root}/srv/link/api.sock")]
        self.refused_naming(real)
        # And a link into a hidden path is hidden.
        (self.root / "exchange/verdict" / ID).unlink()
        hidden = self.bind(self.root / "queue-home/agent.sock")
        (self.root / "srv/into-home").symlink_to(self.root / "queue-home")
        self.sockets = [at(f"{self.root}/srv/into-home/agent.sock")]
        self.assertEqual(self.outcome(), "passed")
        self.assertTrue(real.exists() and hidden.exists())

    def test_a_renamed_socket_is_found_where_it_is_now(self) -> None:
        # The kernel keeps the bind name; the file is elsewhere.
        bound = self.bind(self.root / "home/bound.sock")
        self.sockets = [dumped(str(bound).encode())]
        moved = self.root / "srv/moved.sock"
        os.rename(bound, moved)
        self.refused_naming(moved)
        # Control: renamed to another hidden place, it is unreachable.
        (self.root / "exchange/verdict" / ID).unlink()
        os.rename(moved, self.root / "home/elsewhere.sock")
        self.assertEqual(self.outcome(), "passed")

    def test_a_second_link_at_a_visible_path_refuses(self) -> None:
        hidden = self.bind(self.root / "home/agent.sock")
        self.sockets = [dumped(str(hidden).encode())]
        # Control: one link, under a hidden root.
        self.assertEqual(self.outcome(), "passed")
        (self.root / "exchange/verdict" / ID).unlink()
        self.ran.clear()
        linked = self.root / "srv/agent.sock"
        os.link(hidden, linked)
        self.refused_naming(linked)

    def test_a_relative_name_beginning_with_at_is_a_path_socket(self) -> None:
        # /proc/net/unix showed it as "@api", which read as abstract.
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listening.close)
        here = os.getcwd()
        os.chdir(self.root / "srv")
        try:
            listening.bind("@api")
        finally:
            os.chdir(here)
        unix = dumped(b"@api")
        self.assertIsNotNone(unix.file)
        self.sockets = [unix]
        self.refused_naming(self.root / "srv/@api")

    def test_an_unlinked_socket_is_passed_over(self) -> None:
        gone = self.bind(self.root / "srv/gone.sock")
        self.sockets = [dumped(str(gone).encode())]
        gone.unlink()
        self.assertEqual(self.outcome(), "passed")

    def test_a_device_mounted_only_under_hidden_trees_is_not_walked(self) -> None:
        bound = self.bind(self.root / "home/bound.sock")
        self.sockets = [dumped(str(bound).encode())]
        os.rename(bound, self.root / "srv/moved.sock")
        self.host.mounts = lambda: [(self.device, "/", f"{self.root}/home")]
        self.host.walk_limit = 0          # a walk would refuse
        self.assertEqual(self.outcome(), "passed")

    def test_a_walk_past_its_limit_refuses_naming_the_socket(self) -> None:
        bound = self.bind(self.root / "home/bound.sock")
        self.sockets = [dumped(str(bound).encode())]
        os.rename(bound, self.root / "home/moved.sock")
        self.host.walk_limit = 1
        said = self.refused_naming()
        self.assertIn(repr(str(bound).encode()), said)
        self.assertIn("1 entries", said)

    def test_the_walk_does_not_enter_hidden_trees(self) -> None:
        # /nix/store shares the root's device on most hosts: a walk that
        # entered what the service cannot see would read it all, and pass
        # its limit. The limit here fits the visible entries exactly.
        for number in range(100):
            (self.root / "home" / f"f{number}").write_text("")
        bound = self.bind(self.root / "home/bound.sock")
        self.sockets = [dumped(str(bound).encode())]
        os.rename(bound, self.root / "home/moved.sock")
        hidden = [str(self.root / "home"), str(self.root / "run")]
        visible, stack = 0, [str(self.root)]
        while stack:
            entries = list(os.scandir(stack.pop()))
            visible += len(entries)
            stack += [e.path for e in entries if e.is_dir(follow_symlinks=False)
                      and not any(e.path == top for top in hidden)]
        self.host.walk_limit = visible
        self.assertEqual(self.outcome(), "passed")

    def stat_as(self, devices: dict) -> None:
        """lstat as a file system would answer whose stat device is not
        the kernel's: each path at or under a key reports that device."""
        def lstat(path):
            info = os.lstat(path)
            for top, device in devices.items():
                if str(path) == str(top) or str(path).startswith(f"{top}/"):
                    fields = list(info)
                    fields[2] = device
                    return os.stat_result(fields)
            return info
        self.host.lstat = lstat

    def moved_socket(self, to: str = "srv/moved.sock") -> Path:
        # A socket not where it was bound, so a walk looks for it.
        bound = self.bind(self.root / "home/bound.sock")
        self.sockets = [dumped(str(bound).encode())]
        os.rename(bound, self.root / to)
        return self.root / to

    def test_the_walk_stays_on_the_socket_s_device(self) -> None:
        # Another device's mount under the walked one is not entered,
        # though a socket there has this one's inode (the control for the
        # next test: the same entry, listed as a mount point).
        (self.root / "srv/other").mkdir()
        self.moved_socket("srv/other/moved.sock")
        other = self.device + 1
        self.stat_as({self.root / "srv/other": other})
        self.host.mounts = lambda: [(self.device, "/", str(self.root)),
                                    (other, "/", str(self.root / "srv/other"))]
        self.assertEqual(self.outcome(), "passed")

    def test_another_device_inside_a_mount_that_is_no_mount_point_refuses(self) -> None:
        # A btrfs subvolume, or a file of overlayfs's upper layer: stat
        # gives a device that matches no socket, and the walk passed every
        # entry over, so the socket went unjudged.
        (self.root / "srv/sub").mkdir()
        self.moved_socket("srv/sub/moved.sock")
        self.stat_as({self.root / "srv/sub": self.device + 1})
        said = self.refused_naming(self.root / "srv/sub")
        self.assertIn("is no mount point", said)

    def test_a_mount_whose_stat_device_is_not_mountinfo_s_refuses(self) -> None:
        self.moved_socket()
        self.stat_as({self.root: self.device + 7})
        said = self.refused_naming(self.root)
        self.assertIn("but stat gives", said)

    def test_a_bind_name_on_a_device_mounted_twice_is_walked(self) -> None:
        # A bind mount is a second path to the file; the walk, which
        # reads every mount of the device, is taken (here it refuses at
        # once). The control: one mount, root /, takes the bind name.
        hidden = self.bind(self.root / "home/agent.sock")
        self.sockets = [dumped(str(hidden).encode())]
        self.host.walk_limit = 0
        self.assertEqual(self.outcome(), "passed")
        (self.root / "exchange/verdict" / ID).unlink()
        self.ran.clear()
        (self.root / "srv/alias").mkdir()
        self.host.mounts = lambda: [(self.device, "/", str(self.root)),
                                    (self.device, "/home", str(self.root / "srv/alias"))]
        self.assertIn("0 entries", self.refused_naming())

    def test_a_bind_name_whose_one_mount_is_of_a_part_is_walked(self) -> None:
        hidden = self.bind(self.root / "home/agent.sock")
        self.sockets = [dumped(str(hidden).encode())]
        self.host.walk_limit = 0
        self.host.mounts = lambda: [(self.device, "/part", str(self.root))]
        self.assertIn("0 entries", self.refused_naming())

    def test_sockets_of_one_device_share_one_walk(self) -> None:
        first = self.bind(self.root / "home/first.sock")
        second = self.bind(self.root / "home/second.sock")
        self.sockets = [dumped(str(first).encode()), dumped(str(second).encode())]
        os.rename(first, self.root / "srv/first.sock")
        os.rename(second, self.root / "srv/second.sock")
        tops = []

        def lstat(path):
            if str(path) == str(self.root):
                tops.append(path)
            return os.lstat(path)

        self.host.lstat = lstat
        said = self.refused_naming(self.root / "srv/first.sock", self.root / "srv/second.sock")
        self.assertTrue(said)
        self.assertEqual(len(tops), 1)

    def test_what_is_no_reachable_socket_is_passed_over(self) -> None:
        # Abstract and unnamed sockets (the Landlock scope's), a path gone
        # or a file that is no socket now, and the gate root (the gate's own).
        (self.root / "srv/plain").write_text("x")
        own = self.bind(self.root / "gate/attempt/work/own.sock")
        self.sockets = [UnixSocket(b"\0/tmp/.X11-unix/X0", None), UnixSocket(b"", None),
                        at(f"{self.root}/srv/gone.sock"), at(f"{self.root}/srv/plain"),
                        at(str(own))]
        self.assertEqual(self.outcome(), "passed")

    def test_the_nix_sockets_are_judged_as_the_service_hides_them(self) -> None:
        # Paths outside the fixture: judged by name, never bound here.
        config = self.config
        self.assertEqual(gaterun.exposed_sockets(config, "check", [], ()), [])
        hidden = [p.lstrip("-") for p in gaterun.service_inaccessible(config, "check")]
        self.assertIn(gaterun.NIX_GC_SOCKET, hidden)
        self.assertIn(gaterun.NIX_DAEMON_SOCKET, hidden)

    def test_a_kernel_without_landlock_abi_6_refuses_every_command(self) -> None:
        # The exec program would fail the command, which reads as a verdict
        # on the tree; the runner refuses before anything runs instead.
        for abi in (-1, 0, 5):
            for kind in ("check", "probe", "canary"):
                with self.subTest(abi=abi, kind=kind):
                    self.host.landlock_abi = lambda: abi
                    self.ran.clear()
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        self.assertEqual(self.outcome(kind=kind), "refused")
                    self.assertEqual(self.ran, [])
                    self.assertIn("Landlock", stderr.getvalue())
                    (self.root / "exchange/verdict" / ID).unlink()
        self.host.landlock_abi = lambda: 6
        self.assertEqual(self.outcome(), "passed")

    def test_sockets_that_cannot_be_listed_refuse(self) -> None:
        # Nothing read is nothing checked: never a pass.
        def cannot() -> list:
            raise gaterun.GateRunError("no network namespace's Unix sockets could be read")

        self.host.unix_sockets = cannot
        self.assertEqual(self.outcome(), "refused")
        self.assertEqual(self.ran, [])

    def test_the_probe_is_not_swept(self) -> None:
        # The probe runs without the file-system narrowing on purpose.
        exposed = self.bind(self.root / "srv/api.sock")
        self.sockets = [at(str(exposed))]
        self.commands(kind="probe")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")

    def test_the_canary_and_pre_push_are_swept(self) -> None:
        exposed = self.bind(self.root / "srv/api.sock")
        self.sockets = [at(str(exposed))]
        for kind in ("canary", "pre-push", "prepare"):
            with self.subTest(kind=kind):
                self.ran.clear()
                self.assertEqual(self.outcome(kind=kind), "refused")
                self.assertEqual(self.ran, [])
                (self.root / "exchange/verdict" / ID).unlink()

    def test_the_sandbox_s_hidden_roots_are_the_documented_ones(self) -> None:
        self.assertEqual(set(gaterun.SANDBOX_HIDDEN),
                         {"/run", "/tmp", "/var/tmp", "/dev", "/proc", "/sys", "/home",
                          "/root", "/nix/store"})
        self.assertEqual(Host().hidden_roots, gaterun.SANDBOX_HIDDEN)

    def test_the_default_abi_is_the_kernel_s(self) -> None:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        self.assertEqual(Host().landlock_abi(),
                         libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1)))
        # On a kernel with ABI 6 a constant 6 would answer the same: the
        # default must be the kernel's answer itself.
        self.assertIs(Host().landlock_abi, gaterun.kernel_landlock_abi)


def diag_message(*attributes: tuple[int, bytes], family: int = socket.AF_UNIX,
                 kind: int = gaterun.SOCK_DIAG_BY_FAMILY, inode: int = 7) -> bytes:
    """One sock_diag record as the kernel writes it (netlink(7),
    include/uapi/linux/unix_diag.h): the message header, unix_diag_msg,
    then each attribute padded to 4 bytes."""
    body = struct.pack("=BBBBIII", family, socket.SOCK_STREAM, 10, 0, inode, 0, 0)
    for attribute, value in attributes:
        body += struct.pack("=HH", 4 + len(value), attribute) + value
        body += b"\0" * (-len(value) % 4)
    return struct.pack("=IHHII", 16 + len(body), kind, 2, 1, 0) + body


DONE = struct.pack("=IHHIIi", 20, 3, 2, 1, 0, 0)


class UnixDiagTest(unittest.TestCase):
    """The sock_diag dump, read strictly, and its device encoding."""

    def test_a_record_gives_its_name_and_file(self) -> None:
        vfs = struct.pack("=II", 4242, (8 << 20) | 3)
        records, done = gaterun.parse_unix_diag(
            diag_message((0, b"/srv/api.sock\0"), (1, vfs)) + diag_message((0, b"\0abstract"))
            + diag_message() + DONE)
        self.assertTrue(done)
        self.assertEqual(records, [
            (7, UnixSocket(b"/srv/api.sock", (os.makedev(8, 3), 4242))),
            (7, UnixSocket(b"\0abstract", None)), (7, UnixSocket(b"", None))])

    def test_the_device_is_the_kernel_s_encoding(self) -> None:
        # Major in the high 12 bits, minor in the low 20 (MKDEV): not user
        # space's encoding, which a minor of 256 and more tells apart.
        self.assertEqual(gaterun.kernel_dev((259 << 20) | 70000), os.makedev(259, 70000))
        self.assertEqual(gaterun.kernel_dev((8 << 20) | 1), os.makedev(8, 1))
        self.assertNotEqual(gaterun.kernel_dev((259 << 20) | 70000), (259 << 20) | 70000)

    def test_a_dump_not_of_the_kernel_s_form_refuses(self) -> None:
        good = diag_message((0, b"/a\0"))
        error = struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -errno.EPERM)
        for name, bad in (("short header", good[:10]),
                          ("length past the end", good[:-4]),
                          ("length below a header", struct.pack("=IHHII", 8, 20, 2, 1, 0)),
                          ("the kernel's error", error),
                          ("another type", diag_message(kind=21)),
                          ("another family", diag_message(family=socket.AF_INET)),
                          ("an attribute past its message",
                           good[:-8] + struct.pack("=HH", 40, 0) + b"/a\0\0"),
                          ("a file attribute of 4 bytes", diag_message((1, b"\0" * 4)))):
            with self.subTest(name=name):
                with self.assertRaises(gaterun.GateRunError):
                    gaterun.parse_unix_diag(bad)

    def test_a_dump_without_its_end_refuses(self) -> None:
        with self.assertRaises(gaterun.GateRunError):
            gaterun._parse_chunks([diag_message((0, b"/a\0"))])
        with self.assertRaises(gaterun.GateRunError):
            gaterun._parse_chunks([DONE, diag_message()])

    def test_the_real_dump_gives_a_bound_socket_s_file(self) -> None:
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        directory = Path(tempfile.mkdtemp(prefix="gaterun-diag-", dir=base))
        self.addCleanup(shutil.rmtree, directory, True)
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listening.close)
        listening.bind(str(directory / "s"))
        info = os.stat(directory / "s")
        self.assertEqual(dumped(str(directory / "s").encode()),
                         UnixSocket(str(directory / "s").encode(),
                                    (info.st_dev, info.st_ino & 0xFFFFFFFF)))


class UnixSocketSourcesTest(unittest.TestCase):
    """Which network namespaces are dumped: every task's, a thread's own
    included, and every held socket's that no dump listed; each once."""

    def setUp(self) -> None:
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        self.proc = Path(tempfile.mkdtemp(prefix="gaterun-proc-", dir=base))
        self.addCleanup(shutil.rmtree, self.proc, True)
        self.spaces = Path(tempfile.mkdtemp(prefix="gaterun-ns-", dir=base))
        self.addCleanup(shutil.rmtree, self.spaces, True)
        self.contents: dict[str, list] = {}
        self.dumps: list[str] = []
        self.held_asked: list[tuple[int, int]] = []
        self.held_answers: dict[tuple[int, int], str] = {}
        self.held_inodes: list[int] = []

    def space(self, name: str, *sockets: tuple[int, "bytes | None"]) -> Path:
        # A name of None is a socket the namespace's inet or netlink
        # listing gave: known by its inode only.
        path = self.spaces / name
        if not path.exists():
            path.write_text(name)
            self.contents[name] = [(inode, None if n is None else UnixSocket(n, None))
                                   for inode, n in sockets]
        return path

    def task(self, pid: int, tid: int, space: str | None) -> None:
        directory = self.proc / str(pid) / "task" / str(tid) / "ns"
        directory.mkdir(parents=True)
        (self.proc / str(pid) / "fd").mkdir(exist_ok=True)
        if space is not None:
            os.link(self.spaces / space, directory / "net")

    def fd(self, pid: int, fd: int, link: str) -> None:
        (self.proc / str(pid) / "fd" / str(fd)).symlink_to(link)

    def dump(self, namespace: int) -> list:
        name = os.read(namespace, 64).decode()
        os.lseek(namespace, 0, os.SEEK_SET)
        self.dumps.append(name)
        return self.contents[name]

    def held(self, pid: int, fd: int, inode: int):
        self.held_asked.append((pid, fd))
        self.held_inodes.append(inode)
        name = self.held_answers.get((pid, fd))
        return None if name is None else os.open(self.spaces / name, os.O_RDONLY)

    def listed(self) -> list:
        return gaterun.list_unix_sockets(self.proc, dump=self.dump, held=self.held)

    def test_every_task_s_namespace_is_dumped_once(self) -> None:
        self.space("a", (1, b"/a")), self.space("b", (2, b"/b")), self.space("t", (3, b"/t"))
        self.task(10, 10, "a")
        self.task(10, 11, "t")            # a thread in a namespace of its own
        self.task(20, 20, "a")            # the same namespace: not dumped again
        self.task(30, 30, "b")
        self.task(40, 40, None)           # gone while read
        (self.proc / "self").mkdir()      # not a process
        names = sorted(unix.name for unix in self.listed())
        self.assertEqual(names, [b"/a", b"/b", b"/t"])
        self.assertEqual(sorted(self.dumps), ["a", "b", "t"])

    def test_a_held_socket_s_namespace_is_dumped(self) -> None:
        self.space("a", (5, b"/a")), self.space("orphan", (9, b"/orphan"))
        self.task(10, 10, "a")
        self.fd(10, 3, "socket:[5]")      # listed already: not asked
        self.fd(10, 4, "socket:[9]")      # made in a namespace no task is in
        self.fd(10, 5, "pipe:[77]")       # no socket
        self.fd(10, 6, "socket:[11]")     # gone while asked
        self.held_answers[(10, 4)] = "orphan"
        names = sorted(unix.name for unix in self.listed())
        self.assertEqual(names, [b"/a", b"/orphan"])
        self.assertEqual(sorted(self.held_asked), [(10, 4), (10, 6)])

    def test_a_held_socket_the_listings_gave_is_not_copied(self) -> None:
        # TCP, UDP and netlink sockets are listed by inode with their
        # namespace's dump, so no descriptor of theirs is copied.
        self.space("a", (5, b"/a"), (7, None), (8, None))
        self.task(10, 10, "a")
        self.fd(10, 3, "socket:[7]")
        self.fd(10, 4, "socket:[8]")
        self.fd(10, 5, "socket:[12]")     # of a family no listing gave
        self.assertEqual([unix.name for unix in self.listed()], [b"/a"])
        self.assertEqual(self.held_asked, [(10, 5)])
        # The copy is asked for the inode its link named.
        self.assertEqual(self.held_inodes, [12])

    def test_no_namespace_read_refuses(self) -> None:
        self.task(40, 40, None)
        with self.assertRaises(gaterun.GateRunError):
            self.listed()

    def test_the_real_kernel_lists_this_process_s_sockets(self) -> None:
        # A /proc holding only this process: its namespace is the runner's
        # own, dumped directly, and its bound socket is found with its file.
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        directory = Path(tempfile.mkdtemp(prefix="gaterun-diag-", dir=base))
        self.addCleanup(shutil.rmtree, directory, True)
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listening.close)
        listening.bind(str(directory / "s"))
        (self.proc / str(os.getpid())).symlink_to(f"/proc/{os.getpid()}")
        found = gaterun.list_unix_sockets(self.proc)
        info = os.stat(directory / "s")
        self.assertIn(UnixSocket(str(directory / "s").encode(),
                                 (info.st_dev, info.st_ino & 0xFFFFFFFF)), found)

    def test_a_held_socket_s_namespace_is_asked_of_the_kernel(self) -> None:
        # SIOCGSKNS needs CAP_NET_ADMIN over the socket's namespace, which
        # root has; a user has it in a user namespace of its own. So the
        # check runs in a child that makes one with a network namespace,
        # and a grandchild there holds a socket: it is copied with
        # pidfd_getfd and its namespace asked, and must be the child's,
        # not this process's.
        src = str(Path(gaterun.__file__).resolve().parent.parent)
        holder = ("import os, socket, sys\ns = socket.socket(socket.AF_UNIX)\n"
                  "print(s.fileno(), os.fstat(s.fileno()).st_ino, flush=True)\n"
                  "sys.stdin.read()\n")
        script = f"""
import os, subprocess, sys
sys.path.insert(0, {src!r})
from landing_queue import gaterun
uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
for name, text in (("setgroups", "deny"), ("uid_map", f"0 {{uid}} 1"),
                   ("gid_map", f"0 {{gid}} 1")):
    with open(f"/proc/self/{{name}}", "w") as out:
        out.write(text)
holder = subprocess.Popen([sys.executable, "-I", "-c", {holder!r}],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
fd, inode = map(int, holder.stdout.readline().split())
namespace = gaterun.held_socket_namespace(holder.pid, fd, inode)
gone = gaterun.held_socket_namespace(holder.pid, 900, inode)
info, own = os.fstat(namespace), os.stat("/proc/self/ns/net")
holder.stdin.close()
holder.wait()
print("same" if (info.st_dev, info.st_ino) == (own.st_dev, own.st_ino) else "other",
      own.st_ino, "gone" if gone is None else "not-gone")
"""
        done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        answer, inode, gone = done.stdout.split()
        self.assertEqual((answer, gone), ("same", "gone"))
        # Not this process's namespace: the child's own.
        self.assertNotEqual(int(inode), os.stat("/proc/self/ns/net").st_ino)


class HeldCopyTest(unittest.TestCase):
    """A copied descriptor is checked before the ioctl: it must be a socket
    with the inode the process's /proc link named."""

    def holder(self) -> tuple[subprocess.Popen, dict]:
        code = ("import json, os, socket, sys\n"
                "s = socket.socket(socket.AF_UNIX)\nr, w = os.pipe()\n"
                "print(json.dumps({'socket': s.fileno(), 'inode': os.fstat(s.fileno()).st_ino,"
                " 'pipe': r}), flush=True)\nsys.stdin.read()\n")
        holder = subprocess.Popen([sys.executable, "-I", "-c", code], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.stdin.close)
        return holder, json.loads(holder.stdout.readline())

    def test_a_copy_that_is_no_socket_refuses_before_the_ioctl(self) -> None:
        holder, fds = self.holder()
        with self.assertRaises(gaterun.GateRunError) as raised:
            gaterun.held_socket_namespace(holder.pid, fds["pipe"], fds["inode"])
        self.assertIn("now holds something else", str(raised.exception))

    def test_a_socket_of_another_inode_refuses_before_the_ioctl(self) -> None:
        holder, fds = self.holder()
        with self.assertRaises(gaterun.GateRunError) as raised:
            gaterun.held_socket_namespace(holder.pid, fds["socket"], fds["inode"] + 1)
        self.assertIn("now holds something else", str(raised.exception))


class ListingTest(unittest.TestCase):
    """The inet and netlink listings that spare held sockets a copy."""

    def message(self, inode_at: int, inode: int, kind: int = 20) -> bytes:
        body = bytes(inode_at - 16) + struct.pack("=I", inode)
        return struct.pack("=IHHII", 16 + len(body), kind, 2, 1, 0) + body

    def test_records_give_their_inodes(self) -> None:
        data = self.message(84, 11) + self.message(84, 12) + DONE
        self.assertEqual(gaterun.parse_listing(data, 84), ([11, 12], True))

    def test_a_dump_the_kernel_does_not_offer_is_told_apart(self) -> None:
        for code in (errno.ENOENT, errno.EOPNOTSUPP):
            with self.subTest(code=code), self.assertRaises(gaterun.NotOffered):
                gaterun.parse_listing(struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -code), 84)
        # Any other error refuses.
        with self.assertRaises(gaterun.GateRunError):
            gaterun.parse_listing(struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -errno.EPERM), 84)

    def test_a_listing_not_of_its_form_refuses(self) -> None:
        for name, bad in (("short header", self.message(84, 1)[:10]),
                          ("a record too short for its inode", self.message(32, 1)),
                          ("another type", self.message(84, 1, kind=21))):
            with self.subTest(name=name), self.assertRaises(gaterun.GateRunError):
                gaterun.parse_listing(bad, 84)
        with self.assertRaises(gaterun.GateRunError):
            gaterun._listing([self.message(84, 1)], 84)     # no end

    def test_the_real_kernel_lists_tcp_udp_and_netlink_sockets(self) -> None:
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(tcp.close)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind(("::", 0))
        link = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.addCleanup(link.close)
        link.bind((0, 0))
        unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(unix.close)
        listed = set(gaterun._listed_here())
        for name, held in (("tcp", tcp), ("udp", udp), ("netlink", link)):
            self.assertIn(os.fstat(held.fileno()).st_ino, listed, name)
        # The control: a Unix socket is not in these listings.
        self.assertNotIn(os.fstat(unix.fileno()).st_ino, listed)

    def test_a_forged_end_message_does_not_cut_the_dump_short(self) -> None:
        # In a user and network namespace of the test's own, the test holds
        # CAP_NET_ADMIN over the namespace, as its owner would, and sends
        # an end message to the dump's port before the dump is asked for.
        # Only the kernel's datagrams count, so the socket bound before it
        # is still listed. The control is the forged message itself: read
        # from any sender, it is first in the queue and ends the dump.
        src = str(Path(gaterun.__file__).resolve().parent.parent)
        base = os.environ.get("TMPDIR") or tempfile.gettempdir()
        script = f"""
import json, os, socket, struct, sys, tempfile
sys.path.insert(0, {src!r})
from landing_queue import gaterun
uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
for name, text in (("setgroups", "deny"), ("uid_map", f"0 {{uid}} 1"),
                   ("gid_map", f"0 {{gid}} 1")):
    with open(f"/proc/self/{{name}}", "w") as out:
        out.write(text)
directory = tempfile.mkdtemp(dir={base!r})
unix = socket.socket(socket.AF_UNIX)
unix.bind(directory + "/s")
diag = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, gaterun.NETLINK_SOCK_DIAG)
diag.bind((0, 0))
port = diag.getsockname()[0]
forger = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, gaterun.NETLINK_SOCK_DIAG)
forger.bind((0, 0))
done = struct.pack("=IHHIIi", 20, 3, 0, 1, port, 0)
forger.sendto(done, (port, 0))
first, (sender, _) = diag.recvfrom(1 << 16, socket.MSG_PEEK)
names = []
for chunk in gaterun._dump_here(diag):
    records, _ = gaterun.parse_unix_diag(chunk)
    names += [u.name.decode() for _, u in records]
os.unlink(directory + "/s")
os.rmdir(directory)
print(json.dumps({{"names": names, "path": directory + "/s",
                  "forged_first": first == done and sender != 0}}))
"""
        done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        said = json.loads(done.stdout)
        self.assertTrue(said["forged_first"])
        self.assertIn(said["path"], said["names"])

    def test_a_namespace_s_dump_from_inside_it_has_both(self) -> None:
        # dump_namespace enters the namespace in a child; a user can, in a
        # user namespace of its own with a network namespace.
        src = str(Path(gaterun.__file__).resolve().parent.parent)
        base = os.environ.get("TMPDIR") or tempfile.gettempdir()
        script = f"""
import json, os, socket, sys, tempfile
sys.path.insert(0, {src!r})
from landing_queue import gaterun
uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
for name, text in (("setgroups", "deny"), ("uid_map", f"0 {{uid}} 1"),
                   ("gid_map", f"0 {{gid}} 1")):
    with open(f"/proc/self/{{name}}", "w") as out:
        out.write(text)
directory = tempfile.mkdtemp(dir={base!r})
unix = socket.socket(socket.AF_UNIX)
unix.bind(directory + "/s")
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("0.0.0.0", 0))
link = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
link.bind((0, 0))
namespace = os.open("/proc/self/ns/net", os.O_RDONLY)
records = gaterun.dump_namespace(namespace)
os.unlink(directory + "/s")
os.rmdir(directory)
print(json.dumps({{"names": [u.name.decode() for _, u in records if u is not None],
                  "listed": [i for i, u in records if u is None],
                  "path": directory + "/s",
                  "udp": os.fstat(udp.fileno()).st_ino,
                  "link": os.fstat(link.fileno()).st_ino}}))
"""
        done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        said = json.loads(done.stdout)
        self.assertIn(said["path"], said["names"])
        self.assertIn(said["udp"], said["listed"])
        self.assertIn(said["link"], said["listed"])


class BindAliasTest(unittest.TestCase):
    """On the real kernel, in a user and mount namespace of the test's own:
    a socket at a hidden path whose device is bind mounted elsewhere is
    found at the second path too."""

    def test_a_bind_mount_is_a_second_path(self) -> None:
        src = str(Path(gaterun.__file__).resolve().parent.parent)
        base = os.environ.get("TMPDIR") or tempfile.gettempdir()
        script = f"""
import ctypes, json, os, socket, sys, tempfile
from pathlib import Path
sys.path.insert(0, {src!r})
from landing_queue import gaterun
uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
for name, text in (("setgroups", "deny"), ("uid_map", f"0 {{uid}} 1"),
                   ("gid_map", f"0 {{gid}} 1")):
    with open(f"/proc/self/{{name}}", "w") as out:
        out.write(text)
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_ulong, ctypes.c_void_p]
def mount(source, target, kind, flags):
    if libc.mount(source, target.encode(), kind, flags, None):
        raise OSError(ctypes.get_errno(), "mount " + target)
mount(None, "/", None, 0x4000 | (1 << 18))          # MS_REC | MS_PRIVATE
root = tempfile.mkdtemp(dir={base!r})
mount(b"tmpfs", root, b"tmpfs", 0)
os.makedirs(root + "/home"); os.makedirs(root + "/srv/alias")
unix = socket.socket(socket.AF_UNIX)
unix.bind(root + "/home/agent.sock")
info = os.stat(root + "/home/agent.sock")
bound = gaterun.UnixSocket((root + "/home/agent.sock").encode(),
                           (info.st_dev, info.st_ino & 0xFFFFFFFF))
def places():
    mounts = gaterun.mount_points(Path("/proc/self/mountinfo"))
    return gaterun.socket_places([bound], [root + "/home"], lambda: mounts, 10000)
alone = places()
mount((root + "/home").encode(), root + "/srv/alias", None, 0x1000)   # MS_BIND
aliased = places()
print(json.dumps({{"root": root, "alone": alone, "aliased": aliased}}))
"""
        done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        said = json.loads(done.stdout)
        root = said["root"]
        # The control: one mount, root /, takes the bind name.
        self.assertEqual(said["alone"], [f"{root}/home/agent.sock"])
        self.assertIn(f"{root}/srv/alias/agent.sock", said["aliased"])


class MountPointsTest(unittest.TestCase):
    def test_mountinfo_is_read_strictly(self) -> None:
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        path = Path(tempfile.mkstemp(prefix="gaterun-mountinfo-", dir=base)[1])
        self.addCleanup(path.unlink)
        path.write_text("22 1 0:21 / /proc rw - proc proc rw\n"
                        "30 1 259:70000 /sub /srv/with\\040space rw - zfs pool rw\n")
        self.assertEqual(gaterun.mount_points(path),
                         [(os.makedev(0, 21), "/", "/proc"),
                          (os.makedev(259, 70000), "/sub", "/srv/with space")])
        path.write_text("22 1 nodev / /proc rw - proc proc rw\n")
        with self.assertRaises(gaterun.GateRunError):
            gaterun.mount_points(path)
        # A network namespace bound by `ip netns add`: nsfs shows the
        # file's name as the root. Anything else that is no path refuses.
        path.write_text("40 22 0:4 net:[4026531840] /run/netns/a rw - nsfs nsfs rw\n")
        self.assertEqual(gaterun.mount_points(path),
                         [(os.makedev(0, 4), "net:[4026531840]", "/run/netns/a")])
        for root in ("net", ":[12]", "net:[]", "net:[12]x", "Net:[12]", "net:[1 2]"):
            path.write_text(f"40 22 0:4 {root} /run/netns/a rw - nsfs nsfs rw\n")
            with self.assertRaises(gaterun.GateRunError, msg=root):
                gaterun.mount_points(path)

    def test_a_bound_network_namespace_on_the_real_kernel_parses(self) -> None:
        # In a user and mount namespace of the test's own, the test's
        # network namespace file is bound onto a file, as `ip netns add`
        # does; the kernel's own mountinfo line for it must parse.
        base = os.environ.get("TMPDIR") or tempfile.gettempdir()
        src = str(Path(gaterun.__file__).resolve().parent.parent)
        script = f"""
import ctypes, json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, {src!r})
from landing_queue import gaterun
uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS | os.CLONE_NEWNET)
for name, text in (("setgroups", "deny"), ("uid_map", f"0 {{uid}} 1"),
                   ("gid_map", f"0 {{gid}} 1")):
    with open(f"/proc/self/{{name}}", "w") as out:
        out.write(text)
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_ulong, ctypes.c_void_p]
def mount(source, target, kind, flags):
    if libc.mount(source, target.encode(), kind, flags, None):
        raise OSError(ctypes.get_errno(), "mount " + target)
mount(None, "/", None, 0x4000 | (1 << 18))          # MS_REC | MS_PRIVATE
root = tempfile.mkdtemp(dir={base!r})
mount(b"tmpfs", root, b"tmpfs", 0)
open(root + "/ns", "w").close()
mount(b"/proc/self/ns/net", root + "/ns", None, 0x1000)   # MS_BIND
mounts = gaterun.mount_points(Path("/proc/self/mountinfo"))
print(json.dumps({{"point": root + "/ns",
                   "roots": [r for _, r, p in mounts if p == root + "/ns"],
                   "inode": os.stat("/proc/self/ns/net").st_ino}}))
"""
        done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        said = json.loads(done.stdout)
        self.assertEqual(said["roots"], [f"net:[{said['inode']}]"])

    def test_pid_1_s_real_mounts_parse(self) -> None:
        mounts = gaterun.mount_points(Path("/proc/1/mountinfo"))
        self.assertIn("/", [point for _, _, point in mounts])

    def test_a_real_mount_s_stat_device_is_its_mountinfo_device(self) -> None:
        # The control for the refusal on file systems whose stat device is
        # not the kernel's: on this host's temporary directory they agree.
        base = os.path.realpath(os.environ.get("TMPDIR") or tempfile.gettempdir())
        mounts = gaterun.mount_points(Path("/proc/self/mountinfo"))
        point = max((p for _, _, p in mounts if base == p or base.startswith(p.rstrip("/") + "/")),
                    key=len)
        device = [d for d, _, p in mounts if p == point][-1]
        self.assertEqual(os.lstat(point).st_dev, device)


class RefsTest(Fixture):
    """The pre-push hook's ref lines: read once by the runner, checked, and
    given to the service, and only that kind's, as its standard input."""

    def setUp(self) -> None:
        super().setUp()
        (self.root / "exchange/refs").mkdir()
        (self.root / "exchange/refs").chmod(0o711)
        self.refs_input = REFS
        self.reads: list[int] = []
        self.host.read_input = self.read_input

    def read_input(self, limit: int) -> bytes:
        self.reads.append(limit)
        return self.refs_input[:limit]

    def test_the_pre_push_hook_gets_the_refs_as_its_input(self) -> None:
        self.commands(kind="pre-push")
        outcome = gaterun.execute(self.config, ID, self.host)
        self.assertEqual(outcome.outcome, "passed")
        self.assertEqual(self.stdin_seen, REFS)
        self.assertEqual(len(self.reads), 1)
        self.assertEqual(list((self.root / "exchange/refs").iterdir()), [])

    def test_no_refs_is_an_empty_input(self) -> None:
        self.refs_input = b""
        self.commands(kind="pre-push")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "passed")
        self.assertEqual(self.stdin_seen, b"")

    def test_a_malformed_ref_line_refuses_and_runs_nothing(self) -> None:
        good = b"refs/heads/a " + b"a" * 40 + b" refs/heads/a " + b"b" * 40
        for bad in (good,                                   # no newline
                    good.replace(b"a" * 40, b"A" * 40) + b"\n",
                    good.replace(b"a" * 40, b"a" * 39) + b"\n",
                    good + b" x\n",
                    good.replace(b"refs/heads/a ", b"refs/he ads/a ", 1) + b"\n",
                    good.replace(b"refs/heads/a", b"refs/heads/\x01", 1) + b"\n",
                    good.replace(b"refs/heads/a", b"refs/heads/\xc3\xa9", 1) + b"\n",
                    b"\n",
                    REFS + b"\n"):
            with self.subTest(bad=bad):
                self.ran.clear()
                self.refs_input = bad
                self.commands(kind="pre-push", command_id=ID)
                self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome,
                                 "refused")
                self.assertEqual(self.ran, [])
                self.assertIn(" refused pre-push ", self.verdict())
                self.assertEqual(list((self.root / "exchange/refs").iterdir()), [])
                (self.root / "exchange/verdict" / ID).unlink()
                (self.root / "state/commands" / f"{ID}.json").unlink()

    def test_more_than_a_mebibyte_of_refs_refuses(self) -> None:
        # Exactly one byte over, every line well formed: only the size
        # refuses it, never a line cut short by the read.
        def ref_line(local: bytes, remote: bytes) -> bytes:
            # 84 bytes besides the two refs: two objects, three spaces, \n.
            return local + b" " + b"a" * 40 + b" " + remote + b" " + b"b" * 40 + b"\n"
        line = ref_line(b"refs/heads/main", b"refs/heads/main")
        count = (gaterun.MAX_REFS + 1) // len(line) - 1
        names = gaterun.MAX_REFS + 1 - count * len(line) - 84
        local = b"refs/heads/" + b"x" * (names // 2 - 11)
        remote = b"refs/heads/" + b"y" * (names - len(local) - 11)
        self.refs_input = line * count + ref_line(local, remote)
        self.assertEqual(len(self.refs_input), gaterun.MAX_REFS + 1)
        self.commands(kind="pre-push")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "refused")
        self.assertEqual(self.ran, [])
        self.assertEqual(self.reads, [gaterun.MAX_REFS + 1])
        with self.assertRaises(GateRunError) as caught:
            gaterun.ref_lines(self.refs_input)
        self.assertIn("over", str(caught.exception))
        # The same lines, one byte shorter, pass: the shape is not the cause.
        shorter = line * count + ref_line(local, remote[:-1])
        self.assertEqual(gaterun.ref_lines(shorter), shorter)

    def test_every_other_kind_reads_no_input(self) -> None:
        for kind in ("check", "prepare"):
            with self.subTest(kind=kind):
                self.ran.clear()
                self.commands(kind=kind)
                gaterun.execute(self.config, ID, self.host)
                self.assertTrue(self.ran)
                self.assertIsNone(self.stdin_seen)
                self.assertEqual(self.reads, [])
                (self.root / "exchange/verdict" / ID).unlink()
                (self.root / "state/commands" / f"{ID}.json").unlink()

    def test_the_refs_file_goes_when_the_service_is_interrupted(self) -> None:
        def interrupted(argv, timeout, stdin=None):
            self.assertTrue(Path(stdin).exists())
            raise gaterun.Interrupted("SIGTERM")
        self.host.run_service = interrupted
        self.commands(kind="pre-push")
        with self.assertRaises(gaterun.Interrupted):
            gaterun.execute(self.config, ID, self.host)
        self.assertEqual(list((self.root / "exchange/refs").iterdir()), [])

    def test_the_refs_directory_must_be_root_s(self) -> None:
        (self.root / "exchange/refs").chmod(0o733)
        self.commands(kind="pre-push")
        self.assertEqual(gaterun.execute(self.config, ID, self.host).outcome, "refused")
        self.assertEqual(self.ran, [])


class MountNamespaceTest(Fixture):
    """The runner refuses unless it runs in PID 1's mount namespace, and
    checks that first, before it reads its configuration."""

    def main_errors(self, config: Path, digest: str) -> tuple[int, str]:
        import contextlib
        import io

        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            status = gaterun.main(["--config", str(config), "--config-sha256", digest, "run",
                                   ID], self.host)
        return status, said.getvalue()

    def other_namespace(self) -> None:
        (self.root / "proc/1/ns/mnt").unlink()
        (self.root / "proc/1/ns/mnt").write_text("mnt:[4026532000]\n")

    def test_another_namespace_refuses_naming_both(self) -> None:
        path, digest = MainTest.write_config(self)
        self.commands()
        self.other_namespace()
        own = os.stat(self.root / "proc/self/ns/mnt")
        first = os.stat(self.root / "proc/1/ns/mnt")
        status, said = self.main_errors(path, digest)
        self.assertEqual(status, 2)
        self.assertIn("mount namespace", said)
        for number in (own.st_ino, first.st_ino):
            self.assertIn(f"inode {number}", said)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.root / "exchange/verdict"), [])

    def test_the_same_namespace_goes_on(self) -> None:
        path, digest = MainTest.write_config(self)
        self.commands()
        self.assertEqual(self.main_errors(path, digest)[0], 0)

    def test_the_check_comes_before_the_configuration(self) -> None:
        # No configuration file at all: in another namespace the refusal is
        # the namespace's, so nothing was read first.
        self.other_namespace()
        status, said = self.main_errors(self.root / "install/missing.toml", "0" * 64)
        self.assertEqual(status, 2)
        self.assertIn("mount namespace", said)
        self.assertNotIn("missing.toml", said)

    def test_a_malformed_call_gets_its_usage_first(self) -> None:
        # A user who runs a copy by hand cannot stat PID 1's namespace;
        # the shape of the arguments, which reads nothing, is checked first.
        (self.root / "proc/1/ns/mnt").unlink()
        import contextlib
        import io

        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            self.assertEqual(gaterun.main(["run", ID], self.host), 2)
        self.assertIn("gaterun: usage", said.getvalue())

    def test_an_unreadable_namespace_refuses(self) -> None:
        path, digest = MainTest.write_config(self)
        (self.root / "proc/1/ns/mnt").unlink()
        status, said = self.main_errors(path, digest)
        self.assertEqual(status, 2)
        self.assertIn("1/ns/mnt", said)
        self.assertEqual(self.ran, [])


class PidNamespaceTest(Fixture):
    """Step 0 also requires that /proc is the runner's own and that the
    runner and PID 1 are in the initial PID namespace: in a new PID
    namespace with its own /proc, /proc/1 shares the new mount namespace,
    so the mount check alone passes there."""

    def refusal(self) -> str:
        path, digest = MainTest.write_config(self)
        self.commands()
        status, said = MountNamespaceTest.main_errors(self, path, digest)
        self.assertEqual(status, 2, said)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.root / "exchange/verdict"), [])
        return said

    def replace(self, who: str, kind: str = "pid") -> None:
        # A file of its own: another inode than the initial namespace's.
        path = self.root / "proc" / who / "ns" / kind
        path.unlink()
        path.write_text(f"{kind}:[4026532001]\n")

    def test_a_proc_of_another_pid_namespace_refuses(self) -> None:
        (self.root / "proc/self").unlink()
        (self.root / "proc/self").symlink_to("1")
        said = self.refusal()
        self.assertIn("/proc is not this process's", said)
        self.assertIn("names '1'", said)
        self.assertIn(f"pid {os.getpid()}", said)

    def test_a_proc_without_self_refuses(self) -> None:
        (self.root / "proc/self").unlink()
        self.assertIn("proc/self", self.refusal())

    def test_the_runner_outside_the_initial_pid_namespace_refuses(self) -> None:
        self.replace(str(os.getpid()))
        said = self.refusal()
        self.assertIn("not in the initial PID namespace", said)
        self.assertIn(f"{os.getpid()}/ns/pid", said)

    def test_pid_1_outside_the_initial_pid_namespace_refuses(self) -> None:
        self.replace("1")
        said = self.refusal()
        self.assertIn("not in the initial PID namespace", said)
        self.assertIn("1/ns/pid", said)

    def test_pid_namespace_files_on_two_devices_refuse(self) -> None:
        real = os.stat
        first = self.root / "proc/1/ns/pid"

        def stat(path, *args, **kwargs):
            info = real(path, *args, **kwargs)
            if Path(path) == first:
                fields = list(info)
                fields[2] += 1          # st_dev
                return os.stat_result(fields)
            return info

        self.host.namespace_stat = stat
        self.assertIn("devices", self.refusal())

    def test_the_pid_check_comes_before_the_configuration(self) -> None:
        self.replace("1")
        status, said = MountNamespaceTest.main_errors(
            self, self.root / "install/missing.toml", "0" * 64)
        self.assertEqual(status, 2)
        self.assertIn("PID namespace", said)
        self.assertNotIn("missing.toml", said)

    def test_the_same_namespaces_go_on(self) -> None:
        # The control for each refusal above.
        path, digest = MainTest.write_config(self)
        self.commands()
        self.assertEqual(MountNamespaceTest.main_errors(self, path, digest)[0], 0)


class RealPidNamespaceTest(unittest.TestCase):
    """The check on the real kernel: in a new user, PID and mount
    namespace with its own /proc, the two mount namespace files match,
    and the check must still refuse."""

    CLONE_NEWNS, CLONE_NEWUSER, CLONE_NEWPID = 0x00020000, 0x10000000, 0x20000000
    MS_REC, MS_PRIVATE = 0x4000, 1 << 18
    MS_NOSUID, MS_NODEV, MS_NOEXEC = 2, 4, 8

    def test_the_initial_pid_namespace_has_the_kernel_s_fixed_inode(self) -> None:
        # The control: this test runs in the host's initial PID namespace.
        self.assertEqual(os.stat("/proc/self/ns/pid").st_ino, gaterun.INITIAL_PID_NAMESPACE)

    def in_new_namespaces(self) -> dict:
        """Runs the checks as a process (not PID 1) of a new PID namespace,
        with /proc mounted for it; returns what they said."""
        import ctypes
        import json

        read, write = os.pipe()
        child = os.fork()
        if child == 0:
            status = 1
            try:
                os.close(read)
                uid, gid = os.getuid(), os.getgid()
                os.unshare(self.CLONE_NEWUSER | self.CLONE_NEWNS | self.CLONE_NEWPID)
                Path("/proc/self/setgroups").write_text("deny")
                Path("/proc/self/uid_map").write_text(f"0 {uid} 1")
                Path("/proc/self/gid_map").write_text(f"0 {gid} 1")
                first = os.fork()           # PID 1 of the new namespace
                if first == 0:
                    libc = ctypes.CDLL(None, use_errno=True)
                    libc.mount.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_ulong,
                                                                   ctypes.c_void_p]
                    if libc.mount(None, b"/", None, self.MS_REC | self.MS_PRIVATE, None):
                        raise OSError(ctypes.get_errno(), "making / private")
                    if libc.mount(b"proc", b"/proc", b"proc",
                                  self.MS_NOSUID | self.MS_NODEV | self.MS_NOEXEC, None):
                        raise OSError(ctypes.get_errno(), "mounting /proc")
                    runner = os.fork()      # the runner: PID 2, not PID 1
                    if runner == 0:
                        said = {"pid": os.getpid()}
                        try:
                            gaterun.check_mount_namespace(Path("/proc"))
                            said["mount"] = "passed"
                        except gaterun.GateRunError as error:
                            said["mount"] = str(error)
                        said["self"] = os.readlink("/proc/self")
                        try:
                            gaterun.check_namespaces(Path("/proc"), os.getpid())
                            said["check"] = "passed"
                        except gaterun.GateRunError as error:
                            said["check"] = str(error)
                        os.write(write, json.dumps(said).encode())
                        os._exit(0)
                    os._exit(os.waitstatus_to_exitcode(os.waitpid(runner, 0)[1]))
                status = os.waitstatus_to_exitcode(os.waitpid(first, 0)[1])
            except BaseException as error:  # noqa: BLE001 - reported below
                os.write(write, json.dumps({"error": repr(error)}).encode())
            finally:
                os._exit(status)
        os.close(write)
        with os.fdopen(read, "rb") as stream:
            data = stream.read()
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 0, data)
        return json.loads(data)

    def test_a_new_pid_namespace_with_its_own_proc_refuses(self) -> None:
        said = self.in_new_namespaces()
        self.assertNotIn("error", said)
        # Vacuity guard: the runner is PID 2 there, /proc is its own, and
        # the mount check alone passes, so only the PID check can refuse.
        self.assertEqual(said["pid"], 2)
        self.assertEqual(said["self"], "2")
        self.assertEqual(said["mount"], "passed")
        self.assertIn("not in the initial PID namespace", said["check"])


class PythonFloorTest(Fixture):
    def test_a_python_older_than_3_12_refuses_first(self) -> None:
        self.host.python_version = (3, 11)
        # The namespace checks would refuse too: the Python's comes first.
        (self.root / "proc/1/ns/pid").unlink()
        path, digest = MainTest.write_config(self)
        status, said = MountNamespaceTest.main_errors(self, path, digest)
        self.assertEqual(status, 2)
        self.assertIn("needs Python 3.12 or later", said)
        self.assertIn("this is 3.11", said)
        self.assertEqual(os.listdir(self.root / "exchange/verdict"), [])

    def test_3_12_goes_on(self) -> None:
        self.host.python_version = (3, 12)
        path, digest = MainTest.write_config(self)
        self.commands()
        self.assertEqual(MountNamespaceTest.main_errors(self, path, digest)[0], 0)


class MainTest(Fixture):
    def write_config(self, mode: int = 0o444) -> tuple[Path, str]:
        path = self.root / "install/gate-run.toml"
        data = config_text(self.root).encode()
        path.write_bytes(data)
        path.chmod(mode)
        return path, hashlib.sha256(data).hexdigest()

    def test_the_one_shape_runs(self) -> None:
        path, digest = self.write_config()
        self.commands()
        self.assertEqual(gaterun.main(["--config", str(path), "--config-sha256", digest, "run",
                                       ID], self.host), 0)

    def test_every_other_shape_refuses(self) -> None:
        path, digest = self.write_config()
        self.commands()
        good = ["--config", str(path), "--config-sha256", digest, "run", ID]
        shapes = [good[:5], good + ["check"], good[:4] + ["prepare", ID],
                  good[:4] + ["probe", ID], good[:5] + [ID.upper()], good[:5] + [ID + "0"],
                  good[:2] + good[4:], ["--config-sha256", digest, "--config", str(path),
                                        "run", ID],
                  good[:3] + ["0" * 64] + good[4:], good[:3] + [digest.upper()] + good[4:],
                  []]
        for shape in shapes:
            with self.subTest(shape=shape):
                self.assertEqual(gaterun.main(shape, self.host), 2)
        self.assertEqual(self.ran, [])

    def test_a_configuration_others_can_change_refuses(self) -> None:
        path, digest = self.write_config(0o644)
        self.commands()
        self.assertEqual(gaterun.main(["--config", str(path), "--config-sha256", digest,
                                       "run", ID], self.host), 2)
        self.assertEqual(self.ran, [])


    def test_sigterm_ends_the_service_and_leaves_a_refused_verdict(self) -> None:
        self.interrupted_by(signal.SIGTERM)

    def test_sighup_ends_the_service_and_leaves_a_refused_verdict(self) -> None:
        # sudo forwards SIGHUP too.
        self.interrupted_by(signal.SIGHUP)

    def interrupted_by(self, sig: int) -> None:
        path, digest = self.write_config()
        self.commands()
        cgroup = self.root / "cgroup" / gaterun.unit_name(ID)

        def interrupted(argv, timeout):
            # The service is running, with a process of the gate's, when the
            # runner is told to stop.
            cgroup.mkdir()
            pid = self.root / "proc/4242"
            pid.mkdir()
            (pid / "status").write_text(f"Uid:\t{GATE_UID}\t{GATE_UID}\t{GATE_UID}\t{GATE_UID}\n")
            os.kill(os.getpid(), sig)
            self.fail(f"{sig} did not interrupt the runner")

        def sleep(_):
            if (cgroup / "cgroup.kill").exists():
                shutil.rmtree(cgroup, True)

        self.host.run_service = interrupted
        self.host.sleep = sleep
        # A handler of the test's own, which main must put back. It only
        # records the signal and returns: were main to leave it in place,
        # the signal would not interrupt the runner, and the service fake
        # above fails the test.
        before = signal.signal(sig, signal.SIG_DFL)
        self.addCleanup(signal.signal, sig, before)
        seen: list[int] = []

        def sentinel(signum, frame) -> None:
            seen.append(signum)

        signal.signal(sig, sentinel)
        before = sentinel
        self.assertEqual(gaterun.main(["--config", str(path), "--config-sha256", digest, "run",
                                       ID], self.host), 2)
        self.assertFalse(cgroup.exists())
        self.assertFalse((self.root / "proc/4242").exists())
        self.assertIn(" refused check - ", self.verdict())
        self.assertFalse(list((self.root / "exchange/args").iterdir()))
        self.assertIs(signal.getsignal(sig), before)
        self.assertEqual(seen, [])


class KillTest(unittest.TestCase):
    """The real kill, on a real child process of this test's own uid."""

    def child(self) -> subprocess.Popen:
        process = subprocess.Popen(["sleep", "60"])
        self.addCleanup(process.wait)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        return process

    def test_it_kills_a_process_of_the_uid(self) -> None:
        process = self.child()
        gaterun.kill_if_uid(Path("/proc"), process.pid, os.getuid())
        self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)

    def test_it_spares_a_process_of_another_uid(self) -> None:
        process = self.child()
        gaterun.kill_if_uid(Path("/proc"), process.pid, 2**31 - 7)
        time.sleep(0.2)
        self.assertIsNone(process.poll())

    def test_a_gone_process_is_no_error(self) -> None:
        process = self.child()
        process.kill()
        process.wait()
        gaterun.kill_if_uid(Path("/proc"), process.pid, os.getuid())

    def test_the_host_kills_through_it_by_default(self) -> None:
        process = self.child()
        Host().kill(process.pid, os.getuid())
        self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)


class KillPathTest(unittest.TestCase):
    """Root signals a process only through a pidfd whose process's uid it
    re-read after the open: a pid number could have been reused by another
    uid's process since the /proc scan."""

    def calls(self) -> list[tuple[str, ast.Call]]:
        found = []
        for node in ast.walk(ast.parse(SOURCE.read_text())):
            if isinstance(node, ast.Call):
                found.append((ast.unparse(node.func), node))
        return found

    def test_pidfd_send_signal_is_the_only_kill(self) -> None:
        names = [name for name, _ in self.calls()]
        self.assertEqual(names.count("signal.pidfd_send_signal"), 1)
        for forbidden in ("os.kill", "os.killpg", "signal.pthread_kill", "kill", "killpg"):
            self.assertNotIn(forbidden, names, forbidden)
        # The one kill is kill_if_uid's, after the pidfd is opened and the
        # uid re-read through /proc/<pid>/status.
        function = next(node for node in ast.walk(ast.parse(SOURCE.read_text()))
                        if isinstance(node, ast.FunctionDef) and node.name == "kill_if_uid")
        order = [ast.unparse(node.func) for node in ast.walk(function)
                 if isinstance(node, ast.Call)]
        self.assertLess(order.index("os.pidfd_open"), order.index("signal.pidfd_send_signal"))
        self.assertIn("_uid_fields", order)
        source = ast.unparse(function)
        self.assertLess(source.index("os.pidfd_open"), source.index("read_text"))
        self.assertLess(source.index("read_text"), source.index("signal.pidfd_send_signal"))

    def test_the_kill_signals_the_pidfd_not_the_number(self) -> None:
        sends = [node for name, node in self.calls() if name == "signal.pidfd_send_signal"]
        self.assertEqual([ast.unparse(node.args[0]) for node in sends], ["pidfd"])


class StandaloneTest(unittest.TestCase):
    def test_it_imports_nothing_of_the_queue(self) -> None:
        tree = ast.parse(SOURCE.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                self.assertFalse(name.startswith("landing_queue"), name)

    def test_a_copy_runs_isolated_and_refuses_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / "gaterun.py"
            shutil.copy(SOURCE, copy)
            done = subprocess.run([sys.executable, "-I", str(copy), "run", ID],
                                  capture_output=True, text=True, cwd="/")
        self.assertEqual(done.returncode, 2)
        self.assertIn("gaterun: usage", done.stderr)
        self.assertNotIn("Traceback", done.stderr)


if __name__ == "__main__":
    unittest.main()


class ExampleTest(unittest.TestCase):
    """The shipped examples stay what the runner and sudo accept."""

    deploy = Path(__file__).resolve().parent.parent / "deploy"

    #: Directives that give a unit a mount namespace of its own (see
    #: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html,
    #: "Sandboxing" and "Paths"): the runner the queue calls would refuse
    #: every attempt from inside one.
    MOUNT_NAMESPACING = frozenset((
        "PrivateTmp", "PrivateDevices", "PrivateMounts", "ProtectSystem", "ProtectHome",
        "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
        "ProtectControlGroups", "ProtectProc", "ProcSubset", "ReadOnlyPaths",
        "ReadWritePaths", "InaccessiblePaths", "ExecPaths", "NoExecPaths",
        "TemporaryFileSystem", "BindPaths", "BindReadOnlyPaths", "RootDirectory",
        "RootImage", "MountImages", "ExtensionImages", "ExtensionDirectories",
        "MountAPIVFS", "DynamicUser", "ReadOnlyDirectories", "ReadWriteDirectories",
        "InaccessibleDirectories",
        # A PID namespace of its own, or one shared or made with another
        # unit's namespaces (step 0 also requires the initial one).
        "PrivatePIDs", "MountFlags", "JoinsNamespaceOf", "RootEphemeral"))

    def unit_directives(self, text: str) -> set:
        return {line.split("=", 1)[0].strip() for line in text.splitlines()
                if "=" in line and not line.lstrip().startswith(("#", ";"))}

    def test_the_queue_unit_has_no_mount_namespace_of_its_own(self) -> None:
        text = (self.deploy / "landing-queue@.service").read_text()
        directives = self.unit_directives(text)
        # Vacuity guard: the unit was really read as directives.
        self.assertIn("ExecStart", directives)
        self.assertEqual(directives & self.MOUNT_NAMESPACING, set())
        # Negative control: one such line is found.
        self.assertEqual(self.unit_directives(text + "\nPrivateTmp=yes\n")
                         & self.MOUNT_NAMESPACING, {"PrivateTmp"})
        self.assertEqual(self.unit_directives(text + "\nPrivatePIDs=yes\n")
                         & self.MOUNT_NAMESPACING, {"PrivatePIDs"})

    def test_the_example_configuration_parses(self) -> None:
        text = (self.deploy / "gate-run.toml.example").read_text()
        text = text.replace("<hash>", "0123456789abcdfghijklmnpqrsvwxyz").replace(
            "<version>", "3.12.8")
        config = gaterun.parse_config(text.encode())
        self.assertIn("probe", config.kinds)
        # No network for any kind unless a reviewed root configuration says.
        self.assertEqual({kind: spec.network for kind, spec in config.kinds.items()},
                         {kind: () for kind in config.kinds})
        self.assertIn(str(config.signing_key), gaterun.protected_paths(config))
        # The queue's runtime directory comes from queue_uid: a uid written
        # into the list goes stale on any host where it differs, and the
        # probe then refuses every start on a missing path.
        self.assertFalse([path for path in config.inaccessible if path.startswith("/run/user")],
                         config.inaccessible)
        self.assertIn(f"/run/user/{config.queue_uid}", gaterun.protected_paths(config))

    def test_the_sudo_rule_allows_exactly_run_and_an_id(self) -> None:
        import re

        rule = [line for line in (self.deploy / "sudoers.example").read_text().splitlines()
                if line.startswith("landing-queue ")][0]
        pattern = rule.split("gaterun ", 1)[1]
        self.assertTrue(pattern.startswith("^") and pattern.endswith("$"))
        self.assertIsNotNone(re.fullmatch(pattern[1:-1], f"run {ID}"))
        for other in (f"run {ID} x", f"prepare {ID}", f"run {ID.upper()}", "run", f" run {ID}",
                      f"--config /x run {ID}"):
            self.assertIsNone(re.fullmatch(pattern[1:-1], other), other)
        self.assertNotIn("SETENV", rule)
        # The launcher is pinned by its digest, right before its path.
        self.assertIn("NOPASSWD: sha256:<the launcher's sha256> "
                      "/var/lib/landing-queue-root/bin/gaterun ^run ", rule)

    def test_the_sudo_rule_passes_none_of_the_caller_s_environment(self) -> None:
        # env_reset alone still keeps the distribution's env_keep list (a
        # terminal database path, say) and lets env_check pass TZ, LANG and
        # LC_* from the caller; !env_keep and !env_check clear both lists
        # (sudoers(5), "Command environment").
        defaults = [line for line in (self.deploy / "sudoers.example").read_text().splitlines()
                    if line.startswith("Defaults!")]
        self.assertEqual(len(defaults), 1, defaults)
        command, _, flags = defaults[0][len("Defaults!"):].partition(" ")
        self.assertEqual(command, "/var/lib/landing-queue-root/bin/gaterun")
        self.assertEqual([flag.strip() for flag in flags.split(",")],
                         ["env_reset", "!env_keep", "!env_check", "!setenv"])

    def test_the_launcher_runs_only_store_programs_isolated(self) -> None:
        import shlex

        text = (self.deploy / "gaterun.launcher.example").read_text()
        lines = text.splitlines()
        self.assertRegex(lines[0], r"^#!/nix/store/<hash>-bash-<version>/bin/bash$")
        command = " ".join(line.rstrip("\\").strip() for line in lines
                           if line and not line.startswith("#"))
        words = shlex.split(command.replace("<the configuration's sha256>", "SHA"))
        self.assertEqual(words[0], "exec")
        store = [word for word in words if word.startswith("/nix/store/")]
        self.assertEqual(store, words[1:2] + words[3:4] + words[6:7])
        self.assertEqual(words[2], "-i")
        self.assertEqual(words[4:6], ["-I", "-S"])
        self.assertEqual(words[7:], ["--config", "/var/lib/landing-queue-root/main/gate-run.toml",
                                     "--config-sha256", "SHA", "$@"])


class NixUserConfigTest(unittest.TestCase):
    """The trust probe's nix reads no user configuration. Run as the queue
    or gate user with HOME=/var/empty, which that user does not own, nix
    falls back to the passwd home and would read its ~/.config/nix/nix.conf
    (plugin-files included): a file the queue user could plant while the
    switch was off. Real nix, where the host has it."""

    PLANTED = "connect-timeout = 4242\n"

    def test_the_environment_names_no_user_configuration(self) -> None:
        env = gaterun._NIX_ENV
        envcheck.assert_variable(self, env, "NIX_USER_CONF_FILES", "")
        for key in ("XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_CACHE_HOME", "XDG_DATA_HOME",
                    "XDG_STATE_HOME", "NIX_CONFIG_HOME", "NIX_CACHE_HOME", "NIX_DATA_HOME",
                    "NIX_STATE_HOME"):
            with self.subTest(key=key):
                envcheck.assert_variable(self, env, key, "/var/empty")

    def planted_home(self) -> Path:
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        (home / ".config" / "nix").mkdir(parents=True)
        (home / ".config" / "nix" / "nix.conf").write_text(self.PLANTED)
        return home

    def connect_timeout(self, env: dict[str, str]) -> str:
        done = subprocess.run([str(gaterun.NIX), "config", "show", "connect-timeout"], env=env,
                              capture_output=True, text=True, timeout=60, cwd="/")
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    @unittest.skipUnless(os.access(gaterun.NIX, os.X_OK), "no system nix here")
    def test_a_planted_user_nix_conf_is_not_read(self) -> None:
        # A home this user owns stands for the passwd home nix falls back to.
        home = self.planted_home()
        # Control: with only the variables nix needs, it reads the file.
        bare = {"NIX_CONFIG": gaterun._NIX_ENV["NIX_CONFIG"], "HOME": str(home), "LC_ALL": "C"}
        self.assertEqual(self.connect_timeout(bare), "4242")
        self.assertNotEqual(self.connect_timeout({**gaterun._NIX_ENV, "HOME": str(home)}),
                            "4242")
