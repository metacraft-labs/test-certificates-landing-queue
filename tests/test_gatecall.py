"""The queue's side of the root runner (landing_queue.gatecall), read
against the runner's own (gaterun.py): each file one side writes, the other
side's parser reads.

The runner's sudo call is replaced by a function that plays root: it writes
the verdict file the way the runner does (gaterun.write_root_file's checks
aside, which need root), owned by this test's user, and the reader is told
to trust that user. Root, sudo and systemd are not available to a unit
test; the VM test (tests/vm/) runs the real ones.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from landing_queue import gatecall, gaterun
from landing_queue.gatecall import Caller, GateCallError

TIP = "a" * 40
PROTECTED = ["/var/lib/lq", "/var/lib/lq/state", "/etc/lq/main.env"]
TREE = "b" * 40


class FilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="landing-queue-gatecall-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.root)]))
        self.state = self.root / "state"
        (self.state / "commands").mkdir(parents=True)
        (self.state / "commands").chmod(0o700)
        self.exchange = self.root / "exchange"
        (self.exchange / "verdict").mkdir(parents=True)
        # Root owns the directories above the scratch one.
        self.owners = (0, os.getuid())
        self.group = os.getgid()

    def write_verdict(self, command_id: str, line: str, mode: int = 0o444) -> Path:
        path = self.exchange / "verdict" / command_id
        path.write_text(line)
        path.chmod(mode)
        return path

    def read(self, command_id: str, kind: str = "check", tree: str = TREE):
        return gatecall.read_verdict(self.exchange, command_id, kind, tree,
                                     owners=self.owners, group=self.group)

    def test_ids_are_fresh_and_of_the_runner_s_shape(self) -> None:
        ids = {gatecall.new_id(TIP) for _ in range(50)}
        self.assertEqual(len(ids), 50)
        for command_id in ids:
            self.assertEqual(gaterun.parse_id(command_id)[0], TIP)
        for bad in ("A" * 40, "a" * 39, "g" * 40):
            with self.subTest(tip=bad), self.assertRaises(GateCallError):
                gatecall.new_id(bad)

    def test_the_runner_parses_the_commands_file_the_queue_writes(self) -> None:
        command_id = gatecall.new_id(TIP)
        path = gatecall.write_commands(self.state, command_id, "check", TREE,
                                       {"tip": TIP, "tree": TREE}, "work")
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
        kinds = {"check": gaterun._parse_kind(
            "check", {"argv": ["/nix/store/0123456789abcdfghijklmnpqrsvwxyz-x/bin/step",
                               "--tip", "{tip}", "--tree", "{tree}"], "network": []})}
        command = gaterun.parse_commands(path.read_bytes(), command_id, kinds)
        self.assertEqual((command.kind, command.tree, command.cwd), ("check", TREE, "work"))
        self.assertEqual(command.argv[1:], ("--tip", TIP, "--tree", TREE))

    def test_only_the_probe_s_commands_name_what_the_queue_protects(self) -> None:
        kinds = {"check": gaterun._parse_kind(
            "check", {"argv": ["/nix/store/0123456789abcdfghijklmnpqrsvwxyz-x/bin/step"],
                      "network": []}),
                 "probe": gaterun._parse_kind(
            "probe", {"argv": ["/nix/store/0123456789abcdfghijklmnpqrsvwxyz-p/bin/probe"],
                      "network": []})}
        command_id = gatecall.new_id(gatecall.NO_COMMIT)
        path = gatecall.write_commands(self.state, command_id, "probe", gatecall.NO_COMMIT, {},
                                       "", protected=PROTECTED)
        self.assertEqual(json.loads(path.read_text())["protected"], PROTECTED)
        command = gaterun.parse_commands(path.read_bytes(), command_id, kinds)
        self.assertEqual(command.protected, tuple(PROTECTED))
        command_id = gatecall.new_id(TIP)
        path = gatecall.write_commands(self.state, command_id, "check", TREE, {}, "work")
        self.assertNotIn("protected", json.loads(path.read_text()))
        with self.assertRaises(GateCallError):
            gatecall.write_commands(self.state, gatecall.new_id(TIP), "check", TREE, {}, "work",
                                    protected=PROTECTED)
        with self.assertRaises(GateCallError):
            gatecall.write_commands(self.state, gatecall.new_id(TIP), "probe",
                                    gatecall.NO_COMMIT, {}, "")

    def test_the_commands_file_is_created_exclusively(self) -> None:
        command_id = gatecall.new_id(TIP)
        gatecall.write_commands(self.state, command_id, "probe", gatecall.NO_COMMIT, {}, "",
                                protected=PROTECTED)
        with self.assertRaises(GateCallError):
            gatecall.write_commands(self.state, command_id, "probe", gatecall.NO_COMMIT, {}, "",
                                    protected=PROTECTED)
        planted = gatecall.new_id(TIP)
        (self.state / "commands" / f"{planted}.json").symlink_to(self.root / "elsewhere")
        with self.assertRaises(GateCallError):
            gatecall.write_commands(self.state, planted, "probe", gatecall.NO_COMMIT, {}, "",
                                    protected=PROTECTED)
        self.assertFalse((self.root / "elsewhere").exists())

    def test_the_commands_directory_must_be_private(self) -> None:
        (self.state / "commands").chmod(0o750)
        with self.assertRaises(GateCallError):
            gatecall.write_commands(self.state, gatecall.new_id(TIP), "probe",
                                    gatecall.NO_COMMIT, {}, "", protected=PROTECTED)

    def test_the_queue_reads_the_verdict_the_runner_writes(self) -> None:
        command_id = gatecall.new_id(TIP)
        nonce = command_id.split("-")[1]
        for outcome, status in (("passed", 0), ("failed", 3), ("leftover-killed", 0),
                                ("refused", None)):
            with self.subTest(outcome=outcome):
                path = self.write_verdict(command_id, gaterun.verdict_line(
                    outcome, "check", status, TIP, TREE, nonce, "c" * 64))
                verdict = self.read(command_id)
                self.assertEqual((verdict.outcome, verdict.status, verdict.arguments),
                                 (outcome, status, "c" * 64))
                path.unlink()

    def test_a_verdict_about_another_command_is_none(self) -> None:
        command_id = gatecall.new_id(TIP)
        nonce = command_id.split("-")[1]
        other_nonce = gatecall.new_id(TIP).split("-")[1]
        for name, line, kind, tree in (
            ("another nonce", gaterun.verdict_line("passed", "check", 0, TIP, TREE,
                                                   other_nonce), "check", TREE),
            ("another kind", gaterun.verdict_line("passed", "pins", 0, TIP, TREE, nonce),
             "check", TREE),
            ("another tree", gaterun.verdict_line("passed", "check", 0, TIP, "c" * 40, nonce),
             "check", TREE),
            ("another tip", gaterun.verdict_line("passed", "check", 0, "c" * 40, TREE, nonce),
             "check", TREE),
        ):
            with self.subTest(name=name):
                path = self.write_verdict(command_id, line)
                with self.assertRaises(GateCallError):
                    self.read(command_id, kind, tree)
                path.unlink()

    def test_a_malformed_verdict_is_none(self) -> None:
        command_id = gatecall.new_id(TIP)
        nonce = command_id.split("-")[1]
        good = gaterun.verdict_line("passed", "check", 0, TIP, TREE, nonce)
        for name, line in (
            ("no newline", good[:-1]),
            ("two lines", good + good),
            ("another schema", good.replace(gatecall.VERDICT_SCHEMA, "x.v1")),
            ("an outcome the runner never gives", good.replace(" passed ", " ok ")),
            ("a word more", good[:-1] + " x\n"),
            ("a status that is no number", good.replace(" 0 ", " zero ")),
            ("a digest that is none", good[:-2] + "x\n"),
        ):
            with self.subTest(name=name):
                path = self.write_verdict(command_id, line)
                with self.assertRaises(GateCallError):
                    self.read(command_id)
                path.unlink()

    def test_a_second_line_is_named(self) -> None:
        # The field checks would refuse a second line too (it joins the last
        # word), so the refusal is checked to say what is actually wrong.
        command_id = gatecall.new_id(TIP)
        nonce = command_id.split("-")[1]
        good = gaterun.verdict_line("passed", "check", 0, TIP, TREE, nonce)
        with self.assertRaises(GateCallError) as caught:
            gatecall.parse_verdict((good + good).encode(), command_id, "check", TREE)
        self.assertIn("one line", str(caught.exception))

    def test_an_untrusted_verdict_is_none(self) -> None:
        command_id = gatecall.new_id(TIP)
        nonce = command_id.split("-")[1]
        line = gaterun.verdict_line("passed", "check", 0, TIP, TREE, nonce)
        # Writable by others, or by its owner: not as root leaves it.
        for mode in (0o644, 0o666, 0o440):
            with self.subTest(mode=oct(mode)):
                path = self.write_verdict(command_id, line, mode)
                with self.assertRaises(GateCallError):
                    self.read(command_id)
                path.chmod(0o644)
                path.unlink()
        # A second link: the file could be one the gate can reach elsewhere.
        path = self.write_verdict(command_id, line)
        os.link(path, self.root / "other-link")
        with self.assertRaises(GateCallError) as caught:
            self.read(command_id)
        self.assertIn("link", str(caught.exception))
        path.unlink()
        # A link to a good verdict elsewhere.
        elsewhere = self.root / "elsewhere"
        elsewhere.write_text(line)
        elsewhere.chmod(0o444)
        (self.exchange / "verdict" / command_id).symlink_to(elsewhere)
        with self.assertRaises(GateCallError):
            self.read(command_id)
        (self.exchange / "verdict" / command_id).unlink()
        # A verdict directory others can write.
        self.write_verdict(command_id, line)
        (self.exchange / "verdict").chmod(0o777)
        self.addCleanup((self.exchange / "verdict").chmod, 0o755)
        with self.assertRaises(GateCallError):
            self.read(command_id)

    def test_a_missing_verdict_is_none(self) -> None:
        with self.assertRaises(GateCallError) as caught:
            self.read(gatecall.new_id(TIP))
        self.assertIn("no verdict", str(caught.exception))


class CallerTest(FilesTest):
    def caller(self) -> Caller:
        return Caller(Path("/var/lib/lq-root/bin/gaterun"), self.state, self.exchange,
                      timeout_seconds=60, owners=self.owners, group=self.group)

    def runner(self, outcome: str = "passed", status: int | None = 0, write: bool = True,
               said: bytes = b""):
        calls = []

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            command_id = argv[-1]
            commands = self.state / "commands" / f"{command_id}.json"
            # The runner reads the commands file before anything else.
            command = gaterun.parse_commands(commands.read_bytes(), command_id, {
                "probe": gaterun._parse_kind("probe", {
                    "argv": ["/nix/store/0123456789abcdfghijklmnpqrsvwxyz-p/bin/probe"],
                    "network": []}),
                # The runner's own, as its configuration reader makes it.
                "canary": gaterun.KindSpec(("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-c/bin/printf",
                                            "%s\\n", *gaterun.CANARY_WORDS), frozenset(), ())})
            self.seen = command
            if write:
                self.write_verdict(command_id, gaterun.verdict_line(
                    outcome, command.kind, status, *gaterun.parse_id(command_id)[:1],
                    command.tree, gaterun.parse_id(command_id)[1]))
            return subprocess.CompletedProcess(argv, 0 if outcome == "passed" else 1,
                                               said, b"")

        return run, calls

    def test_the_probe_asks_for_exactly_run_and_an_id(self) -> None:
        run, calls = self.runner()
        verdict, _ = self.caller().probe(PROTECTED, run)
        self.assertEqual(verdict.outcome, "passed")
        argv, kwargs = calls[0]
        self.assertTrue(argv[0].endswith("/sudo"))
        self.assertEqual(argv[1:4], ["-n", "/var/lib/lq-root/bin/gaterun", "run"])
        self.assertEqual(len(argv), 5)
        self.assertRegex(argv[4], r"^0{40}-[0-9a-f]{32}$")
        self.assertEqual(set(kwargs["env"]), {"PATH", "LC_ALL"})
        # The queue names what it protects; the runner checks the list.
        self.assertEqual(self.seen.protected, tuple(PROTECTED))
        # The commands file is gone once the verdict has been read.
        self.assertEqual(list((self.state / "commands").iterdir()), [])

    def test_the_canary_is_a_runner_command_of_its_own_kind(self) -> None:
        run, calls = self.runner()
        verdict, _ = self.caller().canary(run)
        self.assertEqual((verdict.outcome, verdict.kind), ("passed", "canary"))
        self.assertEqual(calls[0][0][1:4], ["-n", "/var/lib/lq-root/bin/gaterun", "run"])
        failed, _ = self.caller().canary(self.runner(outcome="failed", status=1)[0])
        self.assertEqual(failed.outcome, "failed")

    def test_the_decision_is_the_verdict_s_not_the_exit_status(self) -> None:
        run, _ = self.runner(outcome="failed", status=1, said=b"all closed; passed\n")
        verdict, said = self.caller().probe(PROTECTED, run)
        self.assertEqual(verdict.outcome, "failed")
        self.assertIn("passed", said)

    def test_no_verdict_is_an_error_whatever_the_runner_said(self) -> None:
        run, _ = self.runner(write=False)
        with self.assertRaises(GateCallError):
            self.caller().probe(PROTECTED, run)
        self.assertEqual(list((self.state / "commands").iterdir()), [])

    def test_no_verdict_carries_what_the_runner_said(self) -> None:
        # The runner refuses before any verdict with a reason on stderr;
        # the queue can only report it if the error carries it.
        run, _ = self.runner(write=False, said=b"gaterun: the reason it refused\n")
        with self.assertRaises(GateCallError) as caught:
            self.caller().probe(PROTECTED, run)
        self.assertIn("gaterun: the reason it refused", str(caught.exception))
        # Bounded, and with no control character of the runner's.
        run, _ = self.runner(write=False, said=b"\x1b[31mx" + b"y" * 100000 + b"gaterun: last\n")
        with self.assertRaises(GateCallError) as caught:
            self.caller().probe(PROTECTED, run)
        message = str(caught.exception)
        self.assertLess(len(message), 5000)
        self.assertIn("gaterun: last", message)
        # A control character inside the kept tail is shown, not passed on.
        run, _ = self.runner(write=False, said=b"gaterun: a\x1b[2Kb\rc\n")
        with self.assertRaises(GateCallError) as caught:
            self.caller().probe(PROTECTED, run)
        message = str(caught.exception)
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\r", message)
        self.assertIn("gaterun: a\\x1b[2Kb\\x0dc", message)


class HookWrapperTest(unittest.TestCase):
    """The queue's hook wrapper: one exec of env -i, then sudo."""

    ID = "a" * 40 + "-" + "b" * 32
    GOOD = dict(shell=Path("/nix/store/x-bash/bin/sh"), env_program=Path("/nix/store/y-coreutils/bin/env"),
                sudo=Path("/run/wrappers/bin/sudo"),
                launcher=Path("/var/lib/landing-queue-root/bin/gaterun"))

    def test_the_wrapper_is_one_exec_of_env_minus_i(self) -> None:
        self.assertEqual(
            gatecall.hook_wrapper(command_id=self.ID, **self.GOOD),
            "#!/nix/store/x-bash/bin/sh\nexec /nix/store/y-coreutils/bin/env -i "
            "/run/wrappers/bin/sudo -n /var/lib/landing-queue-root/bin/gaterun run " + self.ID
            + "\n")

    def test_what_the_line_cannot_hold_is_refused(self) -> None:
        for key, value in (("env_program", Path("env")), ("sudo", Path("/run/x y/sudo")),
                           ("launcher", Path("/var/$HOME/gaterun")),
                           ("launcher", Path("/var/lib/../gaterun")),
                           ("sudo", Path("/run/`x`/sudo")), ("shell", Path("/bin/bash")),
                           ("shell", Path("sh"))):
            with self.subTest(key=key, value=value):
                with self.assertRaises(GateCallError):
                    gatecall.hook_wrapper(command_id=self.ID, **{**self.GOOD, key: value})
        for command_id in ("a" * 40, self.ID + " x", self.ID.upper(), "; rm -rf /"):
            with self.subTest(command_id=command_id):
                with self.assertRaises(GateCallError):
                    gatecall.hook_wrapper(command_id=command_id, **self.GOOD)


if __name__ == "__main__":
    unittest.main()
