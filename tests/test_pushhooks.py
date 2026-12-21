"""The queue push's hook wrappers and chain copy (landing_queue.pushhooks).

Real files in a temporary directory, real git for the push. No mock: the
one stand-in is a program in place of sudo, which a test cannot run. Like
the real runner, it reads the commands file, runs the chain copy's
pre-push with the hook's standard input, and writes the verdict. The
directories' owner is the test's own user, since a test cannot make
another user's files.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from landing_queue import gatecall, gaterun, pushhooks
from landing_queue.pushhooks import PushHooks, PushHooksError

TIP = "a" * 40
TREE = "b" * 40
URL = "https://example.invalid/org/repo"


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


LAUNCHER = Path("/var/lib/landing-queue-root/bin/gaterun")


def _stand_in_sudo(path: Path, state: Path, chain: Path, exchange: Path, verdict: str) -> None:
    """A program in place of sudo, playing the runner. It reads the id's
    commands file, runs the chain copy's pre-push with the remote's slots
    and the hook's standard input (with a PATH, as the runner's
    configuration gives one), and writes the verdict, mode 0444.
    ``verdict``: ``"status"`` (from the hook's exit status), ``"none"``
    (write none), or an outcome written whatever the status."""
    path.write_text(
        f"#!{sys.executable}\nimport json, os, subprocess, sys\n"
        f"assert sys.argv[1:4] == ['-n', {str(LAUNCHER)!r}, 'run'], sys.argv\n"
        "command_id = sys.argv[4]\n"
        f"table = json.load(open({str(state)!r} + '/commands/' + command_id + '.json'))\n"
        f"status = subprocess.run([{shutil.which('sh')!r}, {str(chain / 'pre-push')!r},\n"
        "                         table['slots']['remote_name'],\n"
        "                         table['slots']['remote_url']],\n"
        f"                        env={{'PATH': {os.environ['PATH']!r}}}).returncode\n"
        "tip, nonce = command_id.split('-')\n"
        f"verdict = {verdict!r}\n"
        "outcome = ('passed' if status == 0 else 'failed') if verdict == 'status' else verdict\n"
        f"path = {str(exchange)!r} + '/verdict/' + command_id\n"
        "if verdict != 'none':\n"
        "    with open(path, 'w') as out:\n"
        "        out.write(f'landing-queue.gate-run.verdict.v1 {outcome} pre-push {status} '\n"
        "                  f'{tip} {table[\"tree\"]} {nonce} -\\n')\n"
        "    os.chmod(path, 0o444)\n"
        "sys.exit(status)\n")
    path.chmod(0o755)


def push_hooks_running(root: Path, body: str, verdict: str = "status") -> PushHooks:
    """The queue push's hooks, real but for sudo: the chain copy's pre-push
    is ``#!/bin/sh`` and ``body``, and a stand-in plays the runner
    (:func:`_stand_in_sudo`). Everything lives in a fresh directory under
    ``root``."""
    base = Path(tempfile.mkdtemp(prefix="push-hooks-", dir=root))
    state, exchange = base / "state", base / "exchange"
    (state / "commands").mkdir(parents=True)
    (state / "commands").chmod(0o700)
    (exchange / "verdict").mkdir(parents=True)
    chain, wrappers, source = base / "chain", base / "queue-hooks", base / "captured-hooks"
    for directory, mode in ((chain, 0o750), (wrappers, 0o700), (source, 0o700)):
        directory.mkdir()
        directory.chmod(mode)
    (source / "pre-push").write_text("#!/bin/sh\n" + body)
    pushhooks.copy_chain(source, chain)
    sudo = base / "sudo-stand-in"
    _stand_in_sudo(sudo, state, chain, exchange, verdict)
    caller = gatecall.Caller(LAUNCHER, state, exchange, owners=(0, os.geteuid()),
                             group=os.getegid())
    return PushHooks(caller, chain, wrappers, pushhooks.chain_digest(chain),
                     Path(shutil.which("sh")), Path(shutil.which("env")), sudo)


def pin_checkout_chain(hooks: PushHooks, checkout: Path, body: str) -> None:
    """Give ``checkout`` a pre-push hook (``body``), and pin ``hooks`` to the
    chain copy the queue will make of it: the queue copies the hold
    repository's hooks, which are the checkout's, into the chain, and its
    push refuses unless that copy hashes to the pin."""
    found = Path(subprocess.run(["git", "rev-parse", "--git-path", "hooks"], cwd=checkout,
                                check=True, capture_output=True, text=True).stdout.strip())
    directory = found if found.is_absolute() else checkout / found
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "pre-push").write_text("#!/bin/sh\n" + body)
    (directory / "pre-push").chmod(0o755)
    pushhooks.copy_chain(directory, hooks.chain)
    hooks.chain_sha256 = pushhooks.chain_digest(hooks.chain)


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        self.root = Path(tempfile.mkdtemp(prefix="pushhooks-", dir=base))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.state = self.root / "state"
        (self.state / "commands").mkdir(parents=True)
        (self.state / "commands").chmod(0o700)
        self.exchange = self.root / "exchange"
        (self.exchange / "verdict").mkdir(parents=True)
        self.chain = self.root / "chain"
        self.chain.mkdir()
        self.chain.chmod(0o750)
        self.wrappers = self.root / "queue-hooks"
        self.wrappers.mkdir()
        self.wrappers.chmod(0o700)
        self.source = self.root / "captured-hooks"
        self.source.mkdir()
        (self.source / "pre-push").write_text("#!/bin/sh\nexit 0\n")
        (self.source / "pre-push.local").write_text("#!/bin/sh\nexit 0\n")
        (self.source / "post-checkout").write_text("#!/bin/sh\nexit 0\n")
        (self.source / "pre-push.sample").write_text("#!/bin/sh\nexit 1\n")
        pushhooks.copy_chain(self.source, self.chain)
        self.sudo = self.root / "sudo-stand-in"
        self.caller = gatecall.Caller(LAUNCHER,
                                      self.state, self.exchange, owners=(0, os.geteuid()),
                                      group=os.getegid())
        self.hooks = PushHooks(self.caller, self.chain, self.wrappers,
                               pushhooks.chain_digest(self.chain), Path(shutil.which("sh")),
                               Path(shutil.which("env")), self.sudo)


class ChainTest(Fixture):
    def test_the_copy_holds_only_the_pre_push_hooks_mode_0440(self) -> None:
        self.assertEqual(sorted(os.listdir(self.chain)), ["pre-push", "pre-push.local"])
        for name in os.listdir(self.chain):
            self.assertEqual((self.chain / name).stat().st_mode & 0o777, 0o440)
            self.assertEqual((self.chain / name).read_bytes(),
                             (self.source / name).read_bytes())

    def test_the_digest_is_one_line_per_file_in_name_order(self) -> None:
        lines = "".join(f"{name} {hashlib.sha256((self.source / name).read_bytes()).hexdigest()}\n"
                        for name in ("pre-push", "pre-push.local"))
        self.assertEqual(pushhooks.chain_digest(self.chain),
                         hashlib.sha256(lines.encode()).hexdigest())

    def test_a_stale_file_does_not_stay(self) -> None:
        (self.source / "pre-push.local").unlink()
        pushhooks.copy_chain(self.source, self.chain)
        self.assertEqual(os.listdir(self.chain), ["pre-push"])

    def test_a_linked_hook_in_the_source_refuses(self) -> None:
        (self.source / "pre-push.local").unlink()
        (self.source / "pre-push.local").symlink_to(self.root / "elsewhere")
        (self.root / "elsewhere").write_text("#!/bin/sh\nexit 0\n")
        with self.assertRaises(PushHooksError):
            pushhooks.copy_chain(self.source, self.chain)

    def test_a_chain_directory_not_as_the_operator_made_it_refuses(self) -> None:
        linked = self.root / "linked-chain"
        linked.symlink_to(self.chain)
        with self.assertRaises(PushHooksError):
            pushhooks.copy_chain(self.source, linked)
        self.chain.chmod(0o770)
        with self.assertRaises(PushHooksError):
            pushhooks.copy_chain(self.source, self.chain)
        self.chain.chmod(0o750)
        with self.assertRaises(PushHooksError):
            pushhooks.copy_chain(self.source, self.chain, group=os.getegid() + 1)

    def test_another_file_in_the_chain_refuses_the_digest(self) -> None:
        (self.chain / "post-checkout").write_text("x")
        with self.assertRaises(PushHooksError):
            pushhooks.chain_digest(self.chain)


class PrepareTest(Fixture):
    def test_the_wrapper_is_written_for_a_fresh_id_and_its_commands(self) -> None:
        command_id = self.hooks.prepare(TIP, TREE, "origin", URL)
        self.assertTrue(command_id.startswith(TIP + "-"))
        wrapper = self.wrappers / "pre-push"
        self.assertEqual(wrapper.read_text(), self.hooks.wrapper_text(command_id))
        self.assertEqual(wrapper.stat().st_mode & 0o777, 0o500)
        self.assertIn(f" run {command_id}\n", wrapper.read_text())
        table = json.loads((self.state / "commands" / f"{command_id}.json").read_text())
        self.assertEqual(table["kind"], "pre-push")
        self.assertEqual(table["slots"], {"remote_name": "origin", "remote_url": URL})
        # The runner's own parser reads it.
        kinds = {"pre-push": gaterun._parse_kind("pre-push", {
            "argv": ["/nix/store/" + "0" * 32 + "-sh/bin/sh", "/srv/exchange/chain/pre-push",
                     "{remote_name}", "{remote_url}"], "network": []})}
        command = gaterun.parse_commands(json.dumps(table).encode(), command_id, kinds)
        self.assertEqual(command.kind, "pre-push")
        other = self.hooks.prepare(TIP, TREE, "origin", URL)
        self.assertNotEqual(other, command_id)

    def test_a_chain_that_does_not_hash_to_its_pin_refuses(self) -> None:
        for change in ("rewrite", "add", "remove"):
            with self.subTest(change=change):
                pushhooks.copy_chain(self.source, self.chain)
                if change == "rewrite":
                    (self.chain / "pre-push").chmod(0o640)
                    (self.chain / "pre-push").write_text("#!/bin/sh\ntouch /tmp/x\n")
                elif change == "add":
                    (self.chain / "pre-push.extra").write_text("#!/bin/sh\n")
                else:
                    (self.chain / "pre-push.local").unlink()
                with self.assertRaises(PushHooksError):
                    self.hooks.prepare(TIP, TREE, "origin", URL)
                self.assertEqual(os.listdir(self.state / "commands"), [])
                self.assertEqual(os.listdir(self.wrappers), [])

    def test_the_directories_must_be_as_the_operator_made_them(self) -> None:
        for path, mode in ((self.wrappers, 0o755), (self.chain, 0o755)):
            with self.subTest(path=path.name):
                original = path.stat().st_mode & 0o777
                path.chmod(mode)
                with self.assertRaises(PushHooksError):
                    self.hooks.prepare(TIP, TREE, "origin", URL)
                path.chmod(original)
        shutil.rmtree(self.wrappers)
        self.wrappers.symlink_to(self.root / "real-wrappers")
        (self.root / "real-wrappers").mkdir(mode=0o700)
        with self.assertRaises(PushHooksError):
            self.hooks.prepare(TIP, TREE, "origin", URL)


class VerifyTest(Fixture):
    def test_a_wrapper_changed_after_it_was_written_refuses(self) -> None:
        command_id = self.hooks.prepare(TIP, TREE, "origin", URL)
        wrapper = self.wrappers / "pre-push"
        for change in ("bytes", "mode", "link", "extra", "missing", "other-id"):
            with self.subTest(change=change):
                self.hooks.finish(command_id)
                command_id = self.hooks.prepare(TIP, TREE, "origin", URL)
                if change == "bytes":
                    wrapper.chmod(0o700)
                    wrapper.write_text(wrapper.read_text().replace("env -i", "env   "))
                    wrapper.chmod(0o500)
                elif change == "mode":
                    wrapper.chmod(0o555)
                elif change == "link":
                    os.link(wrapper, self.root / "second-name")
                elif change == "extra":
                    (self.wrappers / "post-checkout").write_text("#!/bin/sh\n")
                elif change == "missing":
                    wrapper.unlink()
                else:
                    wrapper.chmod(0o700)
                    wrapper.write_text(self.hooks.wrapper_text(gatecall.new_id(TIP)))
                    wrapper.chmod(0o500)
                with self.assertRaises(PushHooksError):
                    self.hooks.verify(command_id)
                for leftover in (self.wrappers / "post-checkout", self.root / "second-name"):
                    if leftover.exists():
                        leftover.unlink()

    def test_finish_removes_the_commands_and_the_wrapper(self) -> None:
        command_id = self.hooks.prepare(TIP, TREE, "origin", URL)
        self.hooks.finish(command_id)
        self.assertEqual(os.listdir(self.state / "commands"), [])
        self.assertEqual(os.listdir(self.wrappers), [])


class RealPushTest(Fixture):
    """A real git push through a generated wrapper. The sudo stand-in plays
    the runner: it reads the id's commands file, runs the chain copy's
    pre-push with the remote's slots and the hook's standard input, and
    writes the verdict."""

    def setUp(self) -> None:
        super().setUp()
        self.seen = self.root / "chain-saw"
        (self.source / "pre-push").write_text(
            f"#!/bin/sh\necho \"$@\" > {self.seen}.args\ncat > {self.seen}\nexit 0\n")
        pushhooks.copy_chain(self.source, self.chain)
        self.hooks.chain_sha256 = pushhooks.chain_digest(self.chain)
        _stand_in_sudo(self.sudo, self.state, self.chain, self.exchange, "status")
        self.origin = self.root / "origin.git"
        git(self.root, "init", "-q", "--bare", "-b", "main", str(self.origin))
        self.work = self.root / "work"
        git(self.root, "init", "-q", "-b", "main", str(self.work))
        git(self.work, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit",
            "-q", "--allow-empty", "-m", "one")
        self.tip = git(self.work, "rev-parse", "HEAD")

    def test_the_hook_gets_the_refs_and_the_runner_its_commands(self) -> None:
        command_id = self.hooks.prepare(self.tip, TREE, "origin", URL)
        subprocess.run(["git", "-c", f"core.hooksPath={self.wrappers}", "push", "-q",
                        str(self.origin), "HEAD:refs/heads/main"], cwd=self.work, check=True)
        self.assertEqual(git(self.origin, "rev-parse", "main"), self.tip)
        self.assertEqual(self.seen.read_text(),
                         f"HEAD {self.tip} refs/heads/main {'0' * 40}\n")
        self.assertEqual(Path(f"{self.seen}.args").read_text(), f"origin {URL}\n")
        verdict = self.hooks.verdict(command_id, TREE)
        self.assertEqual(verdict.outcome, "passed")


if __name__ == "__main__":
    unittest.main()
