"""The gate user's three helper programs, run for real as this test's user.

gateexec.py, gatereset.py and gateprobe.py run as the gate user under the
root runner; here they run as the test's own user on real files. The one
stand-in: gateexec's root-owner check is given this user's uid as the
trusted owner (it is a parameter of the library call, never of the
program), because only root can make a root-owned file. Under real root
they run in the gate-user VM test.
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from landing_queue import gateexec, gateprobe, gatereset

ME = os.getuid()
ID = "a" * 40 + "-" + "b" * 32


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        self.root = Path(tempfile.mkdtemp(prefix="gatehelpers-", dir=base))
        self.addCleanup(shutil.rmtree, self.root, True)


class ExecTest(Scratch):
    def arguments(self, words: list[str], mode: int = 0o444) -> Path:
        path = self.root / "args"
        path.write_bytes("".join(w + "\0" for w in words).encode())
        path.chmod(mode)
        return path

    def test_it_runs_exactly_the_words(self) -> None:
        work = self.root / "work"
        work.mkdir()
        out = self.root / "out"
        words = [ID, str(work), "/bin/sh", "-c", 'printf "%s|" "$0" "$1" "$(pwd)" > "$1"',
                 "$HOME a", str(out)]
        args = self.arguments(words)
        code = subprocess.run([sys.executable, "-c",
                               "import sys; from landing_queue import gateexec; "
                               f"sys.exit(gateexec.main([{str(args)!r}, {ID!r}], ({ME},)))"],
                              env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "")},
                              capture_output=True, text=True)
        self.assertEqual(code.returncode, 0, code.stderr)
        self.assertEqual(out.read_text(), f"$HOME a|{out}|{work}|")

    def test_anything_else_refuses(self) -> None:
        work = str(self.root)
        cases = {
            "other id": ([ID.replace("a", "c"), work, "/bin/true"], 0o444, ID),
            "bad id": ([ID, work, "/bin/true"], 0o444, "x"),
            "mode": ([ID, work, "/bin/true"], 0o644, ID),
            "relative program": ([ID, work, "true"], 0o444, ID),
            "relative cwd": ([ID, "work", "/bin/true"], 0o444, ID),
            "no program": ([ID, work], 0o444, ID),
            "control": ([ID, work, "/bin/echo", "a\nb"], 0o444, ID),
        }
        for name, (words, mode, command_id) in cases.items():
            with self.subTest(name=name):
                path = self.arguments(words, mode)
                with self.assertRaises(gateexec.ExecError):
                    gateexec.read_arguments(str(path), command_id, (ME,))
                path.unlink()

    def test_a_link_or_a_second_name_refuses(self) -> None:
        path = self.arguments([ID, str(self.root), "/bin/true"])
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(gateexec.ExecError):
            gateexec.read_arguments(str(link), ID, (ME,))
        os.link(path, self.root / "second")
        with self.assertRaises(gateexec.ExecError):
            gateexec.read_arguments(str(path), ID, (ME,))

    def test_a_root_file_is_required_by_default(self) -> None:
        path = self.arguments([ID, str(self.root), "/bin/true"])
        if ME != 0:
            with self.assertRaises(gateexec.ExecError):
                gateexec.read_arguments(str(path), ID)

    def test_a_working_directory_through_a_link_refuses(self) -> None:
        real = self.root / "real"
        real.mkdir()
        (self.root / "via").symlink_to(real)
        marker = self.root / "ran"
        args = self.arguments([ID, str(self.root / "via"), "/bin/touch", str(marker)])
        # In a process of its own: on success main replaces the process.
        done = subprocess.run([sys.executable, "-c",
                               "import sys; from landing_queue import gateexec; "
                               f"sys.exit(gateexec.main([{str(args)!r}, {ID!r}], ({ME},)))"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 127, done.stderr)
        self.assertIn("link", done.stderr)
        self.assertFalse(marker.exists())


def _landlock_abi() -> int:
    """The kernel's Landlock ABI, asked here and not through gateexec, so a
    broken probe there cannot skip the tests that judge it."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    # landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    return libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))


#: What a command run through gateexec tries: an abstract socket the test
#: made outside it, a signal to the test, and an abstract socket of its own.
SCOPE_PROGRAM = """
import os, socket, sys
out, parent = sys.argv[1], int(sys.argv[3])
name = "\\0" + sys.argv[2]
results = []
outer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    outer.connect(name.encode())
    results.append("outer:connected")
except OSError as error:
    results.append(f"outer:{error.errno}")
try:
    os.kill(parent, 0)
    results.append("signal:sent")
except OSError as error:
    results.append(f"signal:{error.errno}")
inner = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
inner.bind(name.encode() + b"-inner")
inner.listen(1)
own = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
own.connect(name.encode() + b"-inner")
results.append("inner:connected")
open(out, "w").write(" ".join(results))
"""


class ScopeTest(Scratch):
    """The command gateexec runs is scoped by Landlock: no abstract Unix
    socket made outside it, no signal to a process outside it. Real
    kernel, real sockets.

    Never skipped: on a kernel without Landlock ABI 6 every test here
    fails, naming the ABI it found. The runner refuses such a kernel, so a
    skip would let a suite read green on a host where the gate cannot run
    and this boundary was never checked."""

    def setUp(self) -> None:
        abi = _landlock_abi()
        if abi < 6:
            self.fail(f"this kernel reports Landlock ABI {abi}, below the 6 (Linux 6.12) the "
                      "gate's scope needs: the scope cannot be tested here, and the runner "
                      "refuses to run a gate on this kernel")
        super().setUp()

    def run_scoped(self, through_gateexec: bool) -> str:
        word = "tclq-scope-" + os.urandom(8).hex()
        name = "\0" + word
        listening = __import__("socket").socket(__import__("socket").AF_UNIX,
                                                __import__("socket").SOCK_STREAM)
        self.addCleanup(listening.close)
        listening.bind(name.encode())
        listening.listen(4)
        out = self.root / "out"
        script = self.root / "scope.py"
        script.write_text(SCOPE_PROGRAM)
        program = [sys.executable, "-I", str(script), str(out), word, str(os.getpid())]
        if through_gateexec:
            path = self.root / "args"
            path.write_bytes("".join(w + "\0" for w in [ID, str(self.root), *program]).encode())
            path.chmod(0o444)
            argv = [sys.executable, "-c",
                    "import sys; from landing_queue import gateexec; "
                    f"sys.exit(gateexec.main([{str(path)!r}, {ID!r}], ({ME},)))"]
        else:
            argv = program
        done = subprocess.run(argv, capture_output=True, text=True, timeout=60,
                              env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "")})
        self.assertEqual(done.returncode, 0, done.stderr)
        return out.read_text()

    def test_a_command_reaches_nothing_abstract_or_signalled_outside_it(self) -> None:
        import errno
        self.assertEqual(self.run_scoped(through_gateexec=True),
                         f"outer:{errno.EPERM} signal:{errno.EPERM} inner:connected")

    def test_control_without_gateexec_both_are_reached(self) -> None:
        self.assertEqual(self.run_scoped(through_gateexec=False),
                         "outer:connected signal:sent inner:connected")


class ScopeRefusalTest(Scratch):
    """A kernel that cannot scope refuses the command before it runs."""

    def test_a_kernel_without_abi_6_refuses_and_runs_nothing(self) -> None:
        out = self.root / "ran"
        path = self.root / "args"
        path.write_bytes("".join(w + "\0" for w in [
            ID, str(self.root), "/bin/sh", "-c", f"echo ran > {out}"]).encode())
        path.chmod(0o444)
        for abi in (-1, 0, 5):
            with self.subTest(abi=abi):
                code = subprocess.run(
                    [sys.executable, "-c",
                     "import sys; from landing_queue import gateexec; "
                     f"gateexec.landlock_abi = lambda: {abi}; "
                     f"sys.exit(gateexec.main([{str(path)!r}, {ID!r}], ({ME},)))"],
                    env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "")},
                    capture_output=True, text=True)
                self.assertEqual(code.returncode, 127)
                self.assertIn("Landlock", code.stderr)
                self.assertFalse(out.exists())

    def test_a_kernel_that_refuses_the_scope_refuses_the_command(self) -> None:
        out = self.root / "ran"
        path = self.root / "args"
        path.write_bytes("".join(w + "\0" for w in [
            ID, str(self.root), "/bin/sh", "-c", f"echo ran > {out}"]).encode())
        path.chmod(0o444)
        code = subprocess.run(
            [sys.executable, "-c",
             "import sys; from landing_queue import gateexec; "
             "gateexec.landlock_abi = lambda: 6\n"
             "def fail(*a):\n raise OSError(22, 'refused')\n"
             "gateexec._restrict = fail\n"
             f"sys.exit(gateexec.main([{str(path)!r}, {ID!r}], ({ME},)))"],
            env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "")},
            capture_output=True, text=True)
        self.assertEqual(code.returncode, 127, code.stderr)
        self.assertFalse(out.exists())


class ResetTest(Scratch):
    def setUp(self) -> None:
        super().setUp()
        self.gate = self.root / "gate"
        self.gate.mkdir()

    def test_it_makes_an_empty_attempt(self) -> None:
        old = self.gate / "attempt" / "deep"
        old.mkdir(parents=True)
        (old / "f").write_text("x")
        self.assertIsNone(gatereset.reset(str(self.gate), ["/srv/q/checkout"]))
        attempt = self.gate / "attempt"
        self.assertEqual(sorted(p.name for p in attempt.iterdir()), ["home", "tmp"])
        self.assertEqual(attempt.stat().st_mode & 0o777, 0o700)
        self.assertEqual((attempt / "home/.gitconfig").read_text(),
                         "[safe]\n\tdirectory = /srv/q/checkout\n")

    def test_a_link_inside_is_removed_not_followed(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("x")
        (self.gate / "attempt").mkdir()
        (self.gate / "attempt" / "link").symlink_to(outside)
        gatereset.reset(str(self.gate), [])
        self.assertTrue((outside / "keep").exists())

    def test_a_planted_entry_is_removed_by_name_and_reported(self) -> None:
        target = self.root / "target"
        target.mkdir()
        (target / "keep").write_text("x")
        for kind, make in (("symlink", lambda p: p.symlink_to(target)),
                           ("file", lambda p: p.write_text("x")),
                           ("fifo", lambda p: os.mkfifo(p))):
            with self.subTest(kind=kind):
                shutil.rmtree(self.gate / "attempt", ignore_errors=True)
                make(self.gate / "attempt")
                self.assertEqual(gatereset.reset(str(self.gate), []), kind)
                self.assertTrue((self.gate / "attempt").is_dir())
                self.assertFalse((self.gate / "attempt").is_symlink())
                self.assertTrue((target / "keep").exists())

    def test_a_foreign_directory_that_is_not_empty_refuses_and_is_kept(self) -> None:
        # A directory at attempt that is not the gate user's is removed only
        # if empty (rmdir, by name); its contents are never walked or removed.
        (self.gate / "attempt").mkdir()
        (self.gate / "attempt" / "keep").write_text("x")
        real_stat = os.stat

        def stat(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if path == "attempt" and kwargs.get("dir_fd") is not None:
                # As another user's: a test cannot make one for real.
                fields = list(info)
                fields[4] = os.getuid() + 1
                return os.stat_result(fields)
            return info

        with unittest.mock.patch("os.stat", stat), \
                self.assertRaises(gatereset.ResetError) as caught:
            gatereset.reset(str(self.gate), [])
        self.assertIn("planted foreign-dir", str(caught.exception))
        self.assertTrue((self.gate / "attempt" / "keep").exists())

    def test_a_gate_root_that_is_a_link_refuses(self) -> None:
        (self.root / "via").symlink_to(self.gate)
        with self.assertRaises(gatereset.ResetError):
            gatereset.reset(str(self.root / "via"), [])

    def test_a_safe_directory_git_would_misread_refuses(self) -> None:
        for bad in ("/a#b", "/a;b", '/a"b', "/a\\b", "/a\nb", "relative", "/a/../b"):
            with self.subTest(bad=bad), self.assertRaises(gatereset.ResetError):
                gatereset.reset(str(self.gate), [bad])
        self.assertFalse((self.gate / "attempt").exists())


class ProbeTest(Scratch):
    def test_closed_paths_pass(self) -> None:
        closed = self.root / "closed"
        closed.write_text("x")
        closed.chmod(0)
        if ME == 0:
            self.skipTest("root reads everything")
        self.assertEqual(gateprobe.main([str(closed)]), 0)

    def test_a_readable_or_missing_path_fails(self) -> None:
        readable = self.root / "readable"
        readable.write_text("x")
        writable_dir = self.root / "dir"
        writable_dir.mkdir()
        for path in (readable, writable_dir, self.root / "missing"):
            with self.subTest(path=path.name):
                self.assertEqual(gateprobe.main([str(path)]), 1)

    def test_each_kind_of_access_alone_fails(self) -> None:
        if ME == 0:
            self.skipTest("root reads everything")
        for name, mode, directory in (("read", 0o400, False), ("write", 0o200, False),
                                      ("search", 0o100, True)):
            with self.subTest(name=name):
                path = self.root / name
                path.mkdir() if directory else path.write_text("x")
                path.chmod(mode)
                self.addCleanup(path.chmod, 0o700)
                self.assertEqual(gateprobe.main([str(path)]), 1)

    def test_it_prints_one_line_per_path(self) -> None:
        readable = self.root / "readable"
        readable.write_text("x")
        line, ok = gateprobe.probe(str(readable))
        self.assertEqual(line, f"{readable} r=1 w=1 x=0")
        self.assertFalse(ok)
        self.assertEqual(gateprobe.probe(str(self.root / "missing"))[0],
                         f"{self.root}/missing missing")

    def test_a_bad_path_is_a_usage_error(self) -> None:
        self.assertEqual(gateprobe.main(["relative"]), 2)
        self.assertEqual(gateprobe.main([]), 2)
        closed = str(self.root / "closed")
        for argv in ([closed, "--not-writable"], ["--not-writable", closed, "--not-writable", closed],
                     [closed, "--not-writable", "relative"]):
            with self.subTest(argv=argv):
                self.assertEqual(gateprobe.main(argv), 2)

    def test_a_path_that_must_not_be_writable_may_be_read(self) -> None:
        # The pinned git configuration is readable by every user and holds
        # no secret; what the gate user must not do is change it.
        if ME == 0:
            self.skipTest("root writes everything")
        closed = self.root / "closed"
        closed.write_text("x")
        closed.chmod(0)
        pinned = self.root / "pinned"
        pinned.write_text("x")
        pinned.chmod(0o444)
        self.addCleanup(pinned.chmod, 0o600)
        self.assertEqual(gateprobe.main([str(closed), "--not-writable", str(pinned)]), 0)
        line, ok = gateprobe.probe(str(pinned), closed=False)
        self.assertEqual((line, ok), (f"{pinned} r=1 w=0 x=0", True))
        # Still a closed path: read access to it fails.
        self.assertEqual(gateprobe.main([str(pinned)]), 1)
        # Writable, or missing, fails.
        pinned.chmod(0o644)
        self.assertEqual(gateprobe.main([str(closed), "--not-writable", str(pinned)]), 1)
        self.assertEqual(
            gateprobe.main([str(closed), "--not-writable", str(self.root / "missing")]), 1)
        # A writable folder it is in is not this check's: the queue's own
        # trusted read refuses that, from the queue's side.


class StandaloneTest(unittest.TestCase):
    def test_none_imports_the_queue(self) -> None:
        for module in (gateexec, gatereset, gateprobe):
            tree = ast.parse(Path(module.__file__).read_text())
            for node in ast.walk(tree):
                names = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                         else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                for name in names:
                    self.assertFalse(name.startswith("landing_queue"), (module.__name__, name))

    def test_copies_run_isolated_and_refuse_cleanly(self) -> None:
        for module in (gateexec, gatereset, gateprobe):
            with tempfile.TemporaryDirectory() as directory:
                copy = Path(directory) / Path(module.__file__).name
                shutil.copy(module.__file__, copy)
                done = subprocess.run([sys.executable, "-I", str(copy)], capture_output=True,
                                      text=True, cwd="/")
            self.assertNotEqual(done.returncode, 0, module.__name__)
            self.assertIn("usage", done.stderr)
            self.assertNotIn("Traceback", done.stderr)


class ScopeTestNeverSkipsTest(unittest.TestCase):
    """Without Landlock ABI 6, the scope tests end as failures, not skips."""

    def test_an_old_kernel_fails_the_scope_tests(self) -> None:
        tests = unittest.defaultTestLoader.loadTestsFromTestCase(ScopeTest)
        result = unittest.TestResult()
        with unittest.mock.patch(f"{__name__}._landlock_abi", return_value=5):
            tests.run(result)
        self.assertGreater(result.testsRun, 0)
        self.assertEqual(result.skipped, [])
        self.assertEqual(len(result.failures), result.testsRun)
        for _, said in result.failures:
            self.assertIn("Landlock ABI 5", said)


if __name__ == "__main__":
    unittest.main()
