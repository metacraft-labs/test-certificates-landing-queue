"""A static guard: the shipped code never switches a hook off.


The landing policy's "no write skips a hook" forbids ``--no-verify``,
``core.hooksPath=/dev/null`` (or any hooks path that is not the
repository's own hooks) and ``REPRO_SKIP_*`` / ``SKIP=`` variables on a
real repository. Tests on scratch repositories may use them, so ``tests/``
is not scanned. The guard reads the code, not the prose: string literals
in the Python source (docstrings and comments, which explain the rule,
are left out) and every line of the shell hooks. Its positive control is
that it finds the two hooks paths the code pins on purpose: the landing
pushes' (gate.hooked_push: the managed hooks, captured before the check,
or the queue's hook wrappers) and the hold keeper's (its copy of them). A
hooks path naming a directory the same function creates is an empty hooks
directory, every hook off, and is forbidden like /dev/null. Pure file reading; nothing to mock.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = re.compile(r"--no-verify|hooksPath=/dev/null|REPRO_SKIP_|\bSKIP=|"
                       r"^core\.hooksPath$")
PINNED = re.compile(r"core\.hooksPath=")


def _literals(path: Path) -> list[tuple[int, str]]:
    """Every string literal in a Python file that is not a docstring, with
    its line; an f-string gives its literal parts joined around ``{}``."""
    tree = ast.parse(path.read_text(), str(path))
    docstrings = {
        id(node.value) for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }
    # An f-string's literal parts are read with the f-string, not alone.
    docstrings |= {id(part) for node in ast.walk(tree) if isinstance(node, ast.JoinedStr)
                   for part in node.values}
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            text = "".join(part.value if isinstance(part, ast.Constant) else "{}"
                           for part in node.values)
            found.append((node.lineno, text))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and id(node) not in docstrings:
            found.append((node.lineno, node.value))
    return found


_MAKERS = ("mkdir", "makedirs", "mkdtemp")


def _made(function: ast.AST) -> set[str]:
    """What a function creates as a directory: ``x.mkdir()``,
    ``os.mkdir(x)`` / ``os.makedirs(x)``, or ``x = tempfile.mkdtemp()``,
    as the source of ``x``."""
    made = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("mkdir", "makedirs"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.args:
                    made.add(ast.unparse(node.args[0]))
            else:
                made.add(ast.unparse(node.func.value))
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                and ast.unparse(node.value.func).endswith("mkdtemp"):
            made |= {ast.unparse(target) for target in node.targets}
    return made


def _empty_hooks_lines(path: Path) -> set[int]:
    """The lines where a hooks path names a directory the same function
    creates (so an empty one: every hook switched off), or a fresh
    ``mkdtemp()`` inline."""
    tree = ast.parse(path.read_text(), str(path))
    lines = set()
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        made = _made(function)
        for node in ast.walk(function):
            if isinstance(node, ast.JoinedStr):
                parts = node.values
                for before, after in zip(parts, parts[1:]):
                    if isinstance(before, ast.Constant) and \
                            str(before.value).endswith("core.hooksPath=") and \
                            isinstance(after, ast.FormattedValue) and \
                            ast.unparse(after.value) in made:
                        lines.add(node.lineno)
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) \
                    and isinstance(node.left, ast.Constant) \
                    and str(node.left.value).endswith("core.hooksPath=") \
                    and any(isinstance(n, ast.Call) and ast.unparse(n.func).endswith(_MAKERS)
                            for n in ast.walk(node.right)):
                lines.add(node.lineno)
    return lines


def scan(root: Path = ROOT) -> tuple[list[str], list[str]]:
    """The forbidden uses, and the pinned hooks paths, as ``file:line: text``."""
    forbidden, pinned = [], []
    for path in sorted((root / "src").rglob("*.py")):
        empty = _empty_hooks_lines(path)
        for line, text in _literals(path):
            where = f"{path.relative_to(root)}:{line}: {text!r}"
            if FORBIDDEN.search(text):
                forbidden.append(where)
            if PINNED.search(text):
                # A hooks path to a directory made empty on the spot is a
                # bypass, never a pin.
                (forbidden if line in empty else pinned).append(where)
    for directory in ("hooks", "deploy"):
        for path in sorted((root / directory).rglob("*")):
            if not path.is_file():
                continue
            try:
                lines = path.read_text().splitlines()
            except UnicodeDecodeError:
                continue
            for number, line in enumerate(lines, 1):
                if FORBIDDEN.search(line) and not line.lstrip().startswith("#"):
                    forbidden.append(f"{path.relative_to(root)}:{number}: {line.strip()!r}")
    return forbidden, pinned


class NoHookBypassTest(unittest.TestCase):
    def test_no_shipped_code_switches_a_hook_off(self) -> None:
        forbidden, _ = scan()
        self.assertEqual(forbidden, [])

    def test_the_two_pinned_hooks_paths_are_found(self) -> None:
        _, pinned = scan()
        self.assertEqual(len(pinned), 2, pinned)
        self.assertTrue(any(entry.startswith("src/landing_queue/gate.py:") and
                            "core.hooksPath={}" in entry for entry in pinned), pinned)
        self.assertTrue(any(entry.startswith("src/landing_queue/hold.py:") and
                            "core.hooksPath={}" in entry for entry in pinned), pinned)

    def test_the_guard_sees_each_form_of_a_bypass(self) -> None:
        # The guard itself, on a scratch copy of the layout: each form is
        # found, and prose about it is not.
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "hooks").mkdir()
            (root / "deploy").mkdir()
            (root / "src" / "a.py").write_text(
                '"""Never --no-verify."""\n'
                'X = ["git", "push", "--no-verify"]\n'
                'Y = ["git", "-c", "core.hooksPath=/dev/null", "push"]\n'
                'Z = {"REPRO_SKIP_LOCK_REFRESH": "1"}\n'
                'W = f"SKIP={name}"\n'
                'V = ["git", "-c", "core.hooksPath", "x"]\n'
                'def f():\n    """REPRO_SKIP_ in a docstring is prose."""\n'
                '# --no-verify in a comment is prose\n'
            )
            (root / "hooks" / "h").write_text("#!/bin/sh\n# --no-verify is prose\n"
                                              "git push --no-verify\n")
            forbidden, _ = scan(root)
            self.assertEqual(sorted(entry.split(":", 2)[0] + ":" + entry.split(":")[1]
                                    for entry in forbidden),
                             ["hooks/h:3", "src/a.py:2", "src/a.py:3", "src/a.py:4", "src/a.py:5",
                              "src/a.py:6"],
                             forbidden)

    def test_the_guard_sees_an_empty_hooks_directory(self) -> None:
        # A hooks path whose directory the same function makes holds no hook:
        # an empty hooks directory switches every hook off as surely as
        # /dev/null does. A pinned path made elsewhere, and a directory made
        # in another function, are not this form.
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("src", "hooks", "deploy"):
                (root / name).mkdir()
            (root / "src" / "b.py").write_text(
                'import os, tempfile\n'
                'def made_by_mkdir(work):\n'
                '    empty = work / "no-hooks"\n'
                '    empty.mkdir(parents=True)\n'
                '    return ["git", "-c", f"core.hooksPath={empty}", "push"]\n'
                'def made_by_makedirs(work):\n'
                '    os.makedirs(work)\n'
                '    return ["git", "-c", f"core.hooksPath={work}", "push"]\n'
                'def made_by_mkdtemp():\n'
                '    empty = tempfile.mkdtemp()\n'
                '    return ["git", "-c", f"core.hooksPath={empty}", "push"]\n'
                'def inline():\n'
                '    return ["git", "-c", "core.hooksPath=" + tempfile.mkdtemp(), "push"]\n'
                'def pinned(self):\n'
                '    return ["git", "-c", f"core.hooksPath={self.hooks}", "push"]\n'
                'def made_elsewhere(hooks):\n'
                '    return ["git", "-c", f"core.hooksPath={hooks}", "push"]\n'
            )
            forbidden, pinned = scan(root)
            self.assertEqual(sorted(int(entry.split(":")[1]) for entry in forbidden),
                             [5, 8, 11, 13], forbidden)
            self.assertEqual(sorted(int(entry.split(":")[1]) for entry in pinned),
                             [15, 17], pinned)


if __name__ == "__main__":
    unittest.main()
