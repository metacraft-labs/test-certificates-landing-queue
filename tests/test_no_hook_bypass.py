"""A static guard: the shipped code never switches a hook off.


The landing policy's "no write skips a hook" forbids ``--no-verify``,
``core.hooksPath=/dev/null`` (or any hooks path that is not the
repository's own hooks) and ``REPRO_SKIP_*`` / ``SKIP=`` variables on a
real repository. Tests on scratch repositories may use them, so ``tests/``
is not scanned. The guard reads the code, not the prose: string literals
in the Python source (docstrings and comments, which explain the rule,
are left out) and every line of the shell hooks. Its positive control is
that it finds the two hooks paths the code pins on purpose: the gate's
landing push (the managed hooks, captured before the check) and the hold
keeper's (its copy of them). Pure file reading; nothing to mock.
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


def scan(root: Path = ROOT) -> tuple[list[str], list[str]]:
    """The forbidden uses, and the pinned hooks paths, as ``file:line: text``."""
    forbidden, pinned = [], []
    for path in sorted((root / "src").rglob("*.py")):
        for line, text in _literals(path):
            where = f"{path.relative_to(root)}:{line}: {text!r}"
            if FORBIDDEN.search(text):
                forbidden.append(where)
            if PINNED.search(text):
                pinned.append(where)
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


if __name__ == "__main__":
    unittest.main()
