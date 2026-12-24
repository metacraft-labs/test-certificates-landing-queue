"""Checks over an environment dict whose failures name variables only.

Why: a test that checks an environment with ``assertIn(name, env)``,
``assertNotIn(name, env)`` or ``assertEqual(env, expected)`` prints the
whole dict when it fails, values included. Many environments a test sees
are taken from the process's own (``os.environ``, a copy of it, or what a
child process was handed), so one failing run copies every variable of the
host that ran it into the test output, its logs and anything that records
them: tokens, credential helpers, agent sockets, a dev shell's encoded
diff of its own variables. Nothing about the failure needs a value, only
which names are present, absent or different. So every check of an
environment in these tests goes through this module, which compares in
full but reports names only. The same holds for anything that reads text
which may carry a secret: an error raised while parsing it can quote the
input, so such code catches its errors and reports a fixed message.

Each check takes the running ``unittest.TestCase`` and fails through its
``fail``, so a failure is an ordinary test failure.
"""

from __future__ import annotations

import unittest
from collections.abc import Mapping


def _label(what: str) -> str:
    return f"{what} environment" if what else "the environment"


def assert_lacks(case: unittest.TestCase, env: Mapping[str, str], *names: str,
                 what: str = "") -> None:
    """Fail unless none of ``names`` is in ``env``; name those that are."""
    present = sorted(name for name in names if name in env)
    if present:
        case.fail(f"{_label(what)} has {present}, which it must not")


def assert_has(case: unittest.TestCase, env: Mapping[str, str], *names: str,
               what: str = "") -> None:
    """Fail unless every one of ``names`` is in ``env``; name those missing."""
    missing = sorted(name for name in names if name not in env)
    if missing:
        case.fail(f"{_label(what)} lacks {missing}")


def assert_environment_equal(case: unittest.TestCase, env: Mapping[str, str],
                             expected: Mapping[str, str], what: str = "") -> None:
    """Fail unless ``env`` equals ``expected`` exactly; name the variables
    missing, extra, or with another value, never a value."""
    missing = sorted(set(expected) - set(env))
    extra = sorted(set(env) - set(expected))
    different = sorted(name for name in expected if name in env and env[name] != expected[name])
    if missing or extra or different:
        case.fail(f"{_label(what)} differs from the one expected: missing {missing}, "
                  f"extra {extra}, with another value {different}")


def assert_variable(case: unittest.TestCase, env: Mapping[str, str], name: str,
                    expected: str | None, what: str = "") -> None:
    """Fail unless ``env[name]`` is ``expected`` (``None``: unset). A
    failure says whether it is set and the lengths, never a value."""
    if expected is None:
        if name in env:
            case.fail(f"{_label(what)} has {name} set, which it must not")
        return
    if name not in env:
        case.fail(f"{_label(what)} lacks {name}")
    if env[name] != expected:
        case.fail(f"{_label(what)}'s {name} has another value (length {len(env[name])}, "
                  f"expected length {len(expected)})")


def assert_variable_not(case: unittest.TestCase, env: Mapping[str, str], name: str,
                        unexpected: str, what: str = "") -> None:
    """Fail if ``env[name]`` is ``unexpected``; the failure names it only."""
    if env.get(name) == unexpected:
        case.fail(f"{_label(what)}'s {name} has the value it must not have")


def assert_no_value(case: unittest.TestCase, env: Mapping[str, str], value: str,
                    what: str = "") -> None:
    """Fail if any variable of ``env`` holds ``value``; name those that do."""
    holding = sorted(name for name, held in env.items() if held == value)
    if holding:
        case.fail(f"{_label(what)} holds the forbidden value under {holding}")
