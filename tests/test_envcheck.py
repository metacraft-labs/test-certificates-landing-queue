"""The environment checks fail with names only: a failing check never
carries a value of the environment it looked at (see envcheck.py)."""

from __future__ import annotations

import unittest

import envcheck

#: A value no check may ever show. Planted under a name each check is made
#: to fail on, beside it, or in the expected environment.
MARKER = "planted-marker-0d1e2f3a4b5c6d7e"


class EnvCheckTest(unittest.TestCase):
    def failure_of(self, check) -> str:
        """The message of the failure ``check`` raises (it must raise)."""
        with self.assertRaises(self.failureException) as caught:
            check()
        return str(caught.exception)

    def test_lacks_names_the_variable_and_never_its_value(self) -> None:
        env = {"GIT_DIR": MARKER, "HOME": MARKER, "PATH": "/bin"}
        said = self.failure_of(lambda: envcheck.assert_lacks(self, env, "GIT_DIR", "TZ"))
        self.assertIn("GIT_DIR", said)
        self.assertNotIn(MARKER, said)
        # Not the names it was not asked about either.
        self.assertNotIn("HOME", said)
        envcheck.assert_lacks(self, env, "TZ", "NIX_PATH")

    def test_has_names_what_is_missing(self) -> None:
        env = {"HOME": MARKER}
        said = self.failure_of(lambda: envcheck.assert_has(self, env, "HOME", "PATH"))
        self.assertIn("PATH", said)
        self.assertNotIn(MARKER, said)
        envcheck.assert_has(self, env, "HOME")

    def test_equal_names_missing_extra_and_different_variables_only(self) -> None:
        env = {"KEPT": MARKER, "EXTRA": MARKER, "CHANGED": MARKER}
        expected = {"KEPT": MARKER, "MISSING": MARKER, "CHANGED": MARKER + "-expected"}
        said = self.failure_of(lambda: envcheck.assert_environment_equal(self, env, expected))
        for name in ("EXTRA", "MISSING", "CHANGED"):
            self.assertIn(name, said)
        self.assertNotIn("KEPT", said)
        # Neither the value it found nor the one it expected.
        self.assertNotIn(MARKER, said)
        envcheck.assert_environment_equal(self, {"A": MARKER}, {"A": MARKER})

    def test_no_value_names_where_the_value_is(self) -> None:
        env = {"GH_TOKEN": MARKER, "PATH": "/bin"}
        said = self.failure_of(lambda: envcheck.assert_no_value(self, env, MARKER))
        self.assertIn("GH_TOKEN", said)
        self.assertNotIn(MARKER, said)
        envcheck.assert_no_value(self, env, "absent-value")

    def test_variable_names_the_variable_and_never_a_value(self) -> None:
        env = {"GIT_SSH_COMMAND": MARKER}
        said = self.failure_of(lambda: envcheck.assert_variable(
            self, env, "GIT_SSH_COMMAND", MARKER + "-expected"))
        self.assertIn("GIT_SSH_COMMAND", said)
        self.assertNotIn(MARKER, said)
        said = self.failure_of(lambda: envcheck.assert_variable(self, env, "UNSET", MARKER))
        self.assertIn("UNSET", said)
        self.assertNotIn(MARKER, said)
        envcheck.assert_variable(self, env, "GIT_SSH_COMMAND", MARKER)
        # None expects the variable unset, and says only that it is set.
        said = self.failure_of(lambda: envcheck.assert_variable(self, env, "GIT_SSH_COMMAND", None))
        self.assertIn("GIT_SSH_COMMAND", said)
        self.assertNotIn(MARKER, said)
        envcheck.assert_variable(self, env, "UNSET", None)

    def test_variable_not_names_the_variable_and_never_a_value(self) -> None:
        env = {"HOME": MARKER}
        said = self.failure_of(lambda: envcheck.assert_variable_not(self, env, "HOME", MARKER))
        self.assertIn("HOME", said)
        self.assertNotIn(MARKER, said)
        envcheck.assert_variable_not(self, env, "HOME", MARKER + "-other")
        envcheck.assert_variable_not(self, env, "UNSET", MARKER)

    def test_a_check_s_message_names_its_purpose(self) -> None:
        said = self.failure_of(
            lambda: envcheck.assert_lacks(self, {"TZ": MARKER}, "TZ", what="the step's"))
        self.assertIn("the step's", said)
        self.assertNotIn(MARKER, said)


if __name__ == "__main__":
    unittest.main()
