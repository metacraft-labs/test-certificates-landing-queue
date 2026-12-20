"""The VM test's runner (tests/vm/run.sh) requires a CASE-PASSED line for
each case the VM test (tests/vm/gate-user.nix) defines: the two lists must
stay the same, or a case could be added that no run requires to pass.
Reads the two files; runs nothing."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

VM = Path(__file__).resolve().parent / "vm"


class VmCaseListTest(unittest.TestCase):
    def test_the_runner_requires_every_case_the_test_defines(self) -> None:
        defined = re.findall(r'with case\("(\w+)", ', (VM / "gate-user.nix").read_text())
        expected = re.search(r"^EXPECTED=\(([^)]*)\)$", (VM / "run.sh").read_text(), re.M)
        self.assertIsNotNone(expected)
        self.assertEqual(expected.group(1).split(), defined)
        self.assertGreater(len(defined), 0)


if __name__ == "__main__":
    unittest.main()
