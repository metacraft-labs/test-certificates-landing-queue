"""The queue's own refs, recognised by their exact names.

A hook passes a push whose every update is one of the queue's refs (a hold
or a lease) without judging it, so the names must match exactly: a prefix
match would pass a near miss, including a branch named like a hold. Pure
string tests; nothing to mock.
"""

from __future__ import annotations

import unittest

from landing_queue.hold import HOLD_PREFIX, Hold, instance_component
from landing_queue.lease import lease_ref
from landing_queue.refnames import is_hold_ref, is_lease_ref, is_queue_ref


class QueueRefTest(unittest.TestCase):
    def test_holds_the_keeper_writes_are_hold_refs(self) -> None:
        for name in ("gate-1", "nixos-ci-bare-004", "a.b_c-d", "x"):
            ref = Hold(instance_component(name), 1766000000, 1766000180).ref
            self.assertTrue(is_hold_ref(ref), ref)
            self.assertTrue(is_queue_ref(ref), ref)

    def test_near_misses_are_not_hold_refs(self) -> None:
        for ref in (
            "refs/landing/hold/x",                 # no stamp
            "refs/landing/hold/a/1-",              # half a stamp
            "refs/landing/hold/a/-2",
            "refs/landing/hold/a/1-2x",
            "refs/landing/hold//1-2",              # no instance
            "refs/landing/holdx/a/1-2",            # another namespace
            "refs/landing/hold/a/1-2/extra",       # deeper
            "refs/landing/hold/a/b/1-2",           # an instance with a slash
            "refs/landing/hold/a b/1-2",
            "refs/heads/landing/hold/a/1-2",       # a branch named like a hold
            "refs/tags/refs/landing/hold/a/1-2",
            " refs/landing/hold/a/1-2",
            "refs/landing/hold/a/1-2\n",
            HOLD_PREFIX,
        ):
            self.assertFalse(is_hold_ref(ref), repr(ref))

    def test_lease_refs(self) -> None:
        for repo in ("reprobuild", "agent-harbor", "a.b_c"):
            self.assertTrue(is_lease_ref(lease_ref(repo)), repo)
            self.assertTrue(is_queue_ref(lease_ref(repo)), repo)
        for ref in (
            "refs/landing/lease",
            "refs/landing/r/lease/x",
            "refs/landing/r/s/lease",
            "refs/landing/r/leases",
            "refs/landing/-r/lease",
            "refs/landing/.r/lease",
            "refs/landing/r.lock/lease",
            "refs/landing/hold/lease",
            "refs/heads/landing/r/lease",
            "refs/landing/r/records",
            "refs/heads/main",
        ):
            self.assertFalse(is_lease_ref(ref), ref)
            self.assertFalse(is_queue_ref(ref), ref)


if __name__ == "__main__":
    unittest.main()
