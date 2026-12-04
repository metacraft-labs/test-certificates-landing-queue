"""The queue lease: one instance lands a repository at a time.

Uses a real record store (a git repository) and real threads; nothing is
mocked. Time is passed in explicitly, so staleness is tested without
sleeping.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import unittest

from gitfixture import Scratch, pin_git_environment

from landing_queue.lease import Lease, LeaseHeld, LeaseLost, acquire, read, release, renew
from landing_queue.store import RecordStore

TTL = 300


class LeaseTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.store = RecordStore(self.scratch.clone("records", self.scratch.root / "records"), branch="main")

    def acquire(self, instance: str, now: int, host: str = "gate-1", pid: int = 1) -> Lease:
        return acquire(self.store, "proj", instance, host=host, pid=pid, now=now, ttl=TTL)

    def test_an_empty_store_grants_the_lease(self) -> None:
        lease = self.acquire("gate-1", now=1000)
        self.assertEqual((lease.holder, lease.generation, lease.expires_at), ("gate-1", 1, 1300))
        self.assertFalse(lease.reclaimed)
        self.assertEqual(read(self.store, "proj").holder, "gate-1")

    def test_a_fresh_lease_is_not_taken_over(self) -> None:
        self.acquire("gate-1", now=1000)
        with self.assertRaises(LeaseHeld) as caught:
            self.acquire("standby", now=1200, host="gate-2")
        self.assertEqual(caught.exception.lease.holder, "gate-1")

    def test_a_stale_lease_is_taken_over_and_counted(self) -> None:
        self.acquire("gate-1", now=1000)
        lease = self.acquire("standby", now=1301, host="gate-2")
        self.assertEqual((lease.holder, lease.generation), ("standby", 2))
        self.assertTrue(lease.reclaimed)

    def test_the_old_holder_learns_it_lost_the_lease(self) -> None:
        mine = self.acquire("gate-1", now=1000)
        self.acquire("standby", now=1301, host="gate-2")
        with self.assertRaises(LeaseLost):
            renew(self.store, "proj", mine, now=1310, ttl=TTL)

    def test_renewing_extends_the_lease(self) -> None:
        mine = self.acquire("gate-1", now=1000)
        mine = renew(self.store, "proj", mine, now=1250, ttl=TTL)
        self.assertEqual(mine.expires_at, 1550)
        with self.assertRaises(LeaseHeld):
            self.acquire("standby", now=1400, host="gate-2")

    def test_a_holder_reacquiring_its_own_lease_keeps_it(self) -> None:
        self.acquire("gate-1", now=1000)
        again = self.acquire("gate-1", now=1100)
        self.assertEqual((again.generation, again.reclaimed), (1, False))

    def test_release_frees_it_at_once(self) -> None:
        mine = self.acquire("gate-1", now=1000)
        release(self.store, "proj", mine)
        lease = self.acquire("standby", now=1001, host="gate-2")
        self.assertEqual((lease.holder, lease.reclaimed), ("standby", False))

    def test_releasing_a_lost_lease_changes_nothing(self) -> None:
        mine = self.acquire("gate-1", now=1000)
        theirs = self.acquire("standby", now=1301, host="gate-2")
        release(self.store, "proj", mine)
        self.assertEqual(read(self.store, "proj"), theirs)

    def test_a_dead_holder_on_the_same_host_is_reclaimed_at_once(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        self.acquire("gate-1", now=1000, host="this-host", pid=child.pid)
        lease = acquire(self.store, "proj", "gate-1b", host="this-host", pid=os.getpid(),
                        now=1010, ttl=TTL, local_host="this-host")
        self.assertEqual((lease.holder, lease.reclaimed), ("gate-1b", True))

    def test_a_live_holder_on_the_same_host_is_not(self) -> None:
        self.acquire("gate-1", now=1000, host="this-host", pid=os.getpid())
        with self.assertRaises(LeaseHeld):
            acquire(self.store, "proj", "gate-1b", host="this-host", pid=os.getpid() + 0,
                    now=1010, ttl=TTL, local_host="this-host")

    def test_two_instances_racing_for_an_empty_lease_get_one_holder(self) -> None:
        stores = [
            RecordStore(self.scratch.clone("records", self.scratch.root / f"r{i}"), branch="main")
            for i in range(4)
        ]
        won, lost = [], []

        def contend(index: int, store: RecordStore) -> None:
            try:
                won.append(acquire(store, "proj", f"inst-{index}", host=f"h{index}", pid=1, now=1000, ttl=TTL))
            except LeaseHeld:
                lost.append(index)

        threads = [threading.Thread(target=contend, args=(i, s)) for i, s in enumerate(stores)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual((len(won), len(lost)), (1, 3))
        self.assertEqual(read(self.store, "proj").holder, won[0].holder)

    def test_no_lease_reads_as_none(self) -> None:
        self.assertIsNone(read(self.store, "proj"))


class PrivateRefCleanupTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.checkout = self.scratch.clone("records", self.scratch.root / "records")
        self.store = RecordStore(self.checkout, branch="main")

    def test_refs_of_dead_processes_are_pruned_and_live_ones_kept(self) -> None:
        from gitfixture import git

        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        head = git(self.checkout, "rev-parse", "HEAD")
        dead = f"refs/landing-queue/store/{child.pid}-deadbeef"
        live = f"refs/landing-queue/store/{os.getpid()}-cafe"
        odd = "refs/landing-queue/store/not-a-pid"
        for ref in (dead, live, odd):
            git(self.checkout, "update-ref", ref, head)
        self.assertEqual(self.store.prune_private_refs(), 2)
        left = git(self.checkout, "for-each-ref", "--format=%(refname)", "refs/landing-queue/store/")
        self.assertEqual(left, live)


if __name__ == "__main__":
    unittest.main()
