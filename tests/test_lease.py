"""The queue lease: one process lands a repository at a time.

Uses a real record store (git repositories), real child processes for the
"gone" proof, and real threads; nothing is mocked. Time is passed in
explicitly, so expiry is tested without sleeping.
"""

from __future__ import annotations

import subprocess
import sys
import threading
import unittest
from dataclasses import replace

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.lease import (
    LeaseError, LeaseHeld, LeaseLost, acquire, check_cadence, lease_ref, read, release, renew,
)
from landing_queue.processes import ProcessIdentity, local_identity
from landing_queue.store import RecordStore

TTL = 300


def gone_identity() -> ProcessIdentity:
    """The identity of a local process that has exited and been reaped."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.2)"])
    identity = local_identity(child.pid)
    child.wait()
    return identity


def elsewhere(pid: int = 4242) -> ProcessIdentity:
    """A process on another machine: nothing here can prove it gone."""
    return ProcessIdentity(host="gate-2", machine="ab12.cd34", pidns="1", pid=pid, start=7)


class LeaseTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.checkout = self.scratch.clone("records", self.scratch.root / "records")
        self.store = RecordStore(self.checkout, branch="main")
        self.me = local_identity()

    def take(self, holder: str, identity: ProcessIdentity, now: int):
        return acquire(self.store, "proj", holder, identity, now=now, ttl=TTL)

    def test_an_empty_store_grants_the_lease(self) -> None:
        lease = self.take("gate", self.me, now=1000)
        self.assertEqual((lease.holder, lease.generation, lease.expires_at, lease.reclaimed), ("gate", 1, 1300, None))
        self.assertEqual(read(self.store, "proj", TTL), lease)

    def test_renewals_never_touch_the_store_branch(self) -> None:
        before = git(self.checkout, "ls-remote", "origin", "refs/heads/main")
        lease = self.take("gate", self.me, now=1000)
        for now in range(1100, 2000, 100):
            lease = renew(self.store, "proj", lease, now=now, ttl=TTL)
        self.assertEqual(git(self.checkout, "ls-remote", "origin", "refs/heads/main"), before)
        self.assertNotEqual(git(self.checkout, "ls-remote", "origin", lease_ref("proj")), "")

    def test_a_fresh_lease_is_not_taken_over(self) -> None:
        self.take("gate", elsewhere(), now=1000)
        with self.assertRaises(LeaseHeld):
            self.take("standby", self.me, now=1200)

    def test_an_expired_lease_is_taken_over_and_says_so(self) -> None:
        self.take("gate", elsewhere(), now=1000)
        lease = self.take("standby", self.me, now=1301)
        self.assertEqual((lease.holder, lease.generation, lease.reclaimed), ("standby", 2, "expired"))

    def test_a_gone_holder_here_is_reclaimed_at_once(self) -> None:
        self.take("gate", gone_identity(), now=1000)
        lease = self.take("gate-new", self.me, now=1010)
        self.assertEqual((lease.holder, lease.reclaimed), ("gate-new", "gone"))

    def test_a_live_holder_here_is_not_reclaimed(self) -> None:
        self.take("gate", self.me, now=1000)
        with self.assertRaises(LeaseHeld):
            self.take("gate-new", replace(self.me, pid=self.me.pid + 1), now=1010)

    def test_a_holder_elsewhere_is_never_judged_gone(self) -> None:
        self.take("gate", elsewhere(pid=999_999), now=1000)
        with self.assertRaises(LeaseHeld):
            self.take("gate-new", self.me, now=1010)

    def test_a_second_live_process_under_the_same_name_is_refused(self) -> None:
        sibling = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(sibling.wait)
        self.addCleanup(sibling.kill)
        self.take("gate", local_identity(sibling.pid), now=1000)
        with self.assertRaises(LeaseHeld):
            self.take("gate", self.me, now=1010)

    def test_a_restart_under_the_same_name_takes_a_new_generation(self) -> None:
        old = self.take("gate", gone_identity(), now=1000)
        new = self.take("gate", self.me, now=1010)
        self.assertEqual((new.generation, new.reclaimed), (old.generation + 1, "gone"))

    def test_the_old_holder_learns_it_lost_the_lease(self) -> None:
        mine = self.take("gate", elsewhere(), now=1000)
        self.take("standby", self.me, now=1301)
        with self.assertRaises(LeaseLost):
            renew(self.store, "proj", mine, now=1310, ttl=TTL)

    def test_a_duplicate_under_the_same_name_cannot_renew(self) -> None:
        mine = self.take("gate", self.me, now=1000)
        impostor = replace(mine, identity=elsewhere())
        with self.assertRaises(LeaseLost):
            renew(self.store, "proj", impostor, now=1010, ttl=TTL)

    def test_renewing_extends_the_lease(self) -> None:
        mine = self.take("gate", self.me, now=1000)
        mine = renew(self.store, "proj", mine, now=1250, ttl=TTL)
        self.assertEqual(mine.expires_at, 1550)

    def test_release_frees_it_and_renew_after_release_is_lost(self) -> None:
        mine = self.take("gate", elsewhere(), now=1000)
        release(self.store, "proj", mine, TTL)
        with self.assertRaises(LeaseLost):
            renew(self.store, "proj", mine, now=1001, ttl=TTL)
        lease = self.take("standby", self.me, now=1002)
        self.assertEqual((lease.reclaimed, lease.generation), (None, 2))

    def test_releasing_a_lost_lease_changes_nothing(self) -> None:
        mine = self.take("gate", elsewhere(), now=1000)
        theirs = self.take("standby", self.me, now=1301)
        release(self.store, "proj", mine, TTL)
        self.assertEqual(read(self.store, "proj", TTL), theirs)

    def test_agent_harbors_lease_holds_the_new_queue_off_while_fresh(self) -> None:
        self.write_foreign(1000)
        with self.assertRaises(LeaseHeld) as caught:
            self.take("new-queue", self.me, now=1100)
        self.assertIn("bare-004", str(caught.exception))
        lease = self.take("new-queue", self.me, now=1901)
        self.assertEqual(lease.reclaimed, "expired")

    def test_agent_harbors_lease_is_judged_by_its_own_window_not_our_ttl(self) -> None:
        self.write_foreign(1000)
        with self.assertRaises(LeaseHeld):
            acquire(self.store, "proj", "new-queue", self.me, now=1240, ttl=180)

    def test_agent_harbors_queue_would_see_our_lease_as_live(self) -> None:
        import re
        self.take("gate:1", self.me, now=1000)
        message = git(self.checkout, "log", "-1", "--format=%B", git(self.checkout, "ls-remote", "origin", lease_ref("proj")).split()[0])
        holders = re.findall(r"^holder=(.*)$", message, re.MULTILINE)
        beats = re.findall(r"^heartbeat=(\d+)$", message, re.MULTILINE)
        self.assertEqual(len(holders), 1)
        self.assertNotIn(":", holders[0])
        self.assertEqual(beats, ["1000"])

    def test_a_released_lease_shows_agent_harbor_no_heartbeat(self) -> None:
        mine = self.take("gate", self.me, now=1000)
        release(self.store, "proj", mine, TTL)
        message = git(self.checkout, "log", "-1", "--format=%B", git(self.checkout, "ls-remote", "origin", lease_ref("proj")).split()[0])
        self.assertIn("heartbeat=0", message)

    def test_an_unreadable_lease_is_an_error_not_a_takeover(self) -> None:
        self.write_foreign(None)
        with self.assertRaises(LeaseError):
            self.take("new-queue", self.me, now=5000)

    def test_bad_names_are_refused_before_writing(self) -> None:
        for holder in ("", "a\rb", 'q"x', "x" * 200):
            with self.subTest(holder=holder):
                with self.assertRaises(LeaseError):
                    self.take(holder, self.me, now=1000)
        with self.assertRaises(LeaseError):
            self.take("gate", replace(self.me, pid=2**40), now=1000)

    def test_racing_for_an_empty_lease_gives_one_holder(self) -> None:
        stores = [
            RecordStore(self.scratch.clone("records", self.scratch.root / f"r{i}"), branch="main")
            for i in range(4)
        ]
        won, lost = [], []

        def contend(index: int, store: RecordStore) -> None:
            try:
                won.append(acquire(store, "proj", f"inst-{index}", elsewhere(pid=100 + index), now=1000, ttl=TTL))
            except LeaseHeld:
                lost.append(index)

        threads = [threading.Thread(target=contend, args=(i, s)) for i, s in enumerate(stores)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual((len(won), len(lost)), (1, 3))
        self.assertEqual(read(self.store, "proj", TTL).holder, won[0].holder)

    def test_cadence(self) -> None:
        check_cadence(180, 60)
        check_cadence(120, 60)
        for ttl, every in ((100, 60), (0, 1), (60, 0), (1800, 700)):
            with self.subTest(ttl=ttl, every=every):
                with self.assertRaises(LeaseError):
                    check_cadence(ttl, every)

    def test_no_lease_reads_as_none(self) -> None:
        self.assertIsNone(read(self.store, "proj", TTL))

    def write_foreign(self, heartbeat: int | None) -> None:
        """A lease commit in agent-harbor's form: holder and heartbeat lines in the message."""
        message = (
            "landing queue lease\n\n"
            + ("holder=bare-004:31337\n" f"heartbeat={heartbeat}\n" if heartbeat is not None else "")
            + "started=900\ndepth=0\n"
        )
        tree = git(self.checkout, "mktree", "--missing")
        commit = git(self.checkout, "commit-tree", tree, "-m", message)
        git(self.checkout, "push", "--quiet", "origin", f"{commit}:{lease_ref('proj')}")


class PrivateRefCleanupTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.checkout = self.scratch.clone("records", self.scratch.root / "records")
        self.store = RecordStore(self.checkout, branch="main")

    def test_only_leftover_private_refs_are_pruned(self) -> None:
        import time

        head = git(self.checkout, "rev-parse", "HEAD")
        me, dead = local_identity(), gone_identity()
        now = int(time.time())
        base = "refs/landing-queue/store/"
        refs = {
            "dead": f"{base}{dead.machine}-{dead.pidns}-{dead.pid}-{dead.start}-{now}-aa",
            "live": f"{base}{me.machine}-{me.pidns}-{me.pid}-{me.start}-{now}-bb",
            "other-ns": f"{base}{me.machine}-1-2-3-{now}-cc",
            "other-ns-old": f"{base}{me.machine}-1-2-3-{now - 2 * 86400}-dd",
            "foreign": f"{base}not-ours",
        }
        for ref in refs.values():
            git(self.checkout, "update-ref", ref, head)
        self.assertEqual(self.store.prune_private_refs(), 2)
        left = set(git(self.checkout, "for-each-ref", "--format=%(refname)", base).split())
        self.assertEqual(left, {refs["live"], refs["other-ns"], refs["foreign"]})

if __name__ == "__main__":
    unittest.main()
