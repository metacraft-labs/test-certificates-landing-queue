"""The docs lane (§3.6, T11), through the real run loop.

The same fixture as the certificate fast path's (``test_fastpath``): real
repositories, a real record store, real gate steps and real OpenSSH
ed25519 signatures, with the stand-in verifier (``fastpath_verifier.py``,
whose header says why it is a stand-in) also judging docs certificates
scoped to ``docs``. Everything the queue does around it (choosing the
candidates, merging, finding the scoped records, the landing step, the
audit) is the queue's own code.
"""

from __future__ import annotations

from datetime import datetime, timezone

from gitfixture import git

from landing_queue.certificates import scoped_tree
from landing_queue.keystore import find
from landing_queue.registry import entry, register
from test_fastpath import FastPathFixture

LANE = """\
    [derived]
    inputs = ["src/"]
    [docs_lane]
    paths = ["docs/"]
    scope = ["docs"]
"""


class DocsFixture(FastPathFixture):
    derived = LANE
    scope = "docs"

    def setUp(self) -> None:
        super().setUp()
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "docs").mkdir(exist_ok=True)
        (self.seed / "docs" / "guide.md").write_text("guide\n")
        git(self.seed, "add", "docs")
        git(self.seed, "commit", "--quiet", "-m", "docs")
        git(self.seed, "push", "--quiet", "origin", "main")

    def queue_lands_a_batch(self, queue) -> None:
        """The docs lane lands only on a tip the queue pushed: land one."""
        self.branch("b0", {"b0.txt": "b0"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["b0"])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")

    def docs_branch(self, name: str, files: dict[str, str], *, key_id: str = "session-d",
                    certify: bool = True, start: str = "main", **cert) -> str:
        """A registered branch from ``start`` changing ``files``, with a docs
        certificate on its scoped tree signed by ``key_id``."""
        git(self.seed, "switch", "--quiet", "-C", name, start)
        for path, text in files.items():
            (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
            (self.seed / path).write_text(text + "\n")
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        snapshot = git(self.seed, "rev-parse", name)
        tree = git(self.seed, "rev-parse", f"{name}^{{tree}}")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", name, session=f"host:{name}", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc),
                 key_id=key_id, public_key=self.key(key_id)[0])
        if certify:
            scoped = scoped_tree(self.seed, tree, ("docs",))
            cert.setdefault("target", "docs")
            self.attach(scoped, self.certificate(
                scoped, key_id, scope='paths = ["docs"]\n', **cert))
        return snapshot


class DocsLandingTest(DocsFixture):
    def test_a_certified_docs_only_candidate_lands_with_no_check(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        steps = self.steps_run()
        d = self.docs_branch("d", {"docs/guide.md": "a better guide"})
        report = queue.round()
        self.assertEqual(report.landed, [("d", d)])
        self.assertEqual(self.steps_run(), steps, "the docs lane ran the check")
        main = self.origin_main()
        self.assertEqual(git(self.origin, "rev-parse", f"{main}^2"), d)
        item = entry(self.store, "proj", "d")
        self.assertEqual((item.last_landed_path, item.last_landed_key_class), ("docs", "session"))
        self.assertTrue(any("docs lane" in " ".join(n) for n in self.deliveries()))
        metrics = (self.root / "metrics" / "landing.prom").read_text()
        self.assertIn("landing_docs_lane_landings_total{", metrics)
        self.assertEqual(queue.state.queue_tip, main)
        self.assertEqual(queue.state.fast_unconfirmed["merge"], main)

    def test_it_lands_beside_a_batch_in_the_same_round(self) -> None:
        # The docs candidate lands first, and the batch is gated on top.
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "a better guide"})
        b = self.branch("b", {"b.txt": "b"})
        report = queue.round()
        self.assertEqual(report.landed, [("d", d), ("b", b)])
        self.assertEqual(entry(self.store, "proj", "d").last_landed_path, "docs")
        self.assertIsNone(entry(self.store, "proj", "b").last_landed_path)
        main = self.origin_main()
        self.assertEqual(git(self.origin, "rev-parse", f"{main}^2"), b)
        self.assertEqual(git(self.origin, "rev-parse", f"{main}^1^2"), d)
        self.assertIsNone(queue.state.fast_unconfirmed, "the batch's gate confirmed the tip")


class NotOnTheDocsLaneTest(DocsFixture):
    """Negative controls: each leaves the candidate for a batch, which runs
    the check and lands it (T11)."""

    def assert_batched(self, queue, snapshot: str, name: str = "d") -> None:
        steps = self.steps_run()
        report = queue.round()
        self.assertEqual(report.landed, [(name, snapshot)])
        self.assertEqual(self.steps_run(), steps + 1, "it was not batched")
        self.assertIsNone(entry(self.store, "proj", name).last_landed_path)

    def started(self):
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        return queue

    def test_a_candidate_that_also_changes_a_path_outside_docs(self) -> None:
        queue = self.started()
        d = self.docs_branch("d", {"docs/guide.md": "g", "src.txt": "code"})
        self.assert_batched(queue, d)
        self.assertTrue(any("outside the docs paths" in line for line in self.logged))

    def test_a_candidate_whose_own_code_change_the_tip_already_has(self) -> None:
        # The merge would change only docs, but the candidate itself changes
        # code too: rule 1 of the lane is about the candidate's own changes.
        queue = self.started()
        start = git(self.seed, "rev-parse", "main")
        c = self.branch("c", {"src.txt": "code"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["c"])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        d = self.docs_branch("d", {"docs/guide.md": "g", "src.txt": "code"}, start=start)
        queue.round()
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)
        self.assertTrue(any("it changes src.txt, outside the docs paths" in line
                            for line in self.logged), self.logged)
        del c

    def test_a_candidate_whose_docs_landing_failed_before(self) -> None:
        queue = self.started()
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        queue.state.docs_refused = [("d", d)]
        self.assert_batched(queue, d)
        self.assertTrue(any("its docs-lane landing failed before" in line
                            for line in self.logged), self.logged)

    def test_a_tip_the_queue_did_not_push(self) -> None:
        queue = self.started()
        self.scratch.commit_on_origin("proj", "direct.txt", "a direct push\n")
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assert_batched(queue, d)
        self.assertTrue(any("not one the queue pushed" in line for line in self.logged))

    def test_before_the_queue_has_pushed_anything(self) -> None:
        queue = self.queue()
        queue.start()
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assert_batched(queue, d)

    def test_docs_content_that_changed_in_the_merge(self) -> None:
        # e changed the same docs after d's base: the merge's docs content
        # is not what d's owner certified.
        queue = self.started()
        start = git(self.seed, "rev-parse", "main")
        e = self.branch("e", {"docs/other.md": "other"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["e"])
        d = self.docs_branch("d", {"docs/guide.md": "g"}, start=start)
        self.assert_batched(queue, d)
        del e

    def test_a_certificate_for_another_target_and_none(self) -> None:
        queue = self.started()
        d = self.docs_branch("d", {"docs/guide.md": "g"}, target="pre-commit")
        self.assert_batched(queue, d)
        x = self.docs_branch("x", {"docs/x.md": "x"}, certify=False)
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.assert_batched(queue, x, "x")

    def test_a_candidate_that_does_not_merge_cleanly(self) -> None:
        queue = self.started()
        start = git(self.seed, "rev-parse", "main")
        e = self.branch("e", {"docs/guide.md": "theirs"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["e"])
        d = self.docs_branch("d", {"docs/guide.md": "ours"}, start=start)
        steps = self.steps_run()
        report = queue.round()
        self.assertEqual(report.landed, [])
        self.assertEqual(self.steps_run(), steps, "left out of the batch, never gated")
        self.assertTrue(any("does not merge cleanly" in line for line in self.logged),
                        self.logged)
        del e, d

    def test_a_certificate_for_another_scope(self) -> None:
        queue = self.started()
        d = self.docs_branch("d", {"docs/guide.md": "g"}, certify=False)
        tree = git(self.seed, "rev-parse", f"{d}^{{tree}}")
        wide = scoped_tree(self.seed, tree, ("docs", "b0.txt"))
        self.attach(wide, self.certificate(wide, "session-d", target="docs",
                                           scope='paths = ["b0.txt", "docs"]\n'))
        self.assert_batched(queue, d)


class ProtectedDocsPathTest(DocsFixture):
    """A docs path the plug-in runs (an in-repository verifier) is the
    plug-in's: a candidate changing it goes to a batch."""

    def setUp(self) -> None:
        super().setUp()
        import json
        from test_fastpath import HERE
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "docs" / "verify.py").write_text(
            (HERE / "fastpath_verifier.py").read_text())
        text = (self.seed / ".landing-queue.toml").read_text()
        text = text.replace(json.dumps(str(HERE / "fastpath_verifier.py")), '"docs/verify.py"')
        (self.seed / ".landing-queue.toml").write_text(text)
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "an in-repository verifier")
        git(self.seed, "push", "--quiet", "origin", "main")

    def test_a_candidate_changing_a_docs_file_the_plug_in_runs(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        text = (self.seed / "docs" / "verify.py").read_text() + "# changed\n"
        d = self.docs_branch("d", {"docs/verify.py": text})
        steps = self.steps_run()
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(self.steps_run(), steps + 1)
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)
        self.assertTrue(any("docs/verify.py" in line and "plug-in" in line
                            for line in self.logged), self.logged)

    def test_another_docs_change_still_lands_on_the_lane(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(entry(self.store, "proj", "d").last_landed_path, "docs")


class UndeclaredInputsTest(DocsFixture):
    derived = LANE.replace('    inputs = ["src/"]\n', "")

    def test_the_lane_is_off_without_declared_derived_inputs(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        steps = self.steps_run()
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(self.steps_run(), steps + 1)
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)


class DocsAuditTest(DocsFixture):
    def test_a_red_docs_landing_is_audited_and_bounces_no_one(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/BAD": "x"})
        self.assertEqual(queue.round().landed, [("d", d)])
        # An innocent candidate is red on the docs landing: not bounced,
        # and the tip check revokes the docs key.
        merge = self.origin_main()
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("c", {"c.txt": "c"})
        self.assertEqual(queue.round().bounced, [])
        # A docs certificate claims only the docs check set: its keys are
        # held for the operator, never revoked on the whole check alone.
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")
        self.assertEqual([item["merge"] for item in queue.state.fast_held], [merge])
        self.assertTrue(any("ALERT" in line and "held, not revoked" in line
                            for line in self.logged), self.logged)

    def test_a_docs_landing_red_in_its_idle_audit_holds_its_keys(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/BAD": "x"})
        self.assertEqual(queue.round().landed, [("d", d)])
        merge = self.origin_main()
        queue.round()  # idle: the audit is red
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")
        self.assertEqual([item["merge"] for item in queue.state.fast_held], [merge])
        self.assertEqual(queue.state.fast_pending, [])
        self.assertFalse(any("failed its check; revoked" in line for line in self.logged),
                         "a held docs landing was also announced as revoking")
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        nxt = self.fast_branch("f", key_id="session-d", enrol=None)
        queue.round()
        self.assertIsNone(entry(self.store, "proj", "f").last_landed_path,
                          "a held docs key took the fast path")
        del nxt

    def test_a_docs_landing_is_audited_in_an_idle_round(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        steps = self.steps_run()
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(len(queue.state.fast_pending), 1)
        # A batch confirms the tip while d's audit still waits (the queue
        # is busy); d's key is held, so its next docs change goes to a
        # batch.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("b", {"b.txt": "b"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["b"])
        self.assertIsNone(queue.state.fast_unconfirmed)
        self.assertEqual(len(queue.state.fast_pending), 1)
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        held = self.docs_branch("h", {"docs/h.md": "h"})
        self.assertEqual(queue.round().landed, [("h", held)])
        self.assertIsNone(entry(self.store, "proj", "h").last_landed_path)
        self.assertTrue(any("its key is held" in line for line in self.logged), self.logged)
        queue.round()  # idle: the audit passes
        self.assertEqual(queue.state.fast_pending, [])
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")
        del steps


class DocsSettleTest(DocsFixture):
    def test_a_docs_landing_a_crash_left_in_flight_is_settled_as_one(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assertEqual(queue.round().landed, [("d", d)])
        merge = self.origin_main()
        base = git(self.origin, "rev-parse", f"{merge}^1")
        # As if the queue died after the push, before its books were kept.
        queue.state.fast_unconfirmed = None
        queue.state.fast_pending.clear()
        queue.state.in_flight.append({
            "tip": merge, "base": base, "fast_branch": "d", "fast_snapshot": d,
            "fast_key_class": "session", "fast_key_ids": "session-d", "fast_sampled": "0",
            "fast_lane": "docs"})
        queue.state.queue_tip = None
        queue._save()
        # Its record unwritten: the entry as before the landing.
        from dataclasses import replace
        from landing_queue.registry import _update
        _update(self.store, "proj", "d",
                lambda old: replace(old, last_landed=None, last_landed_at=None,
                                    last_landed_path=None, last_landed_key_class=None),
                "test: as if the landing was not recorded")
        restarted = self.queue()
        restarted.start()
        restarted.round()
        self.assertEqual(restarted.state.in_flight, [])
        self.assertEqual(restarted.state.queue_tip, merge)
        self.assertEqual(restarted.state.fast_unconfirmed["merge"], merge)
        self.assertEqual(entry(self.store, "proj", "d").last_landed_path, "docs")



class MergeLandsMoreTest(DocsFixture):
    """What lands is the merge: a rename on the tip can carry a docs edit
    into the code (the separate review's M1)."""

    def test_a_docs_edit_a_rename_carries_into_the_code_is_not_on_the_lane(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "docs" / "example.py").write_text("l1\nl2\nl3\nl4\nl5\n")
        git(self.seed, "add", "docs")
        git(self.seed, "commit", "--quiet", "-m", "example")
        git(self.seed, "push", "--quiet", "origin", "main")
        queue = self.queue()
        queue.start()
        start = git(self.seed, "rev-parse", "main")
        git(self.seed, "switch", "--quiet", "-C", "r", "main")
        (self.seed / "src").mkdir(exist_ok=True)
        git(self.seed, "mv", "docs/example.py", "src/example.py")
        git(self.seed, "commit", "--quiet", "-m", "r")
        git(self.seed, "push", "--quiet", "--force", "origin", "r")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "r", session="host:r", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        self.assertEqual([b for b, _ in queue.round().landed], ["r"])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        d = self.docs_branch("d", {"docs/example.py": "l1\nl2\nEDIT\nl4\nl5"},
                             certify=False, start=start)
        # A docs certificate for the docs as the merge leaves them: the
        # tip's, since the edit lands in the code.
        scoped = scoped_tree(self.seed, git(self.seed, "rev-parse", "main^{tree}"), ("docs",))
        self.attach(scoped, self.certificate(scoped, "session-d", target="docs",
                                             scope='paths = ["docs"]\n'))
        steps = self.steps_run()
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(self.steps_run(), steps + 1, "it went to a batch")
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)
        self.assertTrue(any("its merge onto the landing tip changes src/example.py" in line
                            for line in self.logged), self.logged)


class NarrowScopeTest(DocsFixture):
    """A docs path outside the certificates' scope is covered by no
    certificate: a change there would land on whoever certified the docs
    as they were (the separate review's M2)."""

    derived = LANE.replace('scope = ["docs"]', 'scope = ["docs/guide.md"]')
    scope = "docs/guide.md"

    def test_a_change_outside_the_scope_is_not_on_the_lane(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        scoped = scoped_tree(self.seed, git(self.seed, "rev-parse", "main^{tree}"),
                             ("docs/guide.md",))
        from landing_queue.keystore import enrol
        enrol(self.keys_path(), "alice", self.key("alice")[0], "a", "host:a",
              datetime.now(timezone.utc))
        self.attach(scoped, self.certificate(scoped, "alice", target="docs",
                                             scope='paths = ["docs/guide.md"]\n'))
        e = self.docs_branch("e", {"docs/other.md": "x"}, key_id="session-e", certify=False)
        self.assertEqual(queue.round().landed, [("e", e)])
        self.assertIsNone(entry(self.store, "proj", "e").last_landed_path)
        self.assertTrue(any("outside the docs certificates' scope" in line
                            for line in self.logged), self.logged)

    def test_a_change_within_the_scope_still_lands(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "better"}, certify=False)
        tree = git(self.seed, "rev-parse", f"{d}^{{tree}}")
        scoped = scoped_tree(self.seed, tree, ("docs/guide.md",))
        self.attach(scoped, self.certificate(scoped, "session-d", target="docs",
                                             scope='paths = ["docs/guide.md"]\n'))
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(entry(self.store, "proj", "d").last_landed_path, "docs")


class UnconfirmedTipTest(DocsFixture):
    """A docs certificate vouches only for the docs: the lane lands only on
    a tip known green (the separate review's M3)."""

    gate_extra = "audit_rate = 0"

    def test_not_on_a_tip_known_red_and_the_docs_key_is_never_blamed(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        f = self.fast_branch("f", {"BAD": "x"})
        self.assertEqual(queue.round().landed, [("f", f)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("c", {"c.txt": "c"})
        queue.round()  # the tip is found red
        self.assertIsNotNone(queue.state.fast_bad_tip)
        d = self.docs_branch("d", {"docs/guide.md": "fine"})
        queue.round()
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")
        self.assertTrue(any("holds a landing no gate has passed" in line
                            for line in self.logged), self.logged)
        del d

    def test_not_right_after_a_fast_path_landing_in_the_same_round(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        f = self.fast_branch("f")
        d = self.docs_branch("d", {"docs/guide.md": "fine"})
        b = self.branch("b", {"b.txt": "b"})
        report = queue.round()
        # The fast path lands f; the docs lane waits, since no gate has
        # passed f yet; the batch (d and b) lands on top and confirms it.
        self.assertEqual(report.landed[0], ("f", f))
        self.assertEqual(sorted(report.landed[1:]), sorted([("d", d), ("b", b)]))
        self.assertEqual(entry(self.store, "proj", "f").last_landed_path, "fast")
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)
        self.assertIsNone(queue.state.fast_unconfirmed)


class AuditConfirmsTest(DocsFixture):
    def test_the_lane_opens_again_once_the_audit_passes(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "one"})
        self.assertEqual(queue.round().landed, [("d", d)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        queue.round()  # idle: the audit of d passes, and confirms the tip
        self.assertIsNone(queue.state.fast_unconfirmed)
        e = self.docs_branch("e", {"docs/guide.md": "two"}, key_id="session-e")
        self.assertEqual(queue.round().landed, [("e", e)])
        self.assertEqual(entry(self.store, "proj", "e").last_landed_path, "docs")


class RefusedLandingTest(DocsFixture):
    """A docs landing that fails (here, a generator that, against what the
    plug-in declares, reads the docs) sends the candidate to a batch, tells
    its owner, and does not hold the lane."""

    derived = """\
    [derived]
    paths = ["index.txt"]
    regenerate = ["python3", "-c", "import os; open('index.txt', 'w').write(''.join(sorted(n + chr(10) for n in os.listdir('docs'))))"]
    inputs = ["src/"]
    [docs_lane]
    paths = ["docs/"]
    scope = ["docs"]
"""

    def test_it_goes_to_a_batch_its_owner_is_told_and_the_next_one_lands(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "index.txt").write_text("guide.md\n")
        git(self.seed, "add", "index.txt")
        git(self.seed, "commit", "--quiet", "-m", "index")
        git(self.seed, "push", "--quiet", "origin", "main")
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/new.md": "new"})
        queue.round()
        self.assertEqual(queue.state.docs_refused, [("d", d)])
        self.assertTrue(any("did not land on the docs lane" in " ".join(n)
                            for n in self.deliveries()), self.deliveries())
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        e = self.docs_branch("e", {"docs/guide.md": "edited"}, key_id="session-e")
        report = queue.round()
        self.assertIn(("e", e), report.landed)
        self.assertEqual(entry(self.store, "proj", "e").last_landed_path, "docs")


class MoreNegativeControlsTest(DocsFixture):
    def started(self):
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        return queue

    def test_a_revoked_docs_key(self) -> None:
        from landing_queue.keystore import enrol, revoke
        queue = self.started()
        now = datetime.now(timezone.utc)
        enrol(self.keys_path(), "session-d", self.key("session-d")[0], "d", "host:d", now)
        revoke(self.keys_path(), "session-d", "an earlier audit", now)
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)

    def test_a_merge_that_changes_nothing_on_the_tip(self) -> None:
        queue = self.started()
        start = git(self.seed, "rev-parse", "main")
        e = self.docs_branch("e", {"docs/guide.md": "same"}, key_id="session-e")
        self.assertEqual(queue.round().landed, [("e", e)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        queue.round()  # idle: e's audit confirms the tip
        d = self.docs_branch("d", {"docs/guide.md": "same"}, start=start)
        queue.round()
        self.assertTrue(any("its merge changes nothing on the landing tip" in line
                            for line in self.logged), self.logged)
        del d

    def test_only_the_keys_of_claims_for_a_judged_platform_answer(self) -> None:
        from landing_queue.keystore import enrol
        queue = self.started()
        enrol(self.keys_path(), "other", self.key("other")[0], "o", "host:o",
              datetime.now(timezone.utc))
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        tree = git(self.seed, "rev-parse", f"{d}^{{tree}}")
        scoped = scoped_tree(self.seed, tree, ("docs",))
        self.attach(scoped,
                    self.certificate(scoped, "session-d", target="docs",
                                     scope='paths = ["docs"]\n'),
                    self.certificate(scoped, "other", target="docs", platform="elsewhere",
                                     scope='paths = ["docs"]\n'))
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(queue.state.fast_pending[0]["key_ids"], ["session-d"])


class SettleElsewhereTest(DocsFixture):
    def test_a_settled_landing_below_the_tip_leaves_the_queue_tip_alone(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        first = self.origin_main()
        base = git(self.origin, "rev-parse", f"{first}^1")
        self.branch("b", {"b.txt": "b"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["b"])
        queue.state.in_flight.append({"tip": first, "base": base})
        queue.state.queue_tip = "e" * 40
        queue._save()
        # A direct push on top: no batch being settled is the landing tip.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        (self.seed / "direct.txt").write_text("a direct push\n")
        git(self.seed, "add", "direct.txt")
        git(self.seed, "commit", "--quiet", "-m", "direct")
        git(self.seed, "push", "--quiet", "origin", "main")
        restarted = self.queue()
        restarted.start()
        restarted.round()
        self.assertEqual(restarted.state.in_flight, [])
        self.assertEqual(restarted.state.queue_tip, "e" * 40,
                         "a landing below the tip is not the tip the queue pushed")



class DocsNoAnswerTest(DocsFixture):
    def test_a_docs_landing_whose_audit_never_answers_holds_its_keys(self) -> None:
        from landing_queue.fastpath import AUDIT_TRIES
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/NOANSWER": "x"})
        self.assertEqual(queue.round().landed, [("d", d)])
        merge = self.origin_main()
        for _ in range(AUDIT_TRIES):
            queue.round()
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")
        self.assertEqual([item["merge"] for item in queue.state.fast_held], [merge])
        self.assertFalse(any("are revoked" in line for line in self.logged), self.logged)
        self.assertTrue(any("ALERT" in line and "held, not revoked" in line
                            for line in self.logged), self.logged)


class SpecialEntriesTest(DocsFixture):
    def test_a_symbolic_link_under_docs_is_not_on_the_lane(self) -> None:
        import os
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        git(self.seed, "switch", "--quiet", "-C", "d", "main")
        os.symlink("../README", self.seed / "docs" / "link.md")
        git(self.seed, "add", "docs/link.md")
        git(self.seed, "commit", "--quiet", "-m", "d")
        git(self.seed, "push", "--quiet", "--force", "origin", "d")
        d = git(self.seed, "rev-parse", "d")
        tree = git(self.seed, "rev-parse", "d^{tree}")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "d", session="host:d", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc),
                 key_id="session-d", public_key=self.key("session-d")[0])
        scoped = scoped_tree(self.seed, tree, ("docs",))
        self.attach(scoped, self.certificate(scoped, "session-d", target="docs",
                                             scope='paths = ["docs"]\n'))
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path)
        self.assertTrue(any("a symbolic link or a submodule" in line
                            for line in self.logged), self.logged)


class CrissCrossTest(DocsFixture):
    """With two merge bases, a diff against one of them can look docs-only
    while the merge (over git's virtual base) reverts a landed file
    (an external review, repro D2)."""

    def test_a_merge_that_reverts_a_landed_file_is_not_on_the_lane(self) -> None:
        queue = self.queue()
        queue.start()
        m0 = git(self.seed, "rev-parse", "main")
        self.branch("e", {"e.txt": "e"})
        self.assertEqual([b for b, _ in queue.round().landed], ["e"])
        git(self.seed, "fetch", "--quiet", "origin")
        e_tip = git(self.seed, "rev-parse", "origin/main")
        git(self.seed, "switch", "--quiet", "-C", "x", m0)
        (self.seed / "x.txt").write_text("x\n")
        git(self.seed, "add", "x.txt")
        git(self.seed, "commit", "--quiet", "-m", "x")
        git(self.seed, "push", "--quiet", "--force", "origin", "x")
        x = git(self.seed, "rev-parse", "x")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "x", session="host:x", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        self.assertEqual([b for b, _ in queue.round().landed], ["x"])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        tip = git(self.seed, "rev-parse", "main")
        probe = git(self.seed, "commit-tree", f"{x}^{{tree}}", "-p", x, "-p", e_tip, "-m", "p")
        base = git(self.seed, "merge-base", tip, probe)
        git(self.seed, "switch", "--quiet", "--detach", base)
        (self.seed / "docs" / "guide.md").write_text("a better guide\n")
        git(self.seed, "add", "docs")
        tree = git(self.seed, "write-tree")
        d = git(self.seed, "commit-tree", tree, "-p", x, "-p", e_tip, "-m", "d")
        git(self.seed, "switch", "--quiet", "--force", "main")
        git(self.seed, "push", "--quiet", "--force", "origin", f"{d}:refs/heads/d")
        register(self.store, "proj", "d", session="host:d", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc),
                 key_id="session-d", public_key=self.key("session-d")[0])
        scoped = scoped_tree(self.seed, tree, ("docs",))
        self.attach(scoped, self.certificate(scoped, "session-d", target="docs",
                                             scope='paths = ["docs"]\n'))
        self.assertEqual(git(self.seed, "diff", "--name-only", base, d), "docs/guide.md")
        queue.round()
        self.assertIsNone(entry(self.store, "proj", "d").last_landed_path,
                          "the docs lane landed a merge that changes more than docs")
        self.assertTrue(any("its merge onto the landing tip changes" in line
                            for line in self.logged), self.logged)


class LostRaceTest(DocsFixture):
    def test_a_lost_race_is_tried_again_not_refused(self) -> None:
        from unittest import mock
        from landing_queue.gate import LOST_RACE, GateOutcome, GateRunner
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        lost = GateOutcome(LOST_RACE, "moved", "the landing branch moved")
        with mock.patch.object(GateRunner, "land_verified", return_value=lost):
            queue.round()
        self.assertEqual(queue.state.docs_refused, [])
        self.assertFalse(any("did not land on the docs lane" in " ".join(n)
                             for n in self.deliveries()))
        del d


class RefusedPruningTest(DocsFixture):
    def test_a_refused_candidate_is_kept_while_it_is_requested(self) -> None:
        queue = self.queue()
        queue.start()
        when = datetime.fromtimestamp(self.clock(), timezone.utc)
        queue.state.arrivals = {("d", "1" * 40): when}
        queue.state.docs_refused = [("d", "1" * 40), ("old", "2" * 40)]
        queue._prune_docs_refused()
        self.assertEqual(queue.state.docs_refused, [("d", "1" * 40)])



class DocsRestartTest(DocsFixture):
    """What a docs landing is (its lane) survives a restart, so the queue
    still holds its keys, never revokes them (an external review)."""

    def test_a_red_audit_after_a_restart_holds_the_docs_key(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/BAD": "x"})
        self.assertEqual(queue.round().landed, [("d", d)])
        restarted = self.queue()
        restarted.start()
        restarted.round()  # idle: the audit is red
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")
        self.assertEqual(restarted.state.fast_held[0]["lane"], "docs")

    def test_a_red_tip_after_a_restart_holds_the_docs_key(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/BAD": "x"})
        self.assertEqual(queue.round().landed, [("d", d)])
        queue.state.fast_pending.clear()  # unsampled: only the tip check judges it
        queue._save()
        restarted = self.queue()
        restarted.start()
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("c", {"c.txt": "c"})
        self.assertEqual(restarted.round().bounced, [])
        self.assertEqual(find(self.keys_path(), "session-d").status, "active")

    def test_a_refused_candidate_stays_refused_after_a_restart(self) -> None:
        queue = self.queue()
        queue.start()
        queue.state.docs_refused = [("d", "1" * 40)]
        queue._save()
        restarted = self.queue()
        restarted.start()
        self.assertEqual(restarted.state.docs_refused, [("d", "1" * 40)])


class LandingFactsTest(DocsFixture):
    def test_the_landing_is_kept_in_flight_as_a_docs_landing(self) -> None:
        from unittest import mock
        from landing_queue.gate import GateRunner
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        seen: list[dict] = []
        original = GateRunner.land_verified

        def land_verified(runner, tip, base):
            seen.append(dict(queue.state.in_flight[-1]))
            return original(runner, tip, base)

        with mock.patch.object(GateRunner, "land_verified", autospec=True,
                               side_effect=land_verified):
            self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual((seen[0]["fast_lane"], seen[0]["fast_branch"],
                          seen[0]["fast_snapshot"], seen[0]["fast_key_ids"]),
                         ("docs", "d", d, "session-d"))



class DocsParkedTest(DocsFixture):
    def test_a_docs_landing_parked_by_host_failures_stays_a_docs_landing(self) -> None:
        # Parked after HOST_TRIES host failures (here the queue's own: no
        # plug-in at a commit it cannot read), then sent back to the audit:
        # it is still a docs landing, whose keys a red audit only holds.
        from landing_queue.cli import main
        from landing_queue.fastpath import HOST_TRIES
        queue = self.queue()
        queue.start()
        merge = "ab" * 20
        queue.state.fast_pending.append({"merge": merge, "branch": "d", "key_ids": ["k"],
                                         "at": int(self.clock()), "tries": 0,
                                         "host_tries": HOST_TRIES - 1, "lane": "docs"})
        queue._save()
        queue.round()  # idle: the audit fails on the host, and parks it
        self.assertEqual([(i["merge"], i["lane"]) for i in queue.state.fast_held],
                         [(merge, "docs")])
        self.assertEqual(main(["fast-release", merge, "--audit", "--state-dir",
                               str(self.root / "state")]), 0)
        self.branch("x", {"x.txt": "x"})  # busy: no audit this round
        queue.round()
        self.assertEqual([(i["merge"], i["lane"]) for i in queue.state.fast_pending],
                         [(merge, "docs")])


if __name__ == "__main__":
    import unittest
    unittest.main()


class SignedDocsLaneTest(DocsFixture):
    """With the switch on, the docs lane's merge is signed and verified."""

    def test_the_docs_merge_is_signed_and_verifies(self) -> None:
        from test_fastpath import throwaway_signer

        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        queue.signer = throwaway_signer(self.root)
        d = self.docs_branch("d", {"docs/guide.md": "a better guide"})
        report = queue.round()
        self.assertEqual(report.landed, [("d", d)])
        queue.signer.verify(self.origin, self.origin_main())
