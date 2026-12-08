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
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("c", {"c.txt": "c"})
        self.assertEqual(queue.round().bounced, [])
        self.assertEqual(find(self.keys_path(), "session-d").status, "revoked")

    def test_a_docs_landing_is_audited_in_an_idle_round(self) -> None:
        queue = self.queue()
        queue.start()
        self.queue_lands_a_batch(queue)
        steps = self.steps_run()
        d = self.docs_branch("d", {"docs/guide.md": "g"})
        self.assertEqual(queue.round().landed, [("d", d)])
        self.assertEqual(len(queue.state.fast_pending), 1)
        # Its key is held while the audit waits.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        held = self.docs_branch("h", {"docs/h.md": "h"})
        self.assertEqual(queue.round().landed, [("h", held)])
        self.assertIsNone(entry(self.store, "proj", "h").last_landed_path)
        self.assertTrue(any("its key is held" in line for line in self.logged))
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


if __name__ == "__main__":
    import unittest
    unittest.main()
