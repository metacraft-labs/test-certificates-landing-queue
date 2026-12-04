"""The branch registry: one file per branch, each field with one writer.

Uses a real record store (a git repository); nothing is mocked.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from gitfixture import Scratch, pin_git_environment

from landing_queue.registry import (
    BranchEntry,
    RegistryError,
    close,
    entries,
    entry,
    entry_path,
    parse_entry,
    record_landing,
    register,
    serialize_entry,
)
from landing_queue.store import RecordStore

NOW = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
A, B, C = "a" * 40, "b" * 40, "c" * 40


class RegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.store = RecordStore(
            self.scratch.clone("records", self.scratch.root / "records"), branch="main"
        )

    def test_register_writes_the_policy_fields(self) -> None:
        register(self.store, "proj", "feat/x", session="host:w@mgr", registered_by="mgr", now=NOW)
        got = entry(self.store, "proj", "feat/x")
        self.assertEqual(got.repo, "proj")
        self.assertEqual(got.branch, "feat/x")
        self.assertEqual(got.target, "agents")
        self.assertEqual(got.session, "host:w@mgr")
        self.assertEqual(got.registered_at, "2026-12-04T10:00:00Z")
        self.assertEqual(got.registered_by, "mgr")
        self.assertEqual(got.state, "active")
        self.assertIsNone(got.last_landed)
        self.assertEqual(entry_path("proj", "feat/x"), "landing/proj/branches/feat/x.toml")

    def test_close_records_the_tip_and_keeps_the_rest(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        record_landing(self.store, "proj", "b", snapshot=A, merge=B)
        close(self.store, "proj", "b", tip=C)
        got = entry(self.store, "proj", "b")
        self.assertEqual((got.state, got.closed_tip), ("closed", C))
        self.assertEqual(got.last_landed, (A, B))
        self.assertEqual(got.session, "s")

    def test_record_landing_changes_only_its_own_field(self) -> None:
        register(self.store, "proj", "b", session="s1", registered_by="m", now=NOW)
        record_landing(self.store, "proj", "b", snapshot=A, merge=B)
        register(self.store, "proj", "b", session="s2", registered_by="m", now=NOW)
        got = entry(self.store, "proj", "b")
        self.assertEqual(got.session, "s2")
        self.assertEqual(got.last_landed, (A, B))

    def test_reregistering_a_closed_branch_reopens_it(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        close(self.store, "proj", "b", tip=C)
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        got = entry(self.store, "proj", "b")
        self.assertEqual((got.state, got.closed_tip), ("active", None))

    def test_closing_or_landing_an_unregistered_branch_is_an_error(self) -> None:
        with self.assertRaises(RegistryError):
            close(self.store, "proj", "nope", tip=C)
        with self.assertRaises(RegistryError):
            record_landing(self.store, "proj", "nope", snapshot=A, merge=B)

    def test_entries_lists_every_branch_of_one_repo(self) -> None:
        for name in ("a", "feat/b"):
            register(self.store, "proj", name, session="s", registered_by="m", now=NOW)
        register(self.store, "other", "c", session="s", registered_by="m", now=NOW)
        self.assertEqual(sorted(e.branch for e in entries(self.store, "proj")), ["a", "feat/b"])

    def test_names_are_validated(self) -> None:
        for repo, branch in (("../x", "b"), ("proj", "a..b"), ("proj", "HEAD"), ("", "b"), ("p/q", "b")):
            with self.subTest(repo=repo, branch=branch):
                with self.assertRaises(RegistryError):
                    register(self.store, repo, branch, session="s", registered_by="m", now=NOW)

    def test_commit_ids_are_validated(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        with self.assertRaises(RegistryError):
            close(self.store, "proj", "b", tip="--upload-pack=x")


class EntryFormatTest(unittest.TestCase):
    def test_round_trip_with_escapes(self) -> None:
        original = BranchEntry(
            repo="proj", branch="b", target="agents", session='host:"w"\\x@mgr',
            registered_at="2026-12-04T10:00:00Z", registered_by="m\n", state="closed",
            closed_tip=C, last_landed=(A, B),
        )
        self.assertEqual(parse_entry(serialize_entry(original)), original)

    def test_unknown_keys_survive_a_rewrite(self) -> None:
        text = serialize_entry(BranchEntry(
            repo="proj", branch="b", target="agents", session="s",
            registered_at="t", registered_by="m", state="active",
        )) + 'added_later = "kept"\n'
        parsed = parse_entry(text)
        self.assertIn('added_later = "kept"', serialize_entry(parsed))

    def test_invalid_state_is_refused(self) -> None:
        text = serialize_entry(BranchEntry(
            repo="proj", branch="b", target="agents", session="s",
            registered_at="t", registered_by="m", state="active",
        )).replace('"active"', '"paused"')
        with self.assertRaises(RegistryError):
            parse_entry(text)

    def test_not_toml_is_refused(self) -> None:
        with self.assertRaises(RegistryError):
            parse_entry("repo = \n")


if __name__ == "__main__":
    unittest.main()
