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
    session_field,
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

    def test_a_session_must_be_one_printable_word(self) -> None:
        for session in ("host:w\x00", "host: w", "-oProxyCommand=x:y", "h:w\n", "h:w\x9b",
                        "h:\u202ew"):
            with self.subTest(session=session), self.assertRaises(RegistryError):
                register(self.store, "proj", "b", session=session, registered_by="m", now=NOW)
        register(self.store, "proj", "b", session="bare-1:lq3@agent-upgrades@m4:mgr",
                 registered_by="m", now=NOW)

    def test_a_session_field_must_read_back_as_its_parts(self) -> None:
        self.assertEqual(session_field("bare-1:lq3@agent-upgrades", "m4:mgr"),
                         "bare-1:lq3@agent-upgrades@m4:mgr")
        self.assertEqual(session_field("h:a@b:c", "m:x"), "h:a@b:c@m:x")
        self.assertEqual(session_field("ah-7f3a", None), "ah-7f3a")
        for session, manager, fragment in (
            ("h:w", "ah-mgr-1", "manager must be <host>:<window>"),
            ("h:w", "-x:y", "manager must be <host>:<window>"),
            ("h:a@b:c", None, "would be read back as"),
        ):
            with self.subTest(session=session, manager=manager), \
                    self.assertRaises(RegistryError) as caught:
                session_field(session, manager)
            self.assertIn(fragment, str(caught.exception))

    def test_close_records_the_tip_and_keeps_the_rest(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        record_landing(self.store, "proj", "b", snapshot=A, merge=B, now=NOW)
        close(self.store, "proj", "b", tip=C)
        got = entry(self.store, "proj", "b")
        self.assertEqual((got.state, got.closed_tip), ("closed", C))
        self.assertEqual(got.last_landed, (A, B))
        self.assertEqual(got.session, "s")

    def test_record_landing_changes_only_its_own_field(self) -> None:
        register(self.store, "proj", "b", session="s1", registered_by="m", now=NOW)
        record_landing(self.store, "proj", "b", snapshot=A, merge=B, now=NOW)
        register(self.store, "proj", "b", session="s2", registered_by="m", now=NOW)
        got = entry(self.store, "proj", "b")
        self.assertEqual(got.session, "s2")
        self.assertEqual(got.last_landed, (A, B))

    def test_a_landing_records_its_commit_check(self) -> None:
        # The landing policy's "no write skips a hook": the check of the
        # landing commit the queue made is kept
        # with the landing.
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        check = ["ok", f"parent {A}", f"snapshot {C}", f"merge-tree {B}", f"tree {B}",
                 "completed gen/index.txt"]
        record_landing(self.store, "proj", "b", snapshot=A, merge=B, now=NOW, check=check)
        got = entry(self.store, "proj", "b")
        self.assertEqual(got.last_landed_check, tuple(check))
        self.assertIn("check = [", self.store.read("landing/proj/branches/b.toml").decode())
        record_landing(self.store, "proj", "b", snapshot=A, merge=B, now=NOW)
        self.assertIsNone(entry(self.store, "proj", "b").last_landed_check)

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
            record_landing(self.store, "proj", "nope", snapshot=A, merge=B, now=NOW)

    def test_entries_lists_every_branch_of_one_repo(self) -> None:
        for name in ("a", "feat/b"):
            register(self.store, "proj", name, session="s", registered_by="m", now=NOW)
        register(self.store, "other", "c", session="s", registered_by="m", now=NOW)
        found, bad = entries(self.store, "proj")
        self.assertEqual(sorted(e.branch for e in found), ["a", "feat/b"])
        self.assertEqual(bad, [])

    def test_one_bad_entry_does_not_hide_the_others(self) -> None:
        register(self.store, "proj", "good", session="s", registered_by="m", now=NOW)
        self.store.update(entry_path("proj", "bad"), lambda old: b"repo = \n", "hand edit")
        found, bad = entries(self.store, "proj")
        self.assertEqual([e.branch for e in found], ["good"])
        self.assertEqual([path for path, _ in bad], ["landing/proj/branches/bad.toml"])

    def test_closing_a_branch_the_remote_lacks(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        close(self.store, "proj", "b", tip=None)
        got = entry(self.store, "proj", "b")
        self.assertEqual((got.state, got.closed_tip), ("closed", None))

    def test_a_landing_records_its_time(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        record_landing(self.store, "proj", "b", snapshot=A, merge=B, now=NOW)
        self.assertEqual(entry(self.store, "proj", "b").last_landed_at, "2026-12-04T10:00:00Z")

    def test_closing_twice_keeps_the_first_closing_tip(self) -> None:
        register(self.store, "proj", "b", session="s", registered_by="m", now=NOW)
        close(self.store, "proj", "b", tip=A)
        close(self.store, "proj", "b", tip=B)
        self.assertEqual(entry(self.store, "proj", "b").closed_tip, A)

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

    def test_a_check_must_be_a_list_of_strings(self) -> None:
        base = serialize_entry(BranchEntry(
            repo="proj", branch="b", target="agents", session="s",
            registered_at="t", registered_by="m", state="active", last_landed=(A, B),
        ))
        for bad in ('check = "ok"\n', "check = [1]\n"):
            with self.assertRaises(RegistryError, msg=bad):
                parse_entry(base + bad)
        self.assertEqual(parse_entry(base + 'check = ["ok"]\n').last_landed_check, ("ok",))

    def test_unknown_keys_survive_a_rewrite(self) -> None:
        text = serialize_entry(BranchEntry(
            repo="proj", branch="b", target="agents", session="s",
            registered_at="t", registered_by="m", state="active",
        )) + 'added_later = "kept"\n'
        parsed = parse_entry(text)
        self.assertIn('added_later = "kept"', serialize_entry(parsed))

    def test_unknown_keys_of_any_type_survive_a_rewrite(self) -> None:
        text = serialize_entry(BranchEntry(
            repo="proj", branch="b", target="agents", session="s",
            registered_at="t", registered_by="m", state="active",
        )) + 'count = 3\nflags = [true, "x"]\nwhen = 2026-12-04T10:00:00Z\n\n[bounce]\nreason = "R1"\n'
        parsed = parse_entry(text)
        again = parse_entry(serialize_entry(parsed))
        self.assertEqual(dict(again.extra), dict(parsed.extra))
        self.assertEqual(dict(again.extra)["bounce"], {"reason": "R1"})

    def test_writes_its_schema(self) -> None:
        text = serialize_entry(BranchEntry(
            repo="proj", branch="b", target="agents", session="s",
            registered_at="t", registered_by="m", state="active",
        ))
        self.assertTrue(text.startswith('schema = "landing-queue.branch.v1"\n'))

    def test_reads_agent_harbors_flat_last_landed_and_writes_it_back_flat(self) -> None:
        text = (
            'schema = "agent-harbor.landing.branch.v1"\n'
            'repo = "agent-harbor"\nbranch = "b"\ntarget = "agents"\nsession = "h:w"\n'
            'manager = "m:w"\nregistered_at = "t"\nregistered_by = "x"\nstate = "active"\n'
            f'last_landed_snapshot = "{A}"\nlast_landed_merge = "{B}"\n'
            'last_landed_at = 2026-11-30T10:00:00Z\n'
        )
        parsed = parse_entry(text)
        self.assertEqual(parsed.last_landed, (A, B))
        self.assertEqual(parsed.schema, "agent-harbor.landing.branch.v1")
        again = serialize_entry(parsed)
        self.assertIn(f'last_landed_snapshot = "{A}"', again)
        self.assertIn("last_landed_at = 2026-11-30T10:00:00+00:00", again)
        self.assertIn('manager = "m:w"', again)
        self.assertNotIn("[last_landed]", again)
        self.assertEqual(parse_entry(again), parsed)

    def test_an_unknown_schema_is_refused(self) -> None:
        with self.assertRaises(RegistryError):
            parse_entry('schema = "someone-else.v9"\n' + serialize_entry(BranchEntry(
                repo="proj", branch="b", target="agents", session="s",
                registered_at="t", registered_by="m", state="active",
            )).split("\n", 1)[1])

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
