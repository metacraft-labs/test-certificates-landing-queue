"""The queue's registered-key store (the certificate fast path, N5 (c)),
and the signing key a registration carries into it.

A real file in a scratch directory, and a real record store for the
registry; nothing is mocked.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import Scratch, pin_git_environment

from landing_queue.keystore import (
    KeyStoreError, SCHEMA, enrol, find, load_keys, normal_public_key, revoke,
)
from landing_queue.registry import RegistryError, entry, parse_entry, register, serialize_entry
from landing_queue.store import RecordStore

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ3jP0b0l0r2Wq4Jd2b3a8Xm7aQ0gmR8qY1v2w3x4y5z"
OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK9zZ8yY7xX6wW5vV4uU3tT2sS1rR0qQ9pP8oO7nN6mM"


class KeyStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name) / "keys" / "registered-keys.toml"

    def test_a_missing_store_trusts_no_one(self) -> None:
        self.assertEqual(load_keys(self.path), [])

    def test_an_unreadable_store_is_an_error_not_empty(self) -> None:
        self.path.parent.mkdir(parents=True)
        for text in ("not toml [", 'schema = "other.v9"\n', f'schema = "{SCHEMA}"\nkey = 3\n',
                     f'schema = "{SCHEMA}"\n[[key]]\nkey_id = "a"\n'):
            with self.subTest(text=text):
                self.path.write_text(text)
                with self.assertRaises(KeyStoreError):
                    load_keys(self.path)

    def test_enrolment_writes_the_standard_s_format(self) -> None:
        key = enrol(self.path, "session-w1", KEY + " me@host", "feat/x", "host:w1", NOW)
        self.assertEqual((key.status, key.key_class, key.public_key), ("active", "session", KEY))
        import tomllib
        data = tomllib.loads(self.path.read_text())
        self.assertEqual(data["schema"], "registered-keys.v1")
        self.assertEqual(data["key"][0]["key_id"], "session-w1")
        self.assertEqual(data["key"][0]["public_key"], KEY)
        self.assertEqual(data["key"][0]["status"], "active")
        self.assertEqual(load_keys(self.path), [key])

    def test_enrolment_is_idempotent_and_never_replaces_a_key(self) -> None:
        enrol(self.path, "k", KEY, "a", "h:a", NOW)
        enrol(self.path, "k", KEY, "a", "h:a", NOW)
        self.assertEqual(len(load_keys(self.path)), 1)
        with self.assertRaises(KeyStoreError):
            enrol(self.path, "k", OTHER, "a", "h:a", NOW)
        self.assertEqual(find(self.path, "k").public_key, KEY)

    def test_revocation_is_a_final_status_flip(self) -> None:
        enrol(self.path, "k", KEY, "a", "h:a", NOW)
        revoked = revoke(self.path, "k", "the audit of abc123 failed", NOW)
        self.assertEqual((revoked.status, revoked.revoked_because),
                         ("revoked", "the audit of abc123 failed"))
        # Still listed, and re-enrolling does not bring it back.
        again = enrol(self.path, "k", KEY, "a", "h:a", NOW)
        self.assertEqual(again.status, "revoked")
        self.assertEqual(find(self.path, "k").status, "revoked")
        self.assertIsNone(revoke(self.path, "absent", "x", NOW))

    def test_a_revoked_key_cannot_return_under_another_id(self) -> None:
        enrol(self.path, "k1", KEY, "a", "h:a", NOW)
        revoke(self.path, "k1", "the audit failed", NOW)
        with self.assertRaises(KeyStoreError) as caught:
            enrol(self.path, "k2", KEY + " new comment", "a", "h:a", NOW)
        self.assertIn("revoked", str(caught.exception))
        self.assertIsNone(find(self.path, "k2"))
        # Nor an active one under a second id.
        enrol(self.path, "k3", OTHER, "b", "h:b", NOW)
        with self.assertRaises(KeyStoreError):
            enrol(self.path, "k4", OTHER, "b", "h:b", NOW)

    def test_unacceptable_keys_are_refused(self) -> None:
        for key_id, public_key in (("has space", KEY), ("ok", "not a key"),
                                   ('quo"te', KEY), ("ok", "ssh-ed25519 !!!")):
            with self.subTest(key_id=key_id, public_key=public_key):
                with self.assertRaises(KeyStoreError):
                    enrol(self.path, key_id, public_key, "a", "h:a", NOW)
        self.assertEqual(normal_public_key("  " + KEY + " comment here\n"), KEY)


class RegisteredKeyTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("records")
        self.store = RecordStore(self.scratch.clone("records", self.scratch.root / "records"),
                                 branch="main")

    def test_a_registration_carries_the_session_s_key(self) -> None:
        register(self.store, "proj", "feat/x", session="host:w", registered_by="m", now=NOW,
                 key_id="session-w", public_key=KEY + " comment")
        got = entry(self.store, "proj", "feat/x")
        self.assertEqual((got.key_id, got.public_key), ("session-w", KEY))
        self.assertEqual(parse_entry(serialize_entry(got)), got)

    def test_re_registering_without_a_key_drops_it(self) -> None:
        register(self.store, "proj", "x", session="host:w", registered_by="m", now=NOW,
                 key_id="k", public_key=KEY)
        register(self.store, "proj", "x", session="host:w", registered_by="m", now=NOW)
        got = entry(self.store, "proj", "x")
        self.assertEqual((got.key_id, got.public_key), (None, None))

    def test_a_key_needs_both_halves_and_a_valid_form(self) -> None:
        for key_id, public_key in (("k", None), (None, KEY), ("bad id", KEY), ("k", "nope")):
            with self.subTest(key_id=key_id, public_key=public_key):
                with self.assertRaises(RegistryError):
                    register(self.store, "proj", "x", session="host:w", registered_by="m",
                             now=NOW, key_id=key_id, public_key=public_key)


if __name__ == "__main__":
    unittest.main()
