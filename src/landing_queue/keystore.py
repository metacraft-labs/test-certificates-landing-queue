"""The queue's registered-key store, for the certificate fast path.

The fast path lands a candidate without running its checks when a valid
certificate covers the tree it would land. "Valid" includes "signed by a
registered key", and the registry of keys that decides it must be the
queue's own, never one a candidate's checkout supplies: a candidate could
otherwise register the key it signed with.

The store is a file in the test-certificates standard's ``registered-keys``
format (Verification §3.1):

.. code-block:: toml

    schema = "registered-keys.v1"

    [[key]]
    key_id     = "session-host-w1"
    public_key = "ssh-ed25519 AAAA…"
    status     = "active"          # active | revoked

It lies on the gate host, outside every checkout and workspace root, and
the queue is its only writer. Each key also carries, as keys the format
leaves to the consumer (Standard §3.4 lets a reader skip what it does not
know):

``branch``, ``session``
    Whose registration enrolled it.
``enrolled_at``
    When, in UTC.
``class``
    ``session`` (a key the session's own workspace holds, which the code
    under test can read) or ``protected`` (held where it cannot). Each
    fast-path landing record names it.
``revoked_at``, ``revoked_because``
    Set when the audit revoked it.

Rules, as the standard sets them:

* **Revocation is a status flip, never a deletion**, and it is final: a
  key once revoked is never made active again, whoever registers it.
* **An empty or missing store trusts no one.** An unreadable one is an
  error, never read as empty.

Who chooses the keys is the operator's decision of 2026-12-04 (option (c)):
a session's key is enrolled when its branch is registered, so the trust is
self-attestation, checked afterwards by a sampled audit that revokes a key
whose landing fails a check the queue runs itself.

The standard is at https://github.com/metacraft-labs/test-certificates-spec
(Verification.md §3.1).
"""

from __future__ import annotations

import os
import re
import tempfile
import tomllib
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from landing_queue.tomltext import toml_string, utc_timestamp

#: The format this module reads and writes (Verification §3.1).
SCHEMA = "registered-keys.v1"

#: The key classes a landing record can name.
CLASSES = ("session", "protected")

STATUSES = ("active", "revoked")

#: A key id: what a certificate's ``key_id`` names. Printable, with no
#: spaces or quotes, so it is safe in a file name, a TOML string and a log.
_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}")

#: An OpenSSH public key line: the algorithm, the base64 key, and an
#: optional comment (dropped, so the stored key is one form of it).
_PUBLIC_KEY = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) "
                         r"([A-Za-z0-9+/]+={0,2})(?: .*)?")


class KeyStoreError(Exception):
    """The store cannot be read or written, or a key is not acceptable."""


@dataclass(frozen=True)
class RegisteredKey:
    """One ``[[key]]`` entry; see the module docstring."""

    key_id: str
    public_key: str
    status: str = "active"
    key_class: str = "session"
    branch: str | None = None
    session: str | None = None
    enrolled_at: str | None = None
    revoked_at: str | None = None
    revoked_because: str | None = None


def is_key_id(value: str) -> bool:
    """Whether ``value`` is an acceptable key id."""
    return isinstance(value, str) and _KEY_ID.fullmatch(value) is not None


def normal_public_key(value: str) -> str:
    """The public key as stored: the algorithm and the key, no comment.

    Raises:
        KeyStoreError: it is not an OpenSSH public key line.
    """
    match = _PUBLIC_KEY.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None:
        raise KeyStoreError("a public key must be an OpenSSH public key line "
                            "(ssh-ed25519 AAAA...)")
    return f"{match.group(1)} {match.group(2)}"


def load_keys(path: Path) -> list[RegisteredKey]:
    """The keys in the store at ``path``; empty when the file is missing.

    Raises:
        KeyStoreError: the file exists but cannot be read, or is not a
            store in this format. Never read as "no keys".
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as error:
        raise KeyStoreError(f"cannot read the key store {path}: {error}") from error
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise KeyStoreError(f"{path}: not valid TOML: {error}") from error
    if data.get("schema") != SCHEMA:
        raise KeyStoreError(f"{path}: not a {SCHEMA} store")
    entries = data.get("key", [])
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise KeyStoreError(f"{path}: 'key' must be an array of tables")
    keys: list[RegisteredKey] = []
    for entry in entries:
        try:
            key = RegisteredKey(
                key_id=entry["key_id"], public_key=normal_public_key(entry["public_key"]),
                status=entry.get("status", "active"), key_class=entry.get("class", "session"),
                branch=entry.get("branch"), session=entry.get("session"),
                enrolled_at=entry.get("enrolled_at"), revoked_at=entry.get("revoked_at"),
                revoked_because=entry.get("revoked_because"))
        except KeyError as error:
            raise KeyStoreError(f"{path}: a key has no {error.args[0]}") from None
        if not is_key_id(key.key_id) or key.status not in STATUSES or \
                key.key_class not in CLASSES or any(
                    value is not None and not isinstance(value, str)
                    for value in (key.branch, key.session, key.enrolled_at, key.revoked_at,
                                  key.revoked_because)):
            raise KeyStoreError(f"{path}: the key {entry.get('key_id')!r} is invalid")
        if any(other.key_id == key.key_id for other in keys):
            raise KeyStoreError(f"{path}: the key {key.key_id!r} is listed twice")
        keys.append(key)
    return keys


def save_keys(path: Path, keys: list[RegisteredKey]) -> None:
    """Write the store atomically: a reader sees the old file or the new
    one, never part of one."""
    lines = [f"schema = {toml_string(SCHEMA)}", ""]
    for key in keys:
        lines.append("[[key]]")
        lines.append(f"key_id = {toml_string(key.key_id)}")
        lines.append(f"public_key = {toml_string(key.public_key)}")
        lines.append(f"status = {toml_string(key.status)}")
        lines.append(f"class = {toml_string(key.key_class)}")
        for name in ("branch", "session", "enrolled_at", "revoked_at", "revoked_because"):
            value = getattr(key, name)
            if value is not None:
                lines.append(f"{name} = {toml_string(value)}")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write("\n".join(lines))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def enrol(path: Path, key_id: str, public_key: str, branch: str, session: str,
          now: datetime, key_class: str = "session") -> RegisteredKey:
    """Enrol a registered branch's key; the key as the store now holds it.

    A key already enrolled under the same id and public key is left as it
    is: enrolment is repeated each round for every registered branch, and
    never re-activates a revoked key.

    Revocation is of the key, not of its id or its owner. A public key the
    store holds under another id, revoked or not, is refused, so a revoked
    key cannot return under a new id. A session whose key was revoked can
    still register a new key pair: under option (c) the trust is
    self-attestation, and the audit judges the new key's landings afresh.

    Raises:
        KeyStoreError: the id or the key is not acceptable, the id is
            enrolled with another public key (a key is never replaced under
            the same id), the public key is enrolled under another id, or
            the store cannot be read or written.
    """
    if not is_key_id(key_id):
        raise KeyStoreError(f"{key_id!r} is not an acceptable key id")
    if key_class not in CLASSES:
        raise KeyStoreError(f"{key_class!r} is not a key class")
    public_key = normal_public_key(public_key)
    keys = load_keys(path)
    for key in keys:
        if key.key_id == key_id:
            if key.public_key != public_key:
                raise KeyStoreError(f"the key id {key_id!r} is enrolled with another public key")
            return key
    for key in keys:
        if key.public_key == public_key:
            raise KeyStoreError(f"this public key is enrolled as {key.key_id!r}"
                                + (", and revoked" if key.status == "revoked" else ""))
    key = RegisteredKey(key_id, public_key, "active", key_class, branch, session,
                        utc_timestamp(now))
    save_keys(path, [*keys, key])
    return key


def revoke(path: Path, key_id: str, because: str, now: datetime) -> RegisteredKey | None:
    """Revoke a key; the revoked key, or ``None`` when no key has that id.

    Revoking a revoked key keeps its first revocation.

    Raises:
        KeyStoreError: the store cannot be read or written.
    """
    keys = load_keys(path)
    for index, key in enumerate(keys):
        if key.key_id != key_id:
            continue
        if key.status == "revoked":
            return key
        keys[index] = replace(key, status="revoked", revoked_at=utc_timestamp(now),
                              revoked_because=" ".join(because.split())[:500])
        save_keys(path, keys)
        return keys[index]
    return None


def find(path: Path, key_id: str) -> RegisteredKey | None:
    """The key with this id, or ``None``.

    Raises:
        KeyStoreError: the store cannot be read.
    """
    return next((key for key in load_keys(path) if key.key_id == key_id), None)


__all__ = ["CLASSES", "KeyStoreError", "RegisteredKey", "SCHEMA", "enrol", "find",
           "is_key_id", "load_keys", "normal_public_key", "revoke", "save_keys"]
