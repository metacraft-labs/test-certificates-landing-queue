"""Checking a certificate record's signature against the queue's keys.

The fast path must know which keys a landing rests on: the audit revokes
them when the landing fails its check. A record's ``key_id`` is only a
claim, so the queue checks each record's signature itself, against the
public key its own store holds for that id, and keeps only the records
that verify. Those are the only records the verifier is shown, and their
keys are the landing's.

The signing primitive is the test-certificates standard's (Standard §6.1):
an OpenSSH ed25519 detached signature, made and checked with
``ssh-keygen -Y``, under the namespace ``test-certificate-v1``; the
record's ``[certificate.signature]`` holds ``algorithm = "ed25519"`` and
the base64 of the signature blob. A record in a note is its canonical
payload, then one blank line and the signature table (Transport §3.1), so
the signed bytes are the record's text before that table. A record whose
payload is not in canonical form fails here and is dropped: the safe side,
since dropping a record only ever sends a candidate to a batch.

https://github.com/metacraft-labs/test-certificates-spec (Standard.md
§6.1, Transport.md §3.1, Canonical-Payload.md).
"""

from __future__ import annotations

import base64
import binascii
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Mapping
from pathlib import Path

#: The namespace certificate signatures are made under (Standard §6.1).
NAMESPACE = "test-certificate-v1"

#: The table that follows a record's payload (Transport §3.1).
SIGNATURE_TABLE = "\n[certificate.signature]"

#: How long one verification may take, in seconds.
TIMEOUT = 30.0


class SignatureError(Exception):
    """Signatures cannot be checked on this host (no ``ssh-keygen``)."""


def available() -> bool:
    """Whether ``ssh-keygen`` can be run here."""
    return shutil.which("ssh-keygen") is not None


def verified_key(record: str, keys: Mapping[str, str]) -> str | None:
    """The key id whose signature on ``record`` verifies, or ``None``.

    Args:
        record: One record as a note frames it (payload, blank line,
            signature table).
        keys: Each trusted key id's OpenSSH public key line.

    Raises:
        SignatureError: ``ssh-keygen`` cannot be run.
    """
    payload, found, _ = record.partition(SIGNATURE_TABLE)
    if not found:
        return None
    try:
        data = tomllib.loads(record)
    except tomllib.TOMLDecodeError:
        return None
    cert = data.get("certificate")
    signature = cert.get("signature") if isinstance(cert, dict) else None
    key_id = cert.get("key_id") if isinstance(cert, dict) else None
    if not isinstance(signature, dict) or not isinstance(key_id, str) or key_id not in keys:
        return None
    value = signature.get("value")
    if signature.get("algorithm") != "ed25519" or not isinstance(value, str):
        return None
    try:
        blob = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not available():
        raise SignatureError("ssh-keygen is not on PATH: certificate signatures cannot be "
                             "checked")
    encoded = base64.b64encode(blob).decode()
    armored = ("-----BEGIN SSH SIGNATURE-----\n"
               + "\n".join(encoded[i:i + 70] for i in range(0, len(encoded), 70))
               + "\n-----END SSH SIGNATURE-----\n")
    with tempfile.TemporaryDirectory(prefix="landing-queue-sig-") as tmp:
        directory = Path(tmp)
        (directory / "signature").write_text(armored)
        # The principal is the key id. Key ids hold no space, comma or
        # pattern character (keystore.is_key_id), so it names exactly one
        # principal and matches only itself.
        (directory / "allowed").write_text(
            f'{key_id} namespaces="{NAMESPACE}" {keys[key_id]}\n')
        try:
            done = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", str(directory / "allowed"), "-I", key_id,
                 "-n", NAMESPACE, "-s", str(directory / "signature")],
                input=payload.encode("utf-8"), stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SignatureError(f"ssh-keygen failed: {error}") from None
    return key_id if done.returncode == 0 else None


__all__ = ["NAMESPACE", "SignatureError", "available", "verified_key"]
