"""A certificate verifier for the fast path's tests, standing in for a
framework's (reprobuild's ``repro ci plan``).

Why a stand-in: the shared project depends on no framework, and reaches a
verifier only through the plug-in's ``gate.verify`` command, whose contract
is "print JSON whose skip set lists the covered targets". This script keeps
that contract with real cryptography, so the tests exercise what matters
to the queue: the keys it trusts are the queue's store's, the notes it sees
are the ones the queue published, and a certificate is judged on its
content, platform, scope and signature.

Usage: fastpath_verifier.py --base=A --keys=STORE --checkout=DIR --platform=P
       [--shape=platforms|top|nameless]

It reads the notes on ``HEAD^{tree}`` in ``DIR``
(``refs/notes/test-certificates/certificates``), and counts a record when:
it is a ``test-certificate.v1`` naming that tree's content, the platform
``P``, ``result = "passed"``, no ``paths`` scope and ``untracked = false``,
and it is signed (``ssh-keygen -Y verify``, namespace
``test-certificate-v1``, Standard §6.1) by a key ``active`` in ``STORE``.
It prints ``{"platforms": [{"platform": P, "skip": [targets...]}]}`` and
exits 0, as a plan does for any verdict. ``--shape=top`` prints a top-level
``{"skip": [...]}`` instead (a plan naming no platform), and
``--shape=nameless`` a platform entry without its name.
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

NOTES_REF = "refs/notes/test-certificates/certificates"
DELIMITER = "# --- test-certificate ---"
NAMESPACE = "test-certificate-v1"
SIGNATURE_TABLE = "[certificate.signature]"


def git(checkout: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", checkout, *args], capture_output=True, text=True)


def records(note: str) -> list[str]:
    parts, current = [], None
    for line in note.splitlines():
        if line == DELIMITER:
            if current is not None:
                parts.append("\n".join(current) + "\n")
            current = []
        elif current is not None:
            current.append(line)
    if current is not None:
        parts.append("\n".join(current) + "\n")
    return parts


def signed(payload: str, value: str, key_id: str, public_key: str) -> bool:
    blob = base64.b64decode(value)
    armored = base64.b64encode(blob).decode()
    lines = [armored[i:i + 70] for i in range(0, len(armored), 70)]
    with tempfile.TemporaryDirectory() as tmp:
        signature = Path(tmp) / "sig"
        signature.write_text("-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines)
                             + "\n-----END SSH SIGNATURE-----\n")
        allowed = Path(tmp) / "allowed"
        allowed.write_text(f'{key_id} namespaces="{NAMESPACE}" {public_key}\n')
        done = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", key_id,
                               "-n", NAMESPACE, "-s", str(signature)],
                              input=payload.encode(), capture_output=True)
        return done.returncode == 0


def main() -> int:
    parser = argparse.ArgumentParser()
    for name in ("base", "keys", "checkout", "platform"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--shape", default="platforms", choices=("platforms", "top", "nameless"))
    args = parser.parse_args()
    print("verifying", file=sys.stderr)  # stderr must not break the JSON
    try:
        store = tomllib.loads(Path(args.keys).read_text())
        active = {k["key_id"]: k["public_key"] for k in store.get("key", [])
                  if k.get("status") == "active"}
    except FileNotFoundError:
        active = {}
    tree = git(args.checkout, "rev-parse", "HEAD^{tree}").stdout.strip()
    shown = git(args.checkout, "notes", f"--ref={NOTES_REF}", "show", tree)
    covered: set[str] = set()
    for record in records(shown.stdout if shown.returncode == 0 else ""):
        payload, _, signature = record.partition("\n" + SIGNATURE_TABLE)
        try:
            data = tomllib.loads(record)
        except tomllib.TOMLDecodeError:
            continue
        cert = data.get("certificate", {})
        vcs = cert.get("vcs", {})
        value = cert.get("signature", {}).get("value", "")
        key_id = cert.get("key_id", "")
        if (data.get("schema") == "test-certificate.v1"
                and vcs.get("content") == f"git-tree-sha1:{tree}"
                and cert.get("platform") == args.platform
                and cert.get("result") == "passed"
                and not vcs.get("paths") and vcs.get("untracked") is False
                and key_id in active and value
                and signed(payload.rstrip("\n") + "\n", value, key_id, active[key_id])):
            covered.update(cert.get("targets", []))
    if args.shape == "top":
        print(json.dumps({"skip": sorted(covered)}))
    elif args.shape == "nameless":
        print(json.dumps({"platforms": [{"skip": sorted(covered)}]}))
    else:
        print(json.dumps({"platforms": [{"platform": args.platform,
                                         "skip": sorted(covered)}]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
