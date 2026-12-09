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
       [--shape=platforms|top|nameless] [--scope=PATH,PATH...]

It reads the notes on ``HEAD^{tree}`` in ``DIR``
(``refs/notes/test-certificates/certificates``), and counts a record when:
it is a ``test-certificate.v1`` naming that tree's content, the platform
``P``, ``result = "passed"``, no ``paths`` scope and ``untracked = false``,
and it is signed (``ssh-keygen -Y verify``, namespace
``test-certificate-v1``, Standard §6.1) by a key ``active`` in ``STORE``.
It prints ``{"platforms": [{"platform": P, "skip": [targets...]}]}`` and
exits 0, as a plan does for any verdict. With ``--scope``, it also reads the
notes on ``HEAD``'s scoped tree for that scope (Content-Id §4.1), and counts a
record there that claims exactly that scope and scoped tree (a docs
certificate). ``--shape=top`` prints a top-level
``{"skip": [...]}`` instead (a plan naming no platform), and
``--shape=nameless`` a platform entry without its name.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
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
    parser.add_argument("--scope", default="")
    parser.add_argument("--docs-target", default="docs")
    args = parser.parse_args()
    print("verifying", file=sys.stderr)  # stderr must not break the JSON
    try:
        store = tomllib.loads(Path(args.keys).read_text())
        active = {k["key_id"]: k["public_key"] for k in store.get("key", [])
                  if k.get("status") == "active"}
    except FileNotFoundError:
        active = {}
    tree = git(args.checkout, "rev-parse", "HEAD^{tree}").stdout.strip()
    scope = sorted(path for path in args.scope.split(",") if path)
    places: list[tuple[str, list[str] | None]] = [(tree, None)]
    if scope:
        places.append((scoped_tree(args.checkout, tree, scope), scope))
    covered: set[str] = set()
    for place, paths in places:
        covered |= judge(args, active, place, paths)
    if args.shape == "top":
        print(json.dumps({"skip": sorted(covered)}))
    elif args.shape == "nameless":
        print(json.dumps({"platforms": [{"skip": sorted(covered)}]}))
    else:
        print(json.dumps({"platforms": [{"platform": args.platform,
                                         "skip": sorted(covered)}]}))
    return 0


def scoped_tree(checkout: str, tree: str, scope: list[str]) -> str:
    """The tree holding only ``scope``'s entries of ``tree`` (Content-Id
    §4.1), made in a temporary index."""
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(tmp) / "index")}
        listed = subprocess.run(["git", "-C", checkout, "--literal-pathspecs", "ls-tree", "-r",
                                 "-z", "--full-tree", tree, "--", *scope],
                                capture_output=True, check=True)
        subprocess.run(["git", "-C", checkout, "read-tree", "--empty"], env=env, check=True)
        subprocess.run(["git", "-C", checkout, "update-index", "-z", "--index-info"],
                       input=listed.stdout, env=env, check=True)
        return subprocess.run(["git", "-C", checkout, "write-tree"], env=env, check=True,
                              capture_output=True, text=True).stdout.strip()


def judge(args, active: dict, tree: str, paths: list[str] | None) -> set[str]:
    """The targets the records in the note on ``tree`` cover: whole-tree
    records when ``paths`` is ``None``, else records scoped to exactly
    ``paths``."""
    shown = git(args.checkout, "notes", f"--ref={NOTES_REF}", "show", tree)
    covered: set[str] = set()
    for record in records(shown.stdout if shown.returncode == 0 else ""):
        payload, _, _signature = record.partition("\n" + SIGNATURE_TABLE)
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
                and sorted(vcs.get("paths") or []) == (paths or [])
                and vcs.get("untracked") is False
                and key_id in active and value
                and signed(payload.rstrip("\n") + "\n", value, key_id, active[key_id])):
            # A scoped record vouches only for the docs target: a docs
            # certificate naming another target covers nothing else.
            covered.update(target for target in cert.get("targets", [])
                           if paths is None or target == args.docs_target)
    return covered


if __name__ == "__main__":
    sys.exit(main())
