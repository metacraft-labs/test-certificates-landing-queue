"""Finding the test certificate that covers a tree.

The gate's check step issues a certificate for the working tree it checked
(the test-certificates standard calls the issuing component a producer).
Before the queue pushes, it requires one that covers exactly the tree it is
about to push: a step can pass while certifying something else, for
example a working tree that a check rewrote. The same lookup lets a gate
retried for the same tree reuse the certificate instead of checking again.

This module reads the standard's **local certificate store** (Transport
§2): two roots per user, each laid out as
``<root>/v1/<algorithm>/<digest>/<payload-hash>.toml``, where
``<algorithm>:<digest>`` is the certificate's content id (Content-Id §1).
For a git repository the id of a commit's content is its tree's object
id, as ``git-tree-sha1:<tree>`` or ``git-tree-sha256:<tree>`` by the
repository's object format (Content-Id §4.1).

A certificate covers the tree here when it is a ``test-certificate.v1``
record, names the target the plug-in declares, says ``passed``, claims
the whole repository (no ``paths``), saw no untracked files, and its
content id is the tree's. Signatures are not checked: the certificate
was issued on the gate host by the step the queue itself ran, so it is
evidence of what that step did, not a claim from elsewhere. Certificates
from other machines are the fast path's business, which verifies them.

The standard is at https://github.com/metacraft-labs/test-certificates-spec
(Standard.md §3, Transport.md §2, Content-Id.md).
"""

from __future__ import annotations

import os
import platform
import re
import tempfile
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from landing_queue import gitcmd

#: The record format this module reads (Standard §3.1, ``schema``).
SCHEMA = "test-certificate.v1"

_DIGEST = re.compile(r"[0-9a-f]+")
_DIGEST_LENGTH = {"git-tree-sha1": 40, "git-tree-sha256": 64}


@dataclass(frozen=True)
class Found:
    """The outcome of a lookup.

    Attributes:
        path: The covering certificate's file, or ``None``.
        searched: The directories searched, for the report.
        problems: Roots that could not be resolved or read, and files that
            could not be parsed; reported, never fatal (Transport §2.4, §5).
    """

    path: Path | None
    searched: tuple[Path, ...] = ()
    problems: tuple[str, ...] = field(default_factory=tuple)


def tree_content_id(checkout: Path, tree: str) -> str:
    """The content id of ``tree`` in the repository at ``checkout``.

    Raises:
        gitcmd.GitError: git failed, or the object format is unknown.
    """
    fmt = gitcmd.git(checkout, "rev-parse", "--show-object-format")
    algorithm = f"git-tree-{fmt}"
    if algorithm not in _DIGEST_LENGTH:
        raise gitcmd.GitError(f"{checkout} uses object format {fmt!r}, which has no content id")
    return f"{algorithm}:{tree}"


def scoped_tree(checkout: Path, tree: str, scope: tuple[str, ...]) -> str:
    """The scoped tree of ``tree`` for ``scope``: the tree holding only the
    in-scope entries, at their full paths (Content-Id §4.1, "Scoped"). A
    scoped certificate names it as its content, and travels keyed by it
    (Transport §3). Computed in a temporary index, as the standard does,
    with literal pathspecs; a scope matching nothing is the empty tree.

    Raises:
        gitcmd.GitError: git failed.
    """
    with tempfile.TemporaryDirectory(prefix="landing-queue-scope-") as tmp:
        env = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
        listed = gitcmd.run(checkout, "--literal-pathspecs", "ls-tree", "-r", "-z",
                            "--full-tree", tree, "--", *scope)
        if listed.returncode != 0:
            raise gitcmd.GitError(f"git ls-tree {tree[:12]} failed: "
                                  f"{gitcmd.text(listed.stderr)}")
        for args, data in ((("read-tree", "--empty"), None),
                           (("update-index", "-z", "--index-info"), listed.stdout)):
            done = gitcmd.run(checkout, *args, input_bytes=data, extra_env=env)
            if done.returncode != 0:
                raise gitcmd.GitError(f"git {args[0]} failed: {gitcmd.text(done.stderr)}")
        return gitcmd.git(checkout, "write-tree", extra_env=env)


def scoped_claim(data: Mapping, content_id: str, scope: tuple[str, ...], what: str
                 ) -> bool | str:
    """Whether a parsed record is a ``test-certificate.v1`` that claims
    exactly ``content_id`` within exactly ``scope`` (Standard §3.2.1), with
    no untracked files there. False when it is another record or another
    claim; a problem line when it is malformed, or names other content."""
    if data.get("schema") != SCHEMA:
        return False
    cert = data.get("certificate")
    if not isinstance(cert, dict):
        return f"{what} has no [certificate] table"
    vcs = cert.get("vcs")
    if not isinstance(vcs, dict) or not isinstance(cert.get("targets"), list):
        return f"{what} lacks targets or [certificate.vcs]"
    paths = vcs.get("paths")
    if not isinstance(paths, list) or sorted(set(paths)) != sorted(scope):
        return False  # another scope's claim
    if vcs.get("content") != content_id:
        return f"{what} names content {vcs.get('content')!r}, not {content_id!r}"
    return vcs.get("untracked") is False


def store_roots(environ: Mapping[str, str] | None = None) -> tuple[list[Path], list[str]]:
    """The user root and the system root of this user's store.

    Returns the roots that resolve, and a problem line for each that does
    not (Transport §2.1). Only absolute values of the variables count.
    """
    env = os.environ if environ is None else environ
    roots: list[Path] = []
    problems: list[str] = []

    def absolute(name: str) -> Path | None:
        value = env.get(name, "")
        if not value:
            return None
        if not os.path.isabs(value):
            problems.append(f"${name} is not an absolute path; ignored")
            return None
        return Path(value)

    user = absolute("TEST_CERTIFICATES_DIR")
    if user is None:
        if platform.system() == "Darwin":
            home = absolute("HOME")
            user = home / "Library" / "Application Support" / "test-certificates" if home else None
        else:
            state = absolute("XDG_STATE_HOME")
            home = absolute("HOME")
            user = (
                state / "test-certificates" if state
                else home / ".local" / "state" / "test-certificates" if home
                else None
            )
    if user is None:
        problems.append("the user root of the certificate store is unresolved")
    else:
        roots.append(user)

    uid = str(os.getuid())
    system = absolute("TEST_CERTIFICATES_SYSTEM_DIR")
    if system is not None:
        roots.append(system / uid)
    elif platform.system() == "Darwin":
        roots.append(Path("/Library/Application Support/test-certificates") / uid)
    else:
        roots.append(Path("/var/lib/test-certificates") / uid)
    return roots, problems


def find_covering(
    content_id: str,
    target: str,
    environ: Mapping[str, str] | None = None,
) -> Found:
    """Look for a certificate covering ``content_id`` for ``target``.

    ``content_id`` must be a ``git-tree-*`` id (:func:`tree_content_id`).
    A missing root or directory means nothing found, never an error.
    """
    algorithm, _, digest = content_id.partition(":")
    if _DIGEST_LENGTH.get(algorithm) != len(digest) or not _DIGEST.fullmatch(digest):
        raise ValueError(f"{content_id!r} is not a git tree content id")
    roots, problems = store_roots(environ)
    searched: list[Path] = []
    for root in roots:
        directory = root / "v1" / algorithm / digest
        searched.append(directory)
        try:
            names = sorted(os.listdir(directory))
        except FileNotFoundError:
            continue
        except OSError as error:
            problems.append(f"cannot read {directory}: {error}")
            continue
        for name in names:
            if name.startswith(".") or not name.endswith(".toml"):
                continue
            path = directory / name
            verdict = _covers(path, content_id, target)
            if verdict is True:
                return Found(path, tuple(searched), tuple(problems))
            if isinstance(verdict, str):
                problems.append(verdict)
    return Found(None, tuple(searched), tuple(problems))


def _covers(path: Path, content_id: str, target: str) -> bool | str:
    """True when the file covers; False when it does not; a problem line
    when it cannot be read as a certificate."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        return f"cannot read certificate {path}: {error}"
    # Transport §2.4: a record whose content does not match its directory
    # is reported and ignored.
    verdict = whole_tree_claim(data, content_id, f"certificate {path}", "its directory's")
    if verdict is not True:
        return verdict
    cert = data["certificate"]
    return target in cert["targets"] and cert.get("result") == "passed"


def whole_tree_claim(data: Mapping, content_id: str, what: str,
                     where: str | None = None) -> bool | str:
    """Whether a parsed record is a ``test-certificate.v1`` that claims
    exactly ``content_id`` as a whole: no ``paths`` scope, and no untracked
    files (Standard §3.2). False when it is another record or another
    claim; a problem line when it is malformed, or names other content
    than the place it was found under (Transport §2.4, §3), which
    ``where`` names in that line.
    """
    if data.get("schema") != SCHEMA:
        return False
    cert = data.get("certificate")
    if not isinstance(cert, dict):
        return f"{what} has no [certificate] table"
    vcs = cert.get("vcs")
    targets = cert.get("targets")
    if not isinstance(vcs, dict) or not isinstance(targets, list):
        return f"{what} lacks targets or [certificate.vcs]"
    if vcs.get("content") != content_id:
        return f"{what} names content {vcs.get('content')!r}, not {where or repr(content_id)}"
    return not vcs.get("paths") and vcs.get("untracked") is False
