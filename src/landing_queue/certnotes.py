"""Certificates carried in git notes, for the certificate fast path.

A contributor's push carries the certificates for the trees it introduces
in a notes ref, ``refs/notes/test-certificates/certificates``, keyed by
the certified tree (the test-certificates standard, Transport §3). The
queue reads them there to decide whether a candidate can land without
running its checks.

Three steps, each its own function:

:func:`fetch`
    Notes are not fetched by default, so the queue fetches the ref from
    the landing repository's remote before each round, into a private ref
    (:data:`FETCHED_REF`). A remote without the ref has no certificates,
    which is not an error.
:func:`whole_tree_records`
    The records in the note on one tree, split as Transport §3.1 frames
    them, keeping only those that claim the whole tree: a scoped record
    (``vcs.paths``) or one that reports untracked files is dropped,
    because the queue's own gate refuses untracked files and an owner's
    certificate is held to the same standard. Signatures are not judged
    here; that is the verifier's work.
:func:`publish`
    The verifier reads the notes ref of the checkout it is pointed at. The
    queue therefore makes that ref, in the gate checkout, a notes commit
    holding only the kept records for that one tree, so the verifier sees
    nothing else.

The standard is at https://github.com/metacraft-labs/test-certificates-spec
(Transport.md §3, §3.1; Standard.md §3.2).
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.certificates import scoped_claim, tree_content_id, whole_tree_claim

#: The notes ref certificates travel in (Transport §3, the reference
#: tooling's vendor).
NOTES_REF = "refs/notes/test-certificates/certificates"

#: Where the queue keeps what it fetched of the remote's notes; under
#: ``refs/notes/`` so git's notes commands read it.
FETCHED_REF = "refs/notes/landing-queue/fetched"

#: The line that precedes every record in a note (Transport §3.1).
DELIMITER = "# --- test-certificate ---"

#: How long one fetch may take, in seconds.
FETCH_TIMEOUT = 120.0


@dataclass(frozen=True)
class Records:
    """What a tree's note holds that the fast path can use.

    Attributes:
        records: Each kept record's text, exactly as framed in the note
            (canonical payload, then its signature table), without the
            delimiter.
        problems: Records that could not be parsed, or that name another
            tree; reported, never fatal.
    """

    records: tuple[str, ...]
    problems: tuple[str, ...] = ()


def fetch(checkout: Path, remote: str) -> bool:
    """Fetch the remote's certificate notes into :data:`FETCHED_REF`.

    Returns False when the remote has no notes ref (and the private ref is
    then removed, so stale notes are never read).

    Raises:
        gitcmd.GitError: the remote could not be read.
    """
    listed = gitcmd.run(checkout, "ls-remote", "--refs", "--end-of-options", remote, NOTES_REF,
                        timeout=FETCH_TIMEOUT)
    if listed.returncode != 0:
        raise gitcmd.GitError(f"git ls-remote {remote} failed: {gitcmd.text(listed.stderr)}")
    if not gitcmd.text(listed.stdout).strip():
        gitcmd.run(checkout, "update-ref", "-d", FETCHED_REF)
        return False
    done = gitcmd.run(checkout, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                      "--end-of-options", remote, f"+{NOTES_REF}:{FETCHED_REF}",
                      timeout=FETCH_TIMEOUT)
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot fetch {NOTES_REF} from {remote}: "
                              f"{gitcmd.text(done.stderr)}")
    return True


def whole_tree_records(checkout: Path, tree: str, ref: str = FETCHED_REF) -> Records:
    """The records in ``ref``'s note on ``tree`` that claim the whole tree.

    Raises:
        gitcmd.GitError: git failed (a missing note is no records).
    """
    content_id = tree_content_id(checkout, tree)
    return _records(checkout, tree, ref,
                    lambda data, what: whole_tree_claim(data, content_id, what))


def scoped_records(checkout: Path, scoped: str, scope: tuple[str, ...],
                   ref: str = FETCHED_REF) -> Records:
    """The records in ``ref``'s note on ``scoped``, a scoped tree
    (:func:`certificates.scoped_tree`), that claim it within ``scope``: a
    scoped certificate travels keyed by its scoped tree (Transport §3).

    Raises:
        gitcmd.GitError: git failed (a missing note is no records).
    """
    content_id = tree_content_id(checkout, scoped)
    return _records(checkout, scoped, ref,
                    lambda data, what: scoped_claim(data, content_id, scope, what))


def _records(checkout: Path, tree: str, ref: str, claim) -> Records:
    if gitcmd.run(checkout, "rev-parse", "--verify", "--quiet", ref).returncode != 0:
        return Records(())
    shown = gitcmd.run(checkout, "notes", f"--ref={ref}", "show", tree)
    if shown.returncode != 0:
        return Records(())
    kept: list[str] = []
    problems: list[str] = []
    for index, record in enumerate(split(gitcmd.text(shown.stdout))):
        what = f"record {index + 1} of the note on {tree[:12]}"
        try:
            data = tomllib.loads(record)
        except tomllib.TOMLDecodeError as error:
            problems.append(f"{what} is not valid TOML: {error}")
            continue
        verdict = claim(data, what)
        if verdict is True:
            kept.append(record)
        elif isinstance(verdict, str):
            problems.append(verdict)
    return Records(tuple(kept), tuple(problems))


def split(note: str) -> list[str]:
    """A note's records, as Transport §3.1 frames them: each preceded by
    :data:`DELIMITER` on a line of its own. Text before the first
    delimiter is not a record."""
    records: list[str] = []
    current: list[str] | None = None
    for line in note.splitlines():
        if line == DELIMITER:
            if current is not None:
                records.append("\n".join(current).strip("\n") + "\n")
            current = []
        elif current is not None:
            current.append(line)
    if current is not None:
        records.append("\n".join(current).strip("\n") + "\n")
    return [record for record in records if record.strip()]


def publish(checkout: Path, tree: str, records: tuple[str, ...]) -> None:
    """Make the checkout's :data:`NOTES_REF` hold only ``records``, on
    ``tree``; with no records, the ref is removed.

    Raises:
        gitcmd.GitError: git failed.
    """
    gitcmd.run(checkout, "update-ref", "-d", NOTES_REF)
    if not records:
        return
    note = "".join(f"{DELIMITER}\n{record}" for record in records)
    # --no-stripspace: the records' bytes are signed payloads, and git's
    # default clean-up of a note's text would change them.
    done = gitcmd.run(checkout, "notes", f"--ref={NOTES_REF}", "add", "--force",
                      "--no-stripspace", "-F", "-",
                      tree, input_bytes=note.encode("utf-8"),
                      extra_env=gitcmd.commit_identity_env(checkout))
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot write the notes for {tree[:12]}: "
                              f"{gitcmd.text(done.stderr)}")


__all__ = ["DELIMITER", "FETCHED_REF", "NOTES_REF", "Records", "fetch", "publish",
           "scoped_records", "split", "whole_tree_records"]
