"""Bounce records: why a snapshot did not land, kept where its author can read it.

The queue never fixes a candidate. It hands the snapshot back to the
session that wrote it, with everything that session needs to fix it
(policy "Bounces Go to the Author"). That goes into a **record in the
record store**, ``landing/<repo>/bounces/<branch>/<snapshot>.toml``, not
only into a log on the gate host, because a session on another machine
cannot read the gate host's files. A short notice then points the session
at the record (:mod:`landing_queue.notices`).

A record names the branch, the snapshot, the reason, the landing tip it
was tried against and their merge base, and carries the evidence for its
reason, each capped at :data:`TEXT_LINES` lines and :data:`TEXT_BYTES`
bytes:

=========================  ==================================================
``conflict``               The conflicting paths, and git's conflict
                           messages and hunks (``hunks``).
``red``,                   The tree the gate ran on (``gate_tip``), the
``gate-timeout``,          diagnostics the plug-in's patterns find in the
``no-verdict``             gate's log, the end of the gate's output and the
                           remote's lines, the refusing hook, and the log's
                           path on the gate host (``log``, ``gate_host``);
                           for a candidate blamed by its diagnostics, the
                           failing paths only it changed.
``R1``, ``R2``, ``R3``     The rule it broke, in ``detail``.
``unpublished-submodule``  The submodule paths at fault.
=========================  ==================================================

``submodule-unreadable``, ``gate-error`` and ``regeneration-failed`` are
the reasons for a postponed snapshot the run loop gives up on, and for a
generator that fails on a candidate; their records carry ``detail`` and
whatever evidence the caller has.

**One record per snapshot.** R1 makes each pushed snapshot new, so a
snapshot is bounced once. A record that already exists is kept as it is
(:func:`write_record`): after a restart the queue may report a round
twice, and the first record is the one the session was told about.

Each record is written by compare-and-swap, as every store file is; a
branch named like a record's directory (``x/<snapshot>.toml/y``) cannot
have records, the store's one-file-per-name limit.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, fields
from datetime import datetime
from typing import Any

from landing_queue.attribution import read_log
from landing_queue.batch import LeftOut, Postponed, cap_lines
from landing_queue.checks import is_check_name
from landing_queue.collect import Ineligible
from landing_queue.gate import GateOutcome
from landing_queue.landing import Bounce
from landing_queue.notices import escape_unsafe, one_line
from landing_queue.refnames import is_branch_name, is_commit_id, is_repo_name
from landing_queue.store import RecordStore, StoreError
from landing_queue.tomltext import toml_string, utc_timestamp

SCHEMA = "landing-queue.bounce.v1"

#: Every reason the queue itself gives. A record may also give the name of
#: a plug-in's candidate check (Q14; :func:`checks.is_check_name`).
REASONS = (
    "conflict", "red", "gate-timeout", "no-verdict", "R1", "R2", "R3",
    "unpublished-submodule", "submodule-unreadable", "gate-error", "regeneration-failed",
)

#: The cap on each block of evidence (Q5), in lines and in bytes (UTF-8).
TEXT_LINES = 200
TEXT_BYTES = 16 * 1024

#: The longest ``detail``, in characters.
DETAIL_CHARS = 1000

_TEXT_FIELDS = ("paths", "hunks", "diagnostics", "output", "remote_output")
_OPTIONAL_IDS = ("tried_against", "merge_base", "gate_tip")
_OPTIONAL_TEXT = ("hook", "log", "gate_host")


class BounceError(Exception):
    """A record cannot be named, read or written."""


@dataclass(frozen=True)
class BounceRecord:
    """One bounce, as the store keeps it. See the module notes.

    Attributes:
        repo, branch, snapshot: The bounced snapshot.
        reason: One of :data:`REASONS`, or a candidate check's name.
        detail: One line saying what went wrong.
        tried_against: The tip the snapshot was merged onto or checked
            against (the landing tip, or the batch merge before it).
        bounced_at: When, in UTC, ISO 8601.
        session: The registry's ``session`` the notice went to; empty when
            the branch has none.
        merge_base: The merge base of ``tried_against`` and the snapshot.
        gate_tip: The tree the gate ran on, for a gate's bounce.
        paths: The paths at fault. Capped like the evidence, so when it
            is cut its last entry says how many were left out.
        hunks: For a conflict: git's messages and the conflict hunks.
        diagnostics: For a gate's bounce: the log lines the plug-in's
            diagnostic patterns match.
        output: The end of the gate's output, or a candidate check's output.
        remote_output: The remote's ``remote:`` lines.
        hook: The refusing hook, when the plug-in's patterns named it.
        log: The gate log's path on ``gate_host``.
        gate_host: The host the gate ran on.
        instruction: What the author does next.
    """

    repo: str
    branch: str
    snapshot: str
    reason: str
    detail: str
    tried_against: str | None
    bounced_at: str
    session: str = ""
    merge_base: str | None = None
    gate_tip: str | None = None
    paths: tuple[str, ...] = ()
    hunks: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()
    output: tuple[str, ...] = ()
    remote_output: tuple[str, ...] = ()
    hook: str | None = None
    log: str | None = None
    gate_host: str | None = None
    instruction: str = ""
    schema: str = SCHEMA


def record_path(repo: str, branch: str, snapshot: str) -> str:
    """The record's path in the store.

    Raises:
        BounceError: a name the store cannot hold.
    """
    if not is_repo_name(repo):
        raise BounceError(f"{repo!r} is not a repository name")
    if not is_branch_name(branch):
        raise BounceError(f"{branch!r} is not a branch name")
    if not is_commit_id(snapshot):
        raise BounceError(f"{snapshot!r} is not a full commit id")
    return f"landing/{repo}/bounces/{branch}/{snapshot}.toml"


def instruction(reason: str, landing_branch: str) -> str:
    """What the author of a snapshot bounced for ``reason`` does next."""
    merge = f"merge origin/{landing_branch} into your branch"
    return {
        "conflict": f"{merge}, resolve the conflicts, and push again",
        "R1": "push a tip that contains your previous snapshot: never rebase or force-push "
              "a registered branch",
        "R2": f"{merge}: it must contain the merge that landed your previous snapshot; "
              "then push again",
        "R3": f"{merge} for a fresh base, and push again",
        "red": f"fix it on your branch ({merge} first if the failure is in code from "
               f"{landing_branch}), and push again",
        "no-verdict": "the gate gave no verdict on this snapshot twice, with another landing "
                      "in between: it was killed, ran out of memory or failed outside the "
                      "checks; make sure the change does not exhaust memory or hang the "
                      "checks, then push again, and ask the queue's owner if the cause is the "
                      "gate host",
        "gate-timeout": "the gate did not finish twice: make the change cheaper to check, or "
                        "ask the queue's owner, then push again",
        "unpublished-submodule": "push the submodule commits to their own remotes first, "
                                 "then push again",
        "submodule-unreadable": "make the submodule's remote readable, or fix its url, and "
                                "push again",
        "gate-error": f"git failed on this snapshot: check it, {merge}, and push again",
        "regeneration-failed": f"{merge}, run the project's generator, fix what breaks it, "
                               "and push again",
    }.get(reason, f"the project's candidate check {reason!r} refused it: fix what its output "
                  f"in this record reports ({merge} first if it names code from "
                  f"{landing_branch}), and push again")


def from_ineligible(
    repo: str, item: Ineligible, landing_branch: str, landing_tip: str | None,
    merge_base: str | None, session: str, now: datetime,
) -> BounceRecord:
    """The record for a snapshot that broke R1, R2 or R3."""
    return _capped(BounceRecord(
        repo=repo, branch=item.branch, snapshot=item.snapshot, reason=item.rule,
        detail=item.reason, tried_against=landing_tip, bounced_at=utc_timestamp(now),
        session=session, merge_base=merge_base,
        instruction=instruction(item.rule, landing_branch),
    ))


def from_left_out(
    repo: str, item: LeftOut, landing_branch: str, session: str, now: datetime,
) -> BounceRecord:
    """The record for a snapshot a batch left out: a conflict, or an
    unpublished submodule."""
    return _capped(BounceRecord(
        repo=repo, branch=item.branch, snapshot=item.snapshot, reason=item.reason,
        detail=item.detail, tried_against=item.tip or None, bounced_at=utc_timestamp(now),
        session=session, merge_base=item.merge_base, paths=item.paths, hunks=item.hunks,
        output=item.output, instruction=instruction(item.reason, landing_branch),
    ))


def from_gate(
    repo: str, bounce: Bounce, landing_branch: str, session: str, now: datetime,
    diagnostics: Sequence[str] = (), merge_base: str | None = None,
    gate_host: str | None = None,
) -> BounceRecord:
    """The record for a snapshot its gate bounced (``red``, ``gate-timeout``,
    or ``no-verdict`` after two gates gave no verdict).

    ``diagnostics`` are the plug-in's patterns: each log line one of them
    matches is evidence. The log is read where the gate wrote it (its
    end, as attribution reads it); when it cannot be read, the outcome's
    own last lines are searched instead.
    """
    outcome: GateOutcome = bounce.outcome
    candidate = bounce.candidate
    detail = outcome.message or f"the gate ended {outcome.kind} ({outcome.detail})"
    return _capped(BounceRecord(
        repo=repo, branch=candidate.branch, snapshot=candidate.snapshot, reason=bounce.reason,
        detail=detail, tried_against=bounce.base or None, bounced_at=utc_timestamp(now),
        session=session, merge_base=merge_base, gate_tip=bounce.tip or None,
        paths=bounce.paths,
        diagnostics=diagnostic_lines(read_log(outcome.log, outcome.lines), diagnostics),
        output=outcome.lines, remote_output=outcome.remote_lines, hook=outcome.hook,
        log=outcome.log, gate_host=gate_host,
        instruction=instruction(bounce.reason, landing_branch),
    ))


def from_postponed(
    repo: str, item: Postponed, reason: str, landing_branch: str, landing_tip: str | None,
    session: str, now: datetime, waited: int,
) -> BounceRecord:
    """The record for a snapshot postponed too long (``submodule-unreadable``
    or ``gate-error``), with the last error."""
    return _capped(BounceRecord(
        repo=repo, branch=item.branch, snapshot=item.snapshot, reason=reason,
        detail=f"postponed for {waited // 60} min, then bounced: {item.detail}",
        tried_against=landing_tip, bounced_at=utc_timestamp(now), session=session,
        instruction=instruction(reason, landing_branch),
    ))


def diagnostic_lines(log: str, patterns: Sequence[str]) -> tuple[str, ...]:
    """Each line of ``log`` that one of ``patterns`` matches, once, in order."""
    found: dict[str, None] = {}
    for line in log.splitlines():
        if any(re.search(pattern, line) for pattern in patterns):
            found.setdefault(line.rstrip(), None)
    return tuple(found)


def _encodable(text: str) -> str:
    """``text`` as a record keeps it: a lone surrogate (a byte of a log that
    was not UTF-8, as :func:`attribution.read_log` decodes it) written as
    ``\\udcXX``, so the record always encodes as UTF-8, and each control
    character escaped (:func:`notices.escape_unsafe`, tabs kept), so a
    terminal showing the record acts on none, and the caps count about
    what the file holds (TOML would write each as six bytes)."""
    return "\t".join(escape_unsafe(part) for part in _utf8(text).split("\t"))


def _utf8(text: str) -> str:
    """``text`` with each lone surrogate written as ``\\udcXX``."""
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _capped(record: BounceRecord) -> BounceRecord:
    """The record with its detail one line and its evidence capped."""
    detail = one_line(_utf8(record.detail), DETAIL_CHARS) or f"bounced ({record.reason})"
    changes: dict[str, Any] = {"detail": detail}
    for name in _TEXT_FIELDS:
        changes[name] = cap_lines([_encodable(line) for line in getattr(record, name)],
                                  TEXT_LINES, TEXT_BYTES)
    for name in ("session", "instruction", *_OPTIONAL_TEXT):
        value = getattr(record, name)
        if value is not None:
            changes[name] = _encodable(value)
    values = {f.name: getattr(record, f.name) for f in fields(record)}
    values.update(changes)
    return BounceRecord(**values)


def serialize_record(record: BounceRecord) -> str:
    """The record's file text, capped first (TOML 1.0).

    Raises:
        BounceError: the record is one :func:`parse_record` would refuse
            (an unknown reason, a commit id that is not one); it is never
            written, so the store holds no record its readers cannot read.
    """
    record = _capped(record)
    lines = [f"schema = {toml_string(record.schema)}"]
    for name in ("repo", "branch", "snapshot", "reason", "detail", "bounced_at", "session"):
        lines.append(f"{name} = {toml_string(getattr(record, name))}")
    for name in (*_OPTIONAL_IDS, *_OPTIONAL_TEXT):
        value = getattr(record, name)
        if value is not None:
            lines.append(f"{name} = {toml_string(value)}")
    lines.append(f"instruction = {toml_string(record.instruction)}")
    for name in _TEXT_FIELDS:
        values = getattr(record, name)
        if values:
            lines.append(f"{name} = [")
            lines += [f"  {toml_string(value)}," for value in values]
            lines.append("]")
    text = "\n".join(lines) + "\n"
    parse_record(text)
    return text


def parse_record(text: str) -> BounceRecord:
    """Validate the text of a record file.

    Raises:
        BounceError: naming the first problem.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise BounceError(f"not valid TOML: {error}") from error
    if data.get("schema") != SCHEMA:
        raise BounceError(f"schema {data.get('schema')!r} is not {SCHEMA}")
    values: dict[str, Any] = {}
    for name in ("repo", "branch", "snapshot", "reason", "detail", "bounced_at"):
        value = data.get(name)
        if not isinstance(value, str) or not value:
            raise BounceError(f"{name} is required and must be a string")
        values[name] = value
    if not is_commit_id(values["snapshot"]):
        raise BounceError("snapshot must be a full commit id")
    if values["reason"] not in REASONS and not is_check_name(values["reason"]):
        raise BounceError(f"reason {values['reason']!r} is not one of {', '.join(REASONS)}, "
                          "nor a candidate check's name")
    for name in ("session", "instruction"):
        value = data.get(name, "")
        if not isinstance(value, str):
            raise BounceError(f"{name} must be a string")
        values[name] = value
    for name in (*_OPTIONAL_IDS, *_OPTIONAL_TEXT):
        value = data.get(name)
        if value is not None and not isinstance(value, str):
            raise BounceError(f"{name} must be a string")
        if name in _OPTIONAL_IDS and value is not None and not is_commit_id(value):
            raise BounceError(f"{name} must be a full commit id")
        values[name] = value
    for name in _TEXT_FIELDS:
        value = data.get(name, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise BounceError(f"{name} must be a list of strings")
        values[name] = tuple(value)
    return BounceRecord(**values)


def write_record(store: RecordStore, record: BounceRecord) -> BounceRecord:
    """Write the record, unless the snapshot already has one; return the
    record the store holds.

    Raises:
        BounceError: the record cannot be named, or the store cannot be
            written, or holds an unreadable record at that path.
    """
    path = record_path(record.repo, record.branch, record.snapshot)
    record = _capped(record)
    kept: list[BounceRecord] = []

    def edit(old: bytes | None) -> bytes | None:
        kept.clear()
        if old is not None:
            kept.append(_decode(old, path))
            return old
        kept.append(record)
        return serialize_record(record).encode("utf-8")

    try:
        store.update(path, edit, f"landing: bounce {record.repo} {record.branch} "
                                 f"{record.snapshot[:12]} ({record.reason})")
    except StoreError as error:
        raise BounceError(f"cannot write {path}: {error}") from error
    return kept[-1]


def read_records(store: RecordStore, repo: str, branch: str) -> list[BounceRecord]:
    """The branch's bounce records, by snapshot id, from one fetch of the store.

    Raises:
        BounceError: a name is not acceptable, or a record is unreadable.
    """
    prefix = record_path(repo, branch, "0" * 40).rsplit("/", 1)[0] + "/"
    found = []
    with store.snapshot() as snap:
        for path in sorted(snap.list(prefix.rstrip("/"))):
            name = path[len(prefix):]
            # Only this branch's own records, not those of a branch below
            # it ("feat" and "feat/x").
            if "/" in name or not name.endswith(".toml"):
                continue
            found.append(_decode(snap.read(path) or b"", path))
    return found


def _decode(data: bytes, path: str) -> BounceRecord:
    try:
        return parse_record(data.decode("utf-8"))
    except (UnicodeDecodeError, BounceError) as error:
        raise BounceError(f"{path}: {error}") from error


__all__ = ["BounceError", "BounceRecord", "DETAIL_CHARS", "REASONS", "SCHEMA", "TEXT_BYTES",
           "TEXT_LINES", "diagnostic_lines", "from_gate", "from_ineligible", "from_left_out",
           "from_postponed",
           "instruction", "parse_record", "read_records", "record_path", "serialize_record",
           "write_record"]
