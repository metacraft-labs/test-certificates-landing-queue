"""The branch registry: which branches the queue lands, and for whom.

One file per registered branch, ``landing/<repo>/branches/<branch>.toml``
in the record store (:mod:`landing_queue.store`). Its fields:

=================  =========================================================
``repo``, ``branch``  The branch on the project's remote that a session pushes.
``target``         The landing branch.
``session``        Where bounces go, as ``<host>:<window>@<manager>``.
``registered_at``, ``registered_by``  Audit; the time in UTC, ISO 8601.
``state``          ``active`` until the session ends, then ``closed``.
``closed_tip``     Set on close: the branch's tip on the remote at that
                   moment, which is still landed or bounced. A push after
                   the close is not a landing request.
``last_landed``    Written by the queue: the last landed snapshot, the
                   landing branch's merge commit that landed it, and when.
``schema``         Which format the file is in (below).
=================  =========================================================

Two formats are read. This one, ``landing-queue.branch.v1``, keeps
``last_landed`` as a table. agent-harbor's queue writes
``agent-harbor.landing.branch.v1``, with flat ``last_landed_snapshot``,
``last_landed_merge`` and ``last_landed_at`` keys; an entry read in that
format is written back in it, so both queues keep reading it while
agent-harbor adopts this one, and R2 is never lost to a format change.

Each field has one writer: whoever registers a branch writes every field
but ``last_landed``, and the queue writes only ``last_landed``. Every write
is a compare-and-swap that re-reads the file and changes only its writer's
fields, so no writer restores a value another one changed. Keys this
version does not know are kept as they are.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, replace
from datetime import date, datetime, time, timezone
from typing import Any

from landing_queue.refnames import is_branch_name, is_commit_id, is_repo_name
from landing_queue.store import RecordStore

STATES = ("active", "closed")

#: This format's schema name, and agent-harbor's, which is also read.
SCHEMA = "landing-queue.branch.v1"
AGENT_HARBOR_SCHEMA = "agent-harbor.landing.branch.v1"
_SCHEMAS = (SCHEMA, AGENT_HARBOR_SCHEMA)
_FLAT_LANDED = ("last_landed_snapshot", "last_landed_merge", "last_landed_at")

_LAUNCHER_KEYS = ("repo", "branch", "target", "session", "registered_at", "registered_by", "state")


class RegistryError(Exception):
    """A registry entry is missing or invalid, or a name is not acceptable."""


@dataclass(frozen=True)
class BranchEntry:
    """One registered branch. See the module docstring for the fields."""

    repo: str
    branch: str
    target: str
    session: str
    registered_at: str
    registered_by: str
    state: str
    closed_tip: str | None = None
    last_landed: tuple[str, str] | None = None
    last_landed_at: Any = None
    schema: str = SCHEMA
    extra: tuple[tuple[str, Any], ...] = field(default=(), compare=False)


def entry_path(repo: str, branch: str) -> str:
    """The entry's path in the record store."""
    _check_names(repo, branch)
    return f"landing/{repo}/branches/{branch}.toml"


def register(
    store: RecordStore,
    repo: str,
    branch: str,
    session: str,
    registered_by: str,
    now: datetime,
    target: str = "agents",
) -> None:
    """Register a branch, or re-register it: it becomes ``active`` again.

    The queue's ``last_landed`` is kept, so R1 and R2 still apply to the
    branch's next snapshot.
    """
    _check_names(repo, branch)
    if not is_branch_name(target):
        raise RegistryError(f"{target!r} is not a branch name")
    for name, value in (("session", session), ("registered_by", registered_by)):
        if not value:
            raise RegistryError(f"{name} must not be empty")

    def edit(old: BranchEntry | None) -> BranchEntry:
        new = BranchEntry(
            repo=repo, branch=branch, target=target, session=session,
            registered_at=_timestamp(now), registered_by=registered_by, state="active",
        )
        if old is None:
            return new
        return replace(old, **{key: getattr(new, key) for key in _LAUNCHER_KEYS}, closed_tip=None)

    _update(store, repo, branch, edit, f"landing: register {repo} {branch}")


def close(store: RecordStore, repo: str, branch: str, tip: str | None) -> None:
    """Close a branch, recording its tip on the remote at this moment.

    ``tip`` is None when the remote no longer has the branch: the entry is
    closed with nothing left to land. Closing a branch that is already
    closed changes nothing: its first closing tip is the one still landed
    or bounced, and a push after the close is not a landing request.
    """
    if tip is not None and not is_commit_id(tip):
        raise RegistryError(f"{tip!r} is not a full commit id")

    def edit(old: BranchEntry | None) -> BranchEntry:
        current = _existing(old, repo, branch)
        if current.state == "closed":
            return current
        return replace(current, state="closed", closed_tip=tip)

    _update(store, repo, branch, edit, f"landing: close {repo} {branch}")


def record_landing(
    store: RecordStore, repo: str, branch: str, snapshot: str, merge: str, now: datetime
) -> None:
    """The queue's write: the snapshot it landed, the merge that landed it, and when."""
    for value in (snapshot, merge):
        if not is_commit_id(value):
            raise RegistryError(f"{value!r} is not a full commit id")
    _update(
        store, repo, branch,
        lambda old: replace(
            _existing(old, repo, branch), last_landed=(snapshot, merge), last_landed_at=_timestamp(now)
        ),
        f"landing: {repo} {branch} landed {snapshot[:12]}",
    )


def entry(store: RecordStore, repo: str, branch: str) -> BranchEntry | None:
    """The branch's entry, or None if it is not registered."""
    data = store.read(entry_path(repo, branch))
    return None if data is None else _decode(data, repo, branch)


def entries(store: RecordStore, repo: str) -> tuple[list[BranchEntry], list[tuple[str, str]]]:
    """Every registered branch of one repository, from one fetch of the store.

    Returns the readable entries, and for each entry that cannot be read
    its path and the error. One bad file never hides the others: the queue
    reports it and lands the rest.
    """
    if not is_repo_name(repo):
        raise RegistryError(f"{repo!r} is not a repository name")
    prefix = f"landing/{repo}/branches/"
    found, bad = [], []
    with store.snapshot() as snap:
        for path in snap.list(prefix.rstrip("/")):
            if not path.endswith(".toml"):
                continue
            branch = path[len(prefix):-len(".toml")]
            try:
                found.append(_decode(snap.read(path) or b"", repo, branch))
            except RegistryError as error:
                bad.append((path, str(error)))
    return found, bad


def parse_entry(text: str) -> BranchEntry:
    """Validate the text of an entry file."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise RegistryError(f"not valid TOML: {error}") from error
    values = {}
    for key in _LAUNCHER_KEYS:
        value = data.pop(key, None)
        if not isinstance(value, str):
            raise RegistryError(f"{key} is required and must be a string")
        values[key] = value
    if values["state"] not in STATES:
        raise RegistryError(f"state must be one of {', '.join(STATES)}, not {values['state']!r}")
    closed_tip = data.pop("closed_tip", None)
    if closed_tip is not None and not (isinstance(closed_tip, str) and is_commit_id(closed_tip)):
        raise RegistryError("closed_tip must be a full commit id")
    schema = data.pop("schema", SCHEMA)
    if schema not in _SCHEMAS:
        raise RegistryError(f"schema {schema!r} is not one this version reads ({', '.join(_SCHEMAS)})")
    if schema == AGENT_HARBOR_SCHEMA:
        landed = {
            key.removeprefix("last_landed_"): data.pop(key) for key in _FLAT_LANDED if key in data
        } or None
    else:
        landed = data.pop("last_landed", None)
    last_landed, last_landed_at = _parse_landed(landed)
    extra = list(data.items())
    return BranchEntry(
        **values, closed_tip=closed_tip, last_landed=last_landed, last_landed_at=last_landed_at,
        schema=schema, extra=tuple(extra),
    )


def _parse_landed(landed: Any) -> tuple[tuple[str, str] | None, str | None]:
    if landed is None:
        return None, None
    if not isinstance(landed, dict) or not set(landed) <= {"snapshot", "merge", "at"}:
        raise RegistryError("last_landed may hold only a snapshot, a merge and a time")
    snapshot, merge, at = landed.get("snapshot"), landed.get("merge"), landed.get("at")
    if not (isinstance(snapshot, str) and isinstance(merge, str) and is_commit_id(snapshot) and is_commit_id(merge)):
        raise RegistryError("last_landed must hold a snapshot and a merge commit id")
    # A string here, or a TOML date-time in agent-harbor's files: kept as
    # read, so a rewrite does not change its type.
    return (snapshot, merge), at


def serialize_entry(item: BranchEntry) -> str:
    """The entry's file text (TOML 1.0, https://toml.io/en/v1.0.0)."""
    lines = [f"schema = {_toml_string(item.schema)}"]
    lines += [f"{key} = {_toml_string(getattr(item, key))}" for key in _LAUNCHER_KEYS]
    if item.closed_tip is not None:
        lines.append(f"closed_tip = {_toml_string(item.closed_tip)}")
    landed = []
    if item.last_landed is not None:
        landed = [("snapshot", item.last_landed[0]), ("merge", item.last_landed[1])]
        if item.last_landed_at is not None:
            landed.append(("at", item.last_landed_at))
    if item.schema == AGENT_HARBOR_SCHEMA:
        lines += [f"last_landed_{key} = {_toml_value(value)}" for key, value in landed]
        landed = []
    lines += [f"{_toml_key(key)} = {_toml_value(value)}" for key, value in item.extra]
    if landed:
        lines += ["", "[last_landed]"] + [f"{key} = {_toml_value(value)}" for key, value in landed]
    return "\n".join(lines) + "\n"


def _update(store, repo, branch, edit, message) -> None:
    path = entry_path(repo, branch)

    def edit_bytes(old: bytes | None) -> bytes:
        before = None if old is None else _decode(old, repo, branch)
        return serialize_entry(edit(before)).encode("utf-8")

    store.update(path, edit_bytes, message)


def _decode(data: bytes, repo: str, branch: str) -> BranchEntry:
    try:
        parsed = parse_entry(data.decode("utf-8"))
    except (UnicodeDecodeError, RegistryError) as error:
        raise RegistryError(f"{entry_path(repo, branch)}: {error}") from error
    if (parsed.repo, parsed.branch) != (repo, branch):
        raise RegistryError(f"{entry_path(repo, branch)} names {parsed.repo} {parsed.branch}")
    return parsed


def _existing(old: BranchEntry | None, repo: str, branch: str) -> BranchEntry:
    if old is None:
        raise RegistryError(f"{repo} {branch} is not registered")
    return old


def _check_names(repo: str, branch: str) -> None:
    if not is_repo_name(repo):
        raise RegistryError(f"{repo!r} is not a repository name")
    if not is_branch_name(branch):
        raise RegistryError(f"{branch!r} is not a branch name")


def _timestamp(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _toml_string(value: str) -> str:
    """A TOML basic string, escaping what TOML requires."""
    out = []
    for char in value:
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\n":
            out.append("\\n")
        elif char == "\t":
            out.append("\\t")
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04X}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def _toml_value(value: Any) -> str:
    """Any value :mod:`tomllib` returns, written back as TOML.

    Tables become inline tables, which keeps a key this version does not
    know on its own line, whatever its type.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value:
            return "nan"
        if value in (float("inf"), float("-inf")):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + "}"
    raise RegistryError(f"cannot write a value of type {type(value).__name__}")


def _toml_key(key: str) -> str:
    bare = key and all(c.isascii() and (c.isalnum() or c in "_-") for c in key)
    return key if bare else _toml_string(key)
