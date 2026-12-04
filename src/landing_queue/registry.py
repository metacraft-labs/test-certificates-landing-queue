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
``last_landed``    Written by the queue: the last landed snapshot and the
                   landing branch's merge commit that landed it.
=================  =========================================================

Each field has one writer: whoever registers a branch writes every field
but ``last_landed``, and the queue writes only ``last_landed``. Every write
is a compare-and-swap that re-reads the file and changes only its writer's
fields, so no writer restores a value another one changed. Keys this
version does not know are kept as they are.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from landing_queue.refnames import is_branch_name, is_commit_id, is_repo_name
from landing_queue.store import RecordStore

STATES = ("active", "closed")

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
    extra: tuple[tuple[str, str], ...] = field(default=(), compare=False)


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


def close(store: RecordStore, repo: str, branch: str, tip: str) -> None:
    """Close a branch, recording its tip on the remote at this moment."""
    if not is_commit_id(tip):
        raise RegistryError(f"{tip!r} is not a full commit id")
    _update(
        store, repo, branch,
        lambda old: replace(_existing(old, repo, branch), state="closed", closed_tip=tip),
        f"landing: close {repo} {branch}",
    )


def record_landing(store: RecordStore, repo: str, branch: str, snapshot: str, merge: str) -> None:
    """The queue's write: the snapshot it landed and the merge that landed it."""
    for value in (snapshot, merge):
        if not is_commit_id(value):
            raise RegistryError(f"{value!r} is not a full commit id")
    _update(
        store, repo, branch,
        lambda old: replace(_existing(old, repo, branch), last_landed=(snapshot, merge)),
        f"landing: {repo} {branch} landed {snapshot[:12]}",
    )


def entry(store: RecordStore, repo: str, branch: str) -> BranchEntry | None:
    """The branch's entry, or None if it is not registered."""
    data = store.read(entry_path(repo, branch))
    return None if data is None else _decode(data, repo, branch)


def entries(store: RecordStore, repo: str) -> list[BranchEntry]:
    """Every registered branch of one repository, from one fetch of the store."""
    if not is_repo_name(repo):
        raise RegistryError(f"{repo!r} is not a repository name")
    prefix = f"landing/{repo}/branches/"
    found = []
    for path in store.list(prefix.rstrip("/")):
        if not path.endswith(".toml"):
            continue
        branch = path[len(prefix):-len(".toml")]
        data = store.read(path, fetch=False)
        if data is not None:
            found.append(_decode(data, repo, branch))
    return found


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
    landed = data.pop("last_landed", None)
    last_landed = None
    if landed is not None:
        snapshot, merge = (landed.get("snapshot"), landed.get("merge")) if isinstance(landed, dict) else (None, None)
        if not (isinstance(snapshot, str) and isinstance(merge, str) and is_commit_id(snapshot) and is_commit_id(merge)) or len(landed) != 2:
            raise RegistryError("last_landed must hold exactly a snapshot and a merge commit id")
        last_landed = (snapshot, merge)
    extra = []
    for key, value in data.items():
        if not isinstance(value, str):
            raise RegistryError(f"unknown key {key!r} holds something other than a string")
        extra.append((key, value))
    return BranchEntry(**values, closed_tip=closed_tip, last_landed=last_landed, extra=tuple(extra))


def serialize_entry(item: BranchEntry) -> str:
    """The entry's file text (TOML 1.0, https://toml.io/en/v1.0.0)."""
    lines = [f"{key} = {_toml_string(getattr(item, key))}" for key in _LAUNCHER_KEYS]
    if item.closed_tip is not None:
        lines.append(f"closed_tip = {_toml_string(item.closed_tip)}")
    lines += [f"{_toml_key(key)} = {_toml_string(value)}" for key, value in item.extra]
    if item.last_landed is not None:
        snapshot, merge = item.last_landed
        lines += ["", "[last_landed]", f"snapshot = {_toml_string(snapshot)}", f"merge = {_toml_string(merge)}"]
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


def _toml_key(key: str) -> str:
    bare = key and all(c.isascii() and (c.isalnum() or c in "_-") for c in key)
    return key if bare else _toml_string(key)
