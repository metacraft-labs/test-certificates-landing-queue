"""The branch registry: which branches the queue lands, and for whom.

One file per registered branch, ``landing/<repo>/branches/<branch>.toml``
in the record store (:mod:`landing_queue.store`). Its fields:

=================  =========================================================
``repo``, ``branch``  The branch on the project's remote that a session pushes.
``target``         The landing branch.
``session``        Where bounces go, as ``<host>:<window>@<manager>``.
``registered_at``, ``registered_by``  Audit; the time in UTC, ISO 8601.
``state``          ``active`` until the session ends, then ``closed``.
``key_id``, ``public_key``  Optional: the session's signing key, enrolled
                   in the queue's registered-key store for the
                   certificate fast path (:mod:`landing_queue.keystore`).
                   Both or neither.
``closed_tip``     Set on close: the branch's tip on the remote at that
                   moment, which is still landed or bounced. A push after
                   the close is not a landing request.
``last_landed``    Written by the queue: the last landed snapshot, the
                   landing branch's merge commit that landed it, and when;
                   for a landing that was not a batch's, also its
                   ``path`` (``fast``: the certificate fast path) and the
                   ``key_class`` of the keys it rested on.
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
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from landing_queue.keystore import KeyStoreError, is_key_id, normal_public_key
from landing_queue.notices import escape_unsafe, is_address, parse_session
from landing_queue.refnames import is_branch_name, is_commit_id, is_repo_name
from landing_queue.store import RecordStore
from landing_queue.tomltext import toml_key, toml_string, toml_value, utc_timestamp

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
    key_id: str | None = None
    public_key: str | None = None
    last_landed: tuple[str, str] | None = None
    last_landed_at: Any = None
    last_landed_path: str | None = None
    last_landed_key_class: str | None = None
    last_landed_check: tuple[str, ...] | None = None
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
    key_id: str | None = None,
    public_key: str | None = None,
) -> None:
    """Register a branch, or re-register it: it becomes ``active`` again.

    The queue's ``last_landed`` is kept, so R1 and R2 still apply to the
    branch's next snapshot. ``session`` is the field as stored; build it
    from a session's address and its manager's with :func:`session_field`.
    ``key_id`` and ``public_key`` name the session's signing key, for the
    certificate fast path; both or neither. Re-registering without them
    drops the key from the entry (the queue never forgets a key it
    enrolled, nor un-revokes one).
    """
    _check_names(repo, branch)
    if not is_branch_name(target):
        raise RegistryError(f"{target!r} is not a branch name")
    for name, value in (("session", session), ("registered_by", registered_by)):
        if not value:
            raise RegistryError(f"{name} must not be empty")
    # The session is an address notices are sent to: one word, nothing a
    # notifier could take for an option or a control sequence.
    if (session.startswith("-") or any(c.isspace() for c in session)
            or escape_unsafe(session) != session):
        raise RegistryError(f"session {session!r} must be one word of printable characters, "
                            "not starting with '-'")

    key_id, public_key = _signing_key(key_id, public_key)

    def edit(old: BranchEntry | None) -> BranchEntry:
        new = BranchEntry(
            repo=repo, branch=branch, target=target, session=session,
            registered_at=utc_timestamp(now), registered_by=registered_by, state="active",
            key_id=key_id, public_key=public_key,
        )
        if old is None:
            return new
        return replace(old, **{key: getattr(new, key) for key in _LAUNCHER_KEYS}, closed_tip=None,
                       key_id=key_id, public_key=public_key)

    _update(store, repo, branch, edit, f"landing: register {repo} {branch}")


def _signing_key(key_id: Any, public_key: Any) -> tuple[str | None, str | None]:
    """The signing key as stored, both or neither.

    Raises:
        RegistryError: one without the other, or either not acceptable.
    """
    if key_id is None and public_key is None:
        return None, None
    if key_id is None or public_key is None:
        raise RegistryError("key_id and public_key go together")
    if not isinstance(key_id, str) or not is_key_id(key_id):
        raise RegistryError(f"{key_id!r} is not an acceptable key id")
    try:
        return key_id, normal_public_key(public_key)
    except KeyStoreError as error:
        raise RegistryError(str(error)) from None


def session_field(session: str, manager: str | None) -> str:
    """The registry's ``session`` for a session's address and its manager's
    (``None``: it has none), as ``<session>@<manager>``.

    Notices find the two parts again by parsing (:mod:`landing_queue.notices`),
    so the manager must be ``<host>:<window>``, and a pair that would read
    back differently (a window holding ``@<host>:<window>`` and no manager
    given) is refused.

    Raises:
        RegistryError: naming the problem.
    """
    if manager is not None and not is_address(manager):
        raise RegistryError(f"the manager must be <host>:<window>, not {manager!r}")
    field = session if manager is None else f"{session}@{manager}"
    own, found = parse_session(field)
    if own is None or own.to != session or (found.to if found else None) != manager:
        raise RegistryError(
            f"the session {session!r} would be read back as {own.to if own else ''!r} "
            f"with the manager {found.to if found else None!r}; choose another window name")
    return field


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


#: How a snapshot landed, beside a batch: the certificate fast path, or
#: the docs lane.
LANDING_PATHS = ("fast", "docs")


def record_landing(
    store: RecordStore, repo: str, branch: str, snapshot: str, merge: str, now: datetime,
    path: str | None = None, key_class: str | None = None,
    check: Sequence[str] | None = None,
) -> None:
    """The queue's write: the snapshot it landed, the merge that landed it,
    and when; for a fast-path or docs-lane landing, its path and key
    class; and ``check``, the check of the landing commit the queue made
    (the landing policy's "no write skips a hook";
    :meth:`landing_queue.batch.CommitCheck.lines`)."""
    for value in (snapshot, merge):
        if not is_commit_id(value):
            raise RegistryError(f"{value!r} is not a full commit id")
    if path is not None and path not in LANDING_PATHS:
        raise RegistryError(f"{path!r} is not a landing path")
    _update(
        store, repo, branch,
        lambda old: replace(
            _existing(old, repo, branch), last_landed=(snapshot, merge),
            last_landed_at=utc_timestamp(now), last_landed_path=path,
            last_landed_key_class=key_class,
            last_landed_check=None if check is None else tuple(check),
        ),
        f"landing: {repo} {branch} landed {snapshot[:12]}" + (f" ({path})" if path else ""),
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
    key_id, public_key = _signing_key(data.pop("key_id", None), data.pop("public_key", None))
    schema = data.pop("schema", SCHEMA)
    if schema not in _SCHEMAS:
        raise RegistryError(f"schema {schema!r} is not one this version reads ({', '.join(_SCHEMAS)})")
    if schema == AGENT_HARBOR_SCHEMA:
        landed = {
            key.removeprefix("last_landed_"): data.pop(key) for key in _FLAT_LANDED if key in data
        } or None
    else:
        landed = data.pop("last_landed", None)
    last_landed, last_landed_at, landed_path, landed_key_class, landed_check = \
        _parse_landed(landed)
    extra = list(data.items())
    return BranchEntry(
        **values, closed_tip=closed_tip, key_id=key_id, public_key=public_key,
        last_landed=last_landed, last_landed_at=last_landed_at,
        last_landed_path=landed_path, last_landed_key_class=landed_key_class,
        last_landed_check=landed_check, schema=schema, extra=tuple(extra),
    )


def _parse_landed(
    landed: Any,
) -> tuple[tuple[str, str] | None, Any, str | None, str | None, tuple[str, ...] | None]:
    if landed is None:
        return None, None, None, None, None
    if not isinstance(landed, dict) or \
            not set(landed) <= {"snapshot", "merge", "at", "path", "key_class", "check"}:
        raise RegistryError("last_landed may hold only a snapshot, a merge, a time, a path, "
                            "a key class and a check")
    check = landed.get("check")
    if check is not None and not (isinstance(check, list)
                                  and all(isinstance(line, str) for line in check)):
        raise RegistryError("last_landed.check must be a list of strings")
    path, key_class = landed.get("path"), landed.get("key_class")
    if path is not None and path not in LANDING_PATHS:
        raise RegistryError(f"last_landed.path {path!r} is not a landing path")
    if key_class is not None and not isinstance(key_class, str):
        raise RegistryError("last_landed.key_class must be a string")
    snapshot, merge, at = landed.get("snapshot"), landed.get("merge"), landed.get("at")
    if not (isinstance(snapshot, str) and isinstance(merge, str) and is_commit_id(snapshot) and is_commit_id(merge)):
        raise RegistryError("last_landed must hold a snapshot and a merge commit id")
    # A string here, or a TOML date-time in agent-harbor's files: kept as
    # read, so a rewrite does not change its type.
    return (snapshot, merge), at, path, key_class, None if check is None else tuple(check)


def serialize_entry(item: BranchEntry) -> str:
    """The entry's file text (TOML 1.0, https://toml.io/en/v1.0.0)."""
    lines = [f"schema = {toml_string(item.schema)}"]
    lines += [f"{key} = {toml_string(getattr(item, key))}" for key in _LAUNCHER_KEYS]
    if item.closed_tip is not None:
        lines.append(f"closed_tip = {toml_string(item.closed_tip)}")
    if item.key_id is not None and item.public_key is not None:
        lines.append(f"key_id = {toml_string(item.key_id)}")
        lines.append(f"public_key = {toml_string(item.public_key)}")
    landed = []
    if item.last_landed is not None:
        landed = [("snapshot", item.last_landed[0]), ("merge", item.last_landed[1])]
        if item.last_landed_at is not None:
            landed.append(("at", item.last_landed_at))
        if item.schema == SCHEMA:
            # agent-harbor's flat format has no place for these.
            for key, value in (("path", item.last_landed_path),
                               ("key_class", item.last_landed_key_class),
                               ("check", None if item.last_landed_check is None
                                else list(item.last_landed_check))):
                if value is not None:
                    landed.append((key, value))
    if item.schema == AGENT_HARBOR_SCHEMA:
        lines += [f"last_landed_{key} = {toml_value(value)}" for key, value in landed]
        landed = []
    lines += [f"{toml_key(key)} = {toml_value(value)}" for key, value in item.extra]
    if landed:
        lines += ["", "[last_landed]"] + [f"{key} = {toml_value(value)}" for key, value in landed]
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
