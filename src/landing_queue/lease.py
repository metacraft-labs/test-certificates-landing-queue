"""The queue lease: one instance lands a repository at a time.

A repository's queue runs as one primary instance and, on another host, a
standby. The lease decides which one works: a file in the record store,
``landing/<repo>/lease.toml``, taken and renewed by compare-and-swap
(:mod:`landing_queue.store`). The holder renews it well before it expires;
the standby takes it over only when it is stale.

The lease only avoids duplicated work. Safety rests on the landing push's
own compare-and-swap, so a mistake here costs a wasted gate run, never a
bad landing. Even so, a lease is reclaimed only on positive proof that its
holder is gone, and every reclaim is reported (``Lease.reclaimed``) so it
can be counted:

* its expiry has passed, so the holder stopped renewing it; or
* its holder ran on this same host and that process no longer exists.

Every takeover increments ``generation``. A holder renews only the lease of
its own generation, so one that was taken over learns it (:class:`LeaseLost`)
and must stop. Releasing sets the expiry to 0 rather than deleting the
file, so generations keep counting up.

Times are whole Unix seconds, passed in by the caller.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field

from landing_queue.processes import process_exists
from landing_queue.refnames import is_repo_name
from landing_queue.store import RecordStore

SCHEMA = "landing-queue.lease.v1"


class LeaseError(Exception):
    """The lease file is invalid."""


class LeaseHeld(Exception):
    """Another live instance holds the lease."""

    def __init__(self, lease: "Lease") -> None:
        super().__init__(
            f"the lease is held by {lease.holder} on {lease.host} until {lease.expires_at}"
        )
        self.lease = lease


class LeaseLost(Exception):
    """This instance no longer holds the lease: another took it over."""


@dataclass(frozen=True)
class Lease:
    """The lease as stored. ``reclaimed`` says whether taking it was a reclaim."""

    holder: str
    host: str
    pid: int
    generation: int
    acquired_at: int
    expires_at: int
    reclaimed: bool = field(default=False, compare=False)


def lease_path(repo: str) -> str:
    if not is_repo_name(repo):
        raise LeaseError(f"{repo!r} is not a repository name")
    return f"landing/{repo}/lease.toml"


def read(store: RecordStore, repo: str) -> Lease | None:
    """The repository's lease, or None if no instance ever held it."""
    data = store.read(lease_path(repo))
    return None if data is None else _parse(data)


def acquire(
    store: RecordStore,
    repo: str,
    instance: str,
    host: str,
    pid: int,
    now: int,
    ttl: int,
    local_host: str | None = None,
) -> Lease:
    """Take the lease, or renew it if ``instance`` already holds it.

    Args:
        instance: This instance's name, unique among the repository's
            instances.
        host, pid: Where this instance runs, recorded for the same-host
            proof below.
        now, ttl: The current time and how long the lease lasts.
        local_host: The host this call runs on. A lease whose holder ran
            here, in a process that no longer exists, is reclaimed at once.

    Raises:
        LeaseHeld: another instance holds a lease that is neither expired
            nor provably abandoned.
    """
    _check(instance, ttl)
    taken: list[Lease] = []

    def edit(old: Lease | None) -> Lease:
        if old is None or old.expires_at == 0:
            new = Lease(instance, host, pid, (old.generation + 1) if old else 1, now, now + ttl)
        elif old.holder == instance:
            new = Lease(instance, host, pid, old.generation, old.acquired_at, now + ttl)
        elif old.expires_at < now or (local_host is not None and old.host == local_host and not process_exists(old.pid)):
            new = Lease(instance, host, pid, old.generation + 1, now, now + ttl, reclaimed=True)
        else:
            raise LeaseHeld(old)
        taken[:] = [new]
        return new

    _update(store, repo, edit, f"landing: {instance} takes the {repo} lease")
    return taken[0]


def renew(store: RecordStore, repo: str, lease: Lease, now: int, ttl: int) -> Lease:
    """Extend a lease this instance holds.

    Raises:
        LeaseLost: the stored lease is another instance's, or a later
            generation of this one's.
    """
    _check(lease.holder, ttl)
    renewed: list[Lease] = []

    def edit(old: Lease | None) -> Lease:
        if old is None or (old.holder, old.generation) != (lease.holder, lease.generation) or old.expires_at == 0:
            raise LeaseLost(f"{lease.holder} no longer holds the {repo} lease")
        new = Lease(old.holder, old.host, old.pid, old.generation, old.acquired_at, now + ttl)
        renewed[:] = [new]
        return new

    _update(store, repo, edit, f"landing: {lease.holder} renews the {repo} lease")
    return renewed[0]


def release(store: RecordStore, repo: str, lease: Lease) -> None:
    """Give the lease up at once, if this instance still holds it."""

    def edit(old: Lease | None) -> Lease | None:
        if old is None or (old.holder, old.generation) != (lease.holder, lease.generation):
            return old
        return Lease(old.holder, old.host, old.pid, old.generation, old.acquired_at, 0)

    _update(store, repo, edit, f"landing: {lease.holder} releases the {repo} lease")


def _update(store: RecordStore, repo: str, edit, message: str) -> None:
    def edit_bytes(old: bytes | None) -> bytes | None:
        before = None if old is None else _parse(old)
        after = edit(before)
        return None if after is None else _serialize(after)

    store.update(lease_path(repo), edit_bytes, message)


def _check(instance: str, ttl: int) -> None:
    if not instance or any(c in instance for c in '"\\\n'):
        raise LeaseError(f"{instance!r} is not an instance name")
    if ttl <= 0:
        raise LeaseError("the lease's ttl must be positive")


def _parse(data: bytes) -> Lease:
    try:
        values = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise LeaseError(f"the lease file is not valid TOML: {error}") from error
    if values.get("schema") != SCHEMA:
        raise LeaseError(f"the lease file's schema is not {SCHEMA}")
    try:
        lease = Lease(
            holder=values["holder"], host=values["host"], pid=values["pid"],
            generation=values["generation"], acquired_at=values["acquired_at"],
            expires_at=values["expires_at"],
        )
    except KeyError as error:
        raise LeaseError(f"the lease file lacks {error}") from error
    for name in ("holder", "host"):
        if not isinstance(getattr(lease, name), str):
            raise LeaseError(f"the lease's {name} must be a string")
    for name in ("pid", "generation", "acquired_at", "expires_at"):
        value = getattr(lease, name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise LeaseError(f"the lease's {name} must be an integer")
    return lease


def _serialize(lease: Lease) -> bytes:
    def string(value: str) -> str:
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'

    return (
        f"schema = {string(SCHEMA)}\n"
        f"holder = {string(lease.holder)}\n"
        f"host = {string(lease.host)}\n"
        f"pid = {lease.pid}\n"
        f"generation = {lease.generation}\n"
        f"acquired_at = {lease.acquired_at}\n"
        f"expires_at = {lease.expires_at}\n"
    ).encode("utf-8")
