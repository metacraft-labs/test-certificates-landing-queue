"""The queue lease: one instance lands a repository at a time.

A repository's queue runs as one primary instance and, on another host, a
standby. The lease decides which one works. It lives on its own ref of the
record store's remote, ``refs/landing/<repo>/lease``: a commit with no
parent whose tree holds one file, ``lease.toml``, replaced by
compare-and-swap (:meth:`RecordStore.update_ref_file`). Renewals therefore
never add commits to the store's branch, where registrations race.

The lease only avoids duplicated work. Safety rests on the landing push's
own compare-and-swap, so a mistake here costs a wasted gate run, never a
bad landing. Within that, the lease is careful about who holds it:

* **The holder is a process, not a name.** The lease records the
  instance name and the holding process's identity
  (:class:`~landing_queue.processes.ProcessIdentity`). A second process
  under the same instance name (a manual run beside the service, a name
  configured twice) is another holder: it is refused, or it takes over,
  like any other instance.
* **A takeover needs a reason, and says which.** Either the lease has
  **expired**, because its holder stopped renewing it (a stalled or
  partitioned holder may still be alive: expiry is staleness, not proof
  of death); or its holder is **gone**: the same machine, boot and pid
  namespace as the caller, and that exact process no longer runs.
  ``Lease.reclaimed`` names the reason, so every takeover can be counted.
* **Every takeover increments ``generation``,** and a holder renews only
  its own generation, so one that was taken over learns it
  (:class:`LeaseLost`) and must stop. Releasing sets the expiry to 0
  rather than deleting the ref, so generations keep counting up.

Expiry compares the holder's clock with the standby's, so hosts must keep
their clocks synchronised (NTP), and ``ttl`` must exceed the renewal
interval by more than the expected clock skew plus one store round trip.
:func:`check_cadence` enforces a renewal interval of at most half the ttl.

agent-harbor's queue keeps its lease on the same ref name, as a commit
whose message carries ``holder=<host>:<pid>`` and ``heartbeat=<unix s>``.
Such a lease is read as held by that queue until its heartbeat is older
than :data:`AGENT_HARBOR_LEASE_STALE`. In the other direction, every lease
commit this queue writes ends with the same two lines, so agent-harbor's
queue sees this one as live too: ``holder=landing-queue/<name>``, with no
``:`` (agent-harbor reads ``host:pid`` from a holder that has one, and
would test that pid on its own host), and ``heartbeat=<now>``, or 0 when
the lease is released. The two queues never land one repository at once
while agent-harbor moves to this one.

Times are whole Unix seconds, passed in by the caller.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field

from landing_queue.processes import ProcessIdentity, is_gone
from landing_queue.refnames import is_repo_name
from landing_queue.store import RecordStore

SCHEMA = "landing-queue.lease.v1"
LEASE_FILE = "lease.toml"

#: How long agent-harbor's queue treats a lease as live after its heartbeat
#: (its land_queue.py, Config.lease_stale_seconds). A lease in its format is
#: judged by this, never by this queue's ttl: agent-harbor renews only every
#: 5 minutes, so a shorter window would take over a live queue.
AGENT_HARBOR_LEASE_STALE = 900

#: The longest renewal interval that agent-harbor's queue, reading this
#: queue's heartbeat, still sees as live with margin (15 minutes stale).
MAX_RENEW_INTERVAL = 600

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}")
_MAX_PID = 2**22


class LeaseError(Exception):
    """The lease cannot be read or written; an operator must look."""


class LeaseHeld(Exception):
    """Another live holder has the lease."""

    def __init__(self, lease: "Lease") -> None:
        super().__init__(
            f"the lease is held by {lease.holder} ({lease.identity.host}, pid {lease.identity.pid}) "
            f"until {lease.expires_at}"
        )
        self.lease = lease


class LeaseLost(Exception):
    """This process no longer holds the lease: another took it over."""


@dataclass(frozen=True)
class Lease:
    """The lease as stored.

    ``reclaimed`` is how this call got it: ``None`` (it was free, or
    already this process's), ``"expired"`` or ``"gone"``. ``foreign`` marks
    a lease read from agent-harbor's format.
    """

    holder: str
    identity: ProcessIdentity
    generation: int
    acquired_at: int
    expires_at: int
    reclaimed: str | None = field(default=None, compare=False)
    foreign: bool = field(default=False, compare=False)
    #: When the holder last took or renewed it: its heartbeat, which a
    #: standby reads whatever ttl it keeps itself. ``None`` in a lease
    #: written before this field existed.
    renewed_at: int | None = field(default=None, compare=False)


def lease_ref(repo: str) -> str:
    if not is_repo_name(repo):
        raise LeaseError(f"{repo!r} is not a repository name")
    return f"refs/landing/{repo}/lease"


def check_cadence(ttl: int, renew_every: int) -> None:
    """Refuse a ttl and renewal interval that would let a live lease lapse."""
    if ttl <= 0 or renew_every <= 0 or renew_every * 2 > ttl:
        raise LeaseError(
            f"the lease is renewed every {renew_every} s with a ttl of {ttl} s; "
            "renew at most every ttl/2"
        )
    if renew_every > MAX_RENEW_INTERVAL:
        raise LeaseError(
            f"the lease is renewed every {renew_every} s; renew at most every "
            f"{MAX_RENEW_INTERVAL} s, so agent-harbor's queue sees it as live"
        )


def read(store: RecordStore, repo: str, ttl: int) -> Lease | None:
    """The repository's lease, or None if no instance ever held it.

    ``ttl`` is used only for agent-harbor's format, which records a
    heartbeat rather than an expiry.
    """
    stored = store.read_ref_file(lease_ref(repo), LEASE_FILE)
    return None if stored is None else _decode(*stored, ttl)


def acquire(
    store: RecordStore, repo: str, holder: str, identity: ProcessIdentity, now: int, ttl: int
) -> Lease:
    """Take the lease, or renew it if this very process already holds it.

    Raises:
        LeaseHeld: another live holder has a lease that has neither
            expired nor provably lost its process.
        LeaseError: the names or times are invalid, or the stored lease
            cannot be read.
    """
    _check(holder, identity, ttl)
    taken: list[Lease] = []

    def edit(old: Lease | None) -> Lease:
        if old is None or (old.expires_at == 0 and not old.foreign):
            new = Lease(holder, identity, (old.generation + 1) if old else 1, now, now + ttl,
                        renewed_at=now)
        elif (old.holder, old.identity) == (holder, identity):
            # An earlier attempt of this same call may have taken it over and
            # landed, though its push reported failure: keep why it was taken.
            earlier = taken[0] if taken and taken[0].generation == old.generation else None
            reason = earlier.reclaimed if earlier and old.acquired_at == now else None
            new = Lease(holder, identity, old.generation, old.acquired_at, now + ttl,
                        reclaimed=reason, renewed_at=now)
        elif old.expires_at < now:
            new = Lease(holder, identity, old.generation + 1, now, now + ttl, reclaimed="expired",
                        renewed_at=now)
        elif not old.foreign and is_gone(old.identity):
            new = Lease(holder, identity, old.generation + 1, now, now + ttl, reclaimed="gone",
                        renewed_at=now)
        else:
            raise LeaseHeld(old)
        taken[:] = [new]
        return new

    _update(store, repo, ttl, edit, f"landing: {holder} takes the {repo} lease", holder, now)
    return taken[0]


def renew(store: RecordStore, repo: str, lease: Lease, now: int, ttl: int) -> Lease:
    """Extend a lease this process holds.

    Raises:
        LeaseLost: the stored lease is another holder's, another process's
            under the same name, a later generation, or released.
    """
    _check(lease.holder, lease.identity, ttl)
    renewed: list[Lease] = []

    def edit(old: Lease | None) -> Lease:
        if not _same_holding(old, lease) or old.expires_at == 0:
            raise LeaseLost(f"{lease.holder} no longer holds the {repo} lease")
        new = Lease(old.holder, old.identity, old.generation, old.acquired_at, now + ttl,
                    renewed_at=now)
        renewed[:] = [new]
        return new

    _update(store, repo, ttl, edit, f"landing: {lease.holder} renews the {repo} lease", lease.holder, now)
    return renewed[0]


def release(store: RecordStore, repo: str, lease: Lease, ttl: int) -> None:
    """Give the lease up at once, if this process still holds it."""

    def edit(old: Lease | None) -> Lease | None:
        if not _same_holding(old, lease):
            return old
        return Lease(old.holder, old.identity, old.generation, old.acquired_at, 0,
                     renewed_at=old.renewed_at)

    _update(store, repo, ttl, edit, f"landing: {lease.holder} releases the {repo} lease", lease.holder, 0)


def _same_holding(old: Lease | None, lease: Lease) -> bool:
    return old is not None and not old.foreign and (old.holder, old.identity, old.generation) == (
        lease.holder, lease.identity, lease.generation,
    )


def commit_message(summary: str, holder: str, heartbeat: int) -> str:
    """A lease commit's message, readable by agent-harbor's queue too."""
    return f"{summary}\n\nholder=landing-queue/{holder.replace(':', '_')}\nheartbeat={heartbeat}\n"


def _update(store: RecordStore, repo: str, ttl: int, edit, summary: str, holder: str, heartbeat: int) -> None:
    def edit_file(content: bytes | None, old_message: str | None) -> bytes | None:
        before = _decode(content, old_message, ttl)
        after = edit(before)
        if after is before:
            return content
        data = _serialize(after)
        if _parse(data) != after:  # never write a lease that would not read back
            raise LeaseError("the lease would not read back as written")
        return data

    store.update_ref_file(lease_ref(repo), LEASE_FILE, edit_file, commit_message(summary, holder, heartbeat))


def _decode(content: bytes | None, message: str | None, ttl: int) -> Lease | None:
    if content is not None:
        return _parse(content)
    if message is None:
        return None
    return _parse_foreign(message)


# agent-harbor's lease commit message: "holder=<host>:<pid>" and
# "heartbeat=<unix seconds>", anywhere in the message.
_FOREIGN_HOLDER = re.compile(r"holder=([^\s:]+):(\d+)")
_FOREIGN_HEARTBEAT = re.compile(r"heartbeat=(\d+)")


def _parse_foreign(message: str) -> Lease:
    holder, heartbeat = _FOREIGN_HOLDER.search(message), _FOREIGN_HEARTBEAT.search(message)
    if holder is None or heartbeat is None:
        raise LeaseError("the lease ref holds neither a lease file nor a holder and heartbeat")
    beat = int(heartbeat.group(1))
    identity = ProcessIdentity(host=holder.group(1), machine="", pidns="", pid=int(holder.group(2)), start=0)
    return Lease(
        f"{holder.group(1)}:{holder.group(2)}", identity, 0, beat, beat + AGENT_HARBOR_LEASE_STALE,
        foreign=True, renewed_at=beat,
    )


def _check(holder: str, identity: ProcessIdentity, ttl: int) -> None:
    if not _NAME.fullmatch(holder):
        raise LeaseError(f"{holder!r} is not an instance name")
    if not _NAME.fullmatch(identity.host or "-"):
        raise LeaseError(f"{identity.host!r} is not a host name")
    if not 0 < identity.pid < _MAX_PID:
        raise LeaseError(f"{identity.pid} is not a process id")
    if ttl <= 0:
        raise LeaseError("the lease's ttl must be positive")


def _parse(data: bytes) -> Lease:
    try:
        values = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise LeaseError(f"the lease file is not valid TOML: {error}") from error
    if values.get("schema") != SCHEMA:
        raise LeaseError(f"the lease file's schema is not {SCHEMA}")
    strings = ("holder", "host", "machine", "pidns")
    integers = ("pid", "start", "generation", "acquired_at", "expires_at")
    for name in strings:
        if not isinstance(values.get(name), str):
            raise LeaseError(f"the lease's {name} must be a string")
    for name in integers:
        value = values.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 2**63:
            raise LeaseError(f"the lease's {name} must be a non-negative integer")
    if not 0 < values["pid"] < _MAX_PID:
        raise LeaseError("the lease's pid is out of range")
    identity = ProcessIdentity(
        host=values["host"], machine=values["machine"], pidns=values["pidns"],
        pid=values["pid"], start=values["start"],
    )
    renewed_at = values.get("renewed_at")
    if renewed_at is not None and (not isinstance(renewed_at, int) or isinstance(renewed_at, bool)
                                   or not 0 <= renewed_at < 2**63):
        raise LeaseError("the lease's renewed_at must be a non-negative integer")
    return Lease(values["holder"], identity, values["generation"], values["acquired_at"],
                 values["expires_at"], renewed_at=renewed_at)


def _serialize(lease: Lease) -> bytes:
    # Every string was checked against a pattern with no character TOML
    # would need to escape, except machine and pidns, which are hex, digits
    # and dots read from the kernel.
    for value in (lease.identity.machine, lease.identity.pidns):
        if not re.fullmatch(r"[0-9a-f.]*", value):
            raise LeaseError(f"{value!r} is not a machine or namespace id")
    i = lease.identity
    return (
        f'schema = "{SCHEMA}"\n'
        f'holder = "{lease.holder}"\n'
        f'host = "{i.host}"\n'
        f'machine = "{i.machine}"\n'
        f'pidns = "{i.pidns}"\n'
        f"pid = {i.pid}\n"
        f"start = {i.start}\n"
        f"generation = {lease.generation}\n"
        f"acquired_at = {lease.acquired_at}\n"
        f"expires_at = {lease.expires_at}\n"
        + (f"renewed_at = {lease.renewed_at}\n" if lease.renewed_at is not None else "")
    ).encode("utf-8")
