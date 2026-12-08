"""The run loop: one queue instance landing one repository (B8, Q8-Q10).

``landing-queue run`` starts this loop under the unit template
(``deploy/landing-queue@.service``). Each **round**:

1. pings the service watchdog, and takes or renews the queue lease
   (:mod:`landing_queue.lease`). An instance that does not hold it is the
   **standby**: it gates nothing, and alerts when the holder's heartbeat is
   more than 15 minutes old (Q9). It takes over only a lease that expired
   or whose holder is provably gone;
2. fetches the landing branch, alerting when the forge cannot be reached
   (Q9), and reads the plug-in from its tip, keeping the last valid one
   when the tip's is invalid;
3. collects the registered branches' requests (:mod:`landing_queue.collect`)
   and records a closing tip that origin no longer serves as handled, with
   one report to its session;
4. lands a batch (:func:`landing.land`) through a :class:`gate.GateRunner`,
   with the merge phase under one deadline;
5. bounces a snapshot postponed for an hour (:func:`judge_postponed`), and
   records and announces the round (:func:`report.report_round`);
6. remembers what it handled, raises or clears its alerts, and writes the
   metrics and the status record.

Everything a restart needs is in the state file (:mod:`landing_queue.state`),
saved after each round and around each gate. A restart that finds the batch
in flight on the landing branch records it as landed; otherwise it abandons
it (policy "Never Stuck"). The only push is the gate's own compare-and-swap,
so nothing half-checked can land.

**Alerts (Q9)** go to the instance's ``LANDING_ALERT_TO`` through the
plug-in's notify command, each **once, until it clears**:

* a candidate waiting 60 minutes with no landing (deferred candidates, and
  postponed ones, are not counted: they are not waiting on the queue);
* more than 3 restarts in an hour;
* the forge cannot be reached;
* the standby's: the primary's heartbeat is more than 15 minutes old;
* and the round's own lines: a queue error, a strike, an undelivered
  notice, an invalid plug-in or registry entry.

**Instance configuration (Q8)** comes from the environment, which the unit
fills from a private instance file (``deploy/instance.env.example``): the
program checkout runs, the target checkout is gated (:class:`InstanceConfig`).
"""

from __future__ import annotations

import os
import signal
import socket
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.batch import Postponed
from landing_queue.bounces import BounceRecord, from_postponed
from landing_queue.collect import collect, fetch_commits, fetch_tips
from landing_queue.gate import GateOutcome, GateRunner
from landing_queue.hold import HoldKeeper
from landing_queue.landing import LandingError, LandingResult, fetch_landing_tip, land
from landing_queue.lease import (
    AGENT_HARBOR_LEASE_STALE, MAX_RENEW_INTERVAL, Lease, LeaseError, LeaseHeld, LeaseLost,
    acquire, release, renew,
)
from landing_queue.notices import NotifySettings, send
from landing_queue.plugin import Plugin, PluginError, load_plugin
from landing_queue.processes import local_identity
from landing_queue.refnames import is_branch_name, is_repo_name
from landing_queue.registry import BranchEntry, entries as registry_entries
from landing_queue.report import report_round
from landing_queue.state import QueueState, StateError, load_state, save_state
from landing_queue.statusrec import RECENT, write_status
from landing_queue.store import RecordStore, StoreError

#: How long a snapshot may stay postponed before it is bounced, in seconds.
POSTPONE_LIMIT = 3600
#: How long a candidate may wait with no landing before the owner is alerted.
STALL_LIMIT = 3600
#: Restarts in an hour above which the owner is alerted.
RESTART_LIMIT = 3
#: How old the primary's heartbeat may be before the standby alerts.
HEARTBEAT_LIMIT = 900
#: The merge phase's deadline, as a whole, in seconds.
MERGE_BUDGET = 900.0


class ConfigError(Exception):
    """The instance configuration is missing a value, or holds a bad one."""


@dataclass(frozen=True)
class InstanceConfig:
    """One instance's configuration, from its instance file.

    Attributes:
        repo: The repository's name in the record store (``LANDING_REPO``).
        checkout: The gate checkout (``LANDING_CHECKOUT``), the target.
        store: The record store's clone (``LANDING_STORE``).
        instance: This instance's name (``LANDING_INSTANCE``): stable across
            restarts, different for the primary and the standby.
        state_dir: The state file, gate logs and work directories
            (``LANDING_STATE_DIR``).
        landing_branch: The branch whose tip holds the plug-in
            (``LANDING_BRANCH``, ``agents`` by default); the plug-in's own
            ``landing_branch`` must agree.
        remote: The gate checkout's remote (``LANDING_REMOTE``).
        store_branch: The store's branch (``LANDING_STORE_BRANCH``), or its
            clone's default.
        workspace_root: Where sibling pins are relative to.
        alert_to: Where alerts go (``LANDING_ALERT_TO``), or nowhere.
        metrics_file: The node_exporter textfile, or none.
        interval: Seconds between rounds (``LANDING_INTERVAL``, 60).
        lease_ttl: The lease's time to live (``LANDING_LEASE_TTL``, 1800,
            at least 300); it is renewed every third of it, at most every
            10 minutes.
        max_staleness: R3's limit (``LANDING_MAX_STALENESS_HOURS``, 24).
        unit_file: The installed unit, for Q7's check (``LANDING_UNIT_FILE``).
    """

    repo: str
    checkout: Path
    store: Path
    instance: str
    state_dir: Path
    landing_branch: str = "agents"
    remote: str = "origin"
    store_branch: str | None = None
    workspace_root: Path | None = None
    alert_to: str | None = None
    metrics_file: Path | None = None
    interval: int = 60
    lease_ttl: int = 1800
    max_staleness: timedelta = timedelta(hours=24)
    unit_file: Path | None = None

    @property
    def renew_every(self) -> int:
        return min(MAX_RENEW_INTERVAL, self.lease_ttl // 3)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "InstanceConfig":
        """Read the configuration from ``LANDING_*`` variables.

        Raises:
            ConfigError: naming the variable at fault.
        """
        def required(name: str) -> str:
            value = env.get(name, "").strip()
            if not value:
                raise ConfigError(f"{name} is required")
            return value

        def optional(name: str) -> str | None:
            value = env.get(name, "").strip()
            return value or None

        def number(name: str, default: int, minimum: int) -> int:
            value = optional(name)
            if value is None:
                return default
            try:
                parsed = int(value)
            except ValueError:
                raise ConfigError(f"{name} must be a whole number, not {value!r}") from None
            if parsed < minimum:
                raise ConfigError(f"{name} must be at least {minimum}, not {parsed}")
            return parsed

        repo = required("LANDING_REPO")
        if not is_repo_name(repo):
            raise ConfigError(f"LANDING_REPO {repo!r} is not a repository name")
        for name in ("LANDING_BRANCH", "LANDING_STORE_BRANCH"):
            value = optional(name)
            if value is not None and not is_branch_name(value):
                raise ConfigError(f"{name} {value!r} is not a branch name")
        remote = optional("LANDING_REMOTE") or "origin"
        if remote.startswith("-"):
            raise ConfigError(f"LANDING_REMOTE {remote!r} is not a remote name")
        path = lambda name: Path(os.path.expanduser(v)) if (v := optional(name)) else None  # noqa: E731
        return cls(
            repo=repo,
            checkout=Path(os.path.expanduser(required("LANDING_CHECKOUT"))),
            store=Path(os.path.expanduser(required("LANDING_STORE"))),
            instance=required("LANDING_INSTANCE"),
            state_dir=Path(os.path.expanduser(required("LANDING_STATE_DIR"))),
            landing_branch=optional("LANDING_BRANCH") or "agents",
            remote=remote,
            store_branch=optional("LANDING_STORE_BRANCH"),
            workspace_root=path("LANDING_WORKSPACE_ROOT"),
            alert_to=optional("LANDING_ALERT_TO"),
            metrics_file=path("LANDING_METRICS_FILE"),
            interval=number("LANDING_INTERVAL", 60, 1),
            lease_ttl=number("LANDING_LEASE_TTL", 1800, 300),
            max_staleness=timedelta(hours=number("LANDING_MAX_STALENESS_HOURS", 24, 1)),
            unit_file=path("LANDING_UNIT_FILE"),
        )


@dataclass
class RoundReport:
    """What one round did.

    Attributes:
        leased: Whether this instance held the lease and worked.
        landed: The snapshots that landed, as ``(branch, snapshot)``.
        bounced: The snapshots bounced, as ``(branch, snapshot, reason)``.
        alerts: The alert lines the round raised.
    """

    leased: bool = False
    landed: list[tuple[str, str]] = field(default_factory=list)
    bounced: list[tuple[str, str, str]] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)


def sd_notify(message: str, environ: Mapping[str, str] | None = None) -> bool:
    """Send ``message`` (``READY=1``, ``WATCHDOG=1``, ...) to systemd's
    notification socket, as sd_notify(3) does; ``False`` when not run under
    systemd or the send fails. An abstract socket's name starts with ``@``."""
    environ = os.environ if environ is None else environ
    address = environ.get("NOTIFY_SOCKET", "")
    if not address:
        return False
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(address)
            sock.sendall(message.encode("utf-8"))
    except OSError:
        return False
    return True


def judge_postponed(
    state: QueueState, postponed: Sequence[Postponed], now: int
) -> tuple[list[tuple[Postponed, str]], list[str]]:
    """Bound how long a snapshot stays postponed (B4's note).

    Each postponed snapshot is remembered with when it was first postponed;
    one postponed for :data:`POSTPONE_LIMIT` seconds is bounced, as
    ``submodule-unreadable`` (a submodule remote that cannot be read) or
    ``gate-error`` (a git failure on it). A ``queue-config`` postponement is
    the queue's configuration at fault, so it alerts instead. Snapshots no
    longer postponed are forgotten.

    Returns:
        The snapshots to bounce, each with its reason, and alert lines.
    """
    current = {(item.branch, item.snapshot): item for item in postponed}
    for key in [key for key in state.postponed_since if key not in current]:
        del state.postponed_since[key]
    bounce: list[tuple[Postponed, str]] = []
    alerts: list[str] = []
    for key, item in current.items():
        since = state.postponed_since.setdefault(key, now)
        if now - since < POSTPONE_LIMIT:
            continue
        if item.kind == "queue-config":
            alerts.append(f"{item.branch} at {item.snapshot[:12]} has been postponed for "
                          f"{(now - since) // 60} min by the queue's own configuration: "
                          f"{item.detail}")
            continue
        bounce.append((item, "gate-error" if item.kind == "git-failure"
                       else "submodule-unreadable"))
        del state.postponed_since[key]
    return bounce, alerts


def _merges(checkout: Path, base: str, tip: str) -> list[tuple[str, str]]:
    """The candidates a batch tip merged onto ``base``, as ``(branch,
    snapshot)``, from its merge commits (second parent and message)."""
    done = gitcmd.run(checkout, "log", "--first-parent", "--format=%P%x00%B%x01",
                      f"{base}..{tip}", timeout=60)
    found = []
    for record in gitcmd.text(done.stdout).split("\x01"):
        parents, _, message = record.strip().partition("\0")
        ids = parents.split()
        if len(ids) != 2:
            continue
        subject = message.splitlines()[0] if message else ""
        branch = subject[len("Merge branch '"):].split("' into ", 1)[0] \
            if subject.startswith("Merge branch '") else ""
        if branch:
            found.append((branch, ids[1]))
    return list(reversed(found))


class Queue:
    """One instance's loop. See the module notes.

    Args:
        config: The instance configuration.
        clock: The time, in Unix seconds (passed in for tests).
        log: Receives one line per event.
        poll: How often a gate is polled, in seconds.
        environ: The environment (for the systemd socket).
    """

    def __init__(self, config: InstanceConfig, clock: Callable[[], float] = time.time,
                 log: Callable[[str], None] = print, poll: float = 0.5,
                 environ: Mapping[str, str] | None = None) -> None:
        self.config = config
        self._clock = clock
        self._log = log
        self._poll = poll
        self._environ = os.environ if environ is None else environ
        self.store = RecordStore(config.store, branch=config.store_branch or "latest")
        if config.store_branch is None:
            found = gitcmd.try_git(config.store, "symbolic-ref", "--quiet", "--short",
                                   "refs/remotes/origin/HEAD")
            if found and found.startswith("origin/"):
                self.store = RecordStore(config.store, branch=found[len("origin/"):])
        self.state_path = config.state_dir / "state.json"
        self.state = QueueState()
        self.identity = local_identity()
        self.lease: Lease | None = None
        self.plugin: Plugin | None = None
        self.runner: GateRunner | None = None
        self.keeper: HoldKeeper | None = None
        self.host = socket.gethostname()
        self._renewed_at = 0.0
        self._started = False
        self._stopped = False
        self._status: dict = {}
        self._gate_started: float | None = None

    # --- life cycle ---------------------------------------------------------

    def start(self) -> None:
        """Load the state, count the restart, and tell systemd it is ready."""
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        now = int(self._clock())
        self._read_plugin_locally()
        try:
            self.state = load_state(self.state_path)
        except StateError as error:
            aside = self.state_path.with_name(f"{self.state_path.name}.bad-{now}")
            os.replace(self.state_path, aside)
            self.state = QueueState()
            self._alert("state", f"the state file could not be read ({error}); it was moved "
                        f"to {aside} and the queue starts afresh (strikes and arrivals lost)")
        self.state.restarts = [t for t in self.state.restarts if now - t < 3600] + [now]
        if len(self.state.restarts) > RESTART_LIMIT:
            self._alert("restarts", f"the queue restarted {len(self.state.restarts)} times "
                        "in the last hour")
        else:
            self._clear("restarts")
        self._started = True
        # Take the lease now, so a batch in flight at the last stop is
        # settled before anything else; a standby just stands by.
        self._hold_lease(now)
        self._save()
        sd_notify("READY=1", self._environ)

    def stop(self) -> None:
        """Release the hold and the lease, and save the state. Idempotent."""
        if self._stopped or not self._started:
            return
        self._stopped = True
        now = self._clock()
        if self.keeper is not None:
            self.keeper.release(now)
        if self.lease is not None:
            try:
                release(self.store, self.config.repo, self.lease, self.config.lease_ttl)
            except (LeaseError, StoreError) as error:
                self._log(f"cannot release the lease: {error}")
            self.lease = None
        self._save()

    def run_forever(self) -> None:
        """Run rounds until SIGTERM or SIGINT, then stop cleanly."""
        stopping = []

        def on_signal(signum, frame):
            stopping.append(signum)
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, on_signal)
        self.start()
        try:
            while not stopping:
                self.round()
                deadline = time.monotonic() + self.config.interval
                while time.monotonic() < deadline and not stopping:
                    sd_notify("WATCHDOG=1", self._environ)
                    time.sleep(min(5.0, max(0.0, deadline - time.monotonic())))
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    # --- one round ----------------------------------------------------------

    def round(self) -> RoundReport:
        """One round; never raises for the queue's own errors, which alert."""
        report = RoundReport()
        sd_notify("WATCHDOG=1", self._environ)
        now = int(self._clock())
        if not self._hold_lease(now):
            self._write_metrics(now, [])
            self._save()
            return report
        report.leased = True
        try:
            self._round(report, now)
        except Exception as error:  # noqa: BLE001 - never stuck: alert, and go on next round
            self._alert(f"failed:{type(error).__name__}",
                        f"the round failed ({type(error).__name__}): {error}")
            report.alerts.append(str(error))
        else:
            for key in [key for key in self.state.alerts if key.startswith("failed:")]:
                self._clear(key)
        finally:
            self.state.in_flight = None
            self._save()
        return report

    def tick(self) -> None:
        """Called while a gate runs: ping the watchdog, renew the lease."""
        sd_notify("WATCHDOG=1", self._environ)
        now = self._clock()
        if self.lease is not None and now - self._renewed_at >= self.config.renew_every:
            try:
                self.lease = renew(self.store, self.config.repo, self.lease, int(now),
                                   self.config.lease_ttl)
                self._renewed_at = now
            except (LeaseLost, LeaseError, StoreError) as error:
                # The gate's own compare-and-swap keeps the landing safe; the
                # next round takes the lease again or stands by.
                self._log(f"cannot renew the lease during a gate: {error}")

    def _hold_lease(self, now: int) -> bool:
        config = self.config
        try:
            if self.lease is None:
                self.lease = acquire(self.store, config.repo, config.instance, self.identity,
                                     now, config.lease_ttl)
                self._renewed_at = now
                if self.lease.reclaimed:
                    self.state.count(f"lease_reclaims:{self.lease.reclaimed}")
                    self._log(f"took over the lease ({self.lease.reclaimed})")
                self._clear("primary-stale")
                self._on_first_lease(now)
            elif now - self._renewed_at >= config.renew_every:
                self.lease = renew(self.store, config.repo, self.lease, now, config.lease_ttl)
                self._renewed_at = now
            return True
        except LeaseHeld as held:
            other = held.lease
            window = AGENT_HARBOR_LEASE_STALE if other.foreign else config.lease_ttl
            heartbeat = other.expires_at - window
            if now - heartbeat > HEARTBEAT_LIMIT:
                self._alert("primary-stale",
                            f"standby {config.instance} on {self.host}: the primary "
                            f"{other.holder}'s heartbeat is {(now - heartbeat) // 60} min old; "
                            "the standby takes over once its lease expires")
            else:
                self._clear("primary-stale")
            return False
        except LeaseLost as error:
            self._log(str(error))
            self.lease = None
            return False
        except (LeaseError, StoreError) as error:
            self._alert("lease", f"the lease cannot be read or written: {error}")
            return False

    def _on_first_lease(self, now: int) -> None:
        """Once this process holds the lease: clear what a previous run left."""
        try:
            self.store.prune_private_refs()
        except StoreError as error:
            self._log(f"cannot prune the store's private refs: {error}")
        self._recover(now)

    def _recover(self, now: int) -> None:
        """A batch in flight at the last stop: landed, or abandoned."""
        in_flight, self.state.in_flight = self.state.in_flight, None
        if not in_flight:
            return
        config = self.config
        tip, base = in_flight["tip"], in_flight["base"]
        try:
            landing_tip = fetch_landing_tip(config.checkout, config.remote, config.landing_branch)
        except LandingError as error:
            self._log(f"cannot tell whether the batch in flight landed: {error}; abandoned")
            return
        first_parent = gitcmd.run(config.checkout, "rev-list", "--first-parent", landing_tip,
                                  f"^{base}", timeout=60)
        if tip not in gitcmd.text(first_parent.stdout).split():
            self._log(f"the batch in flight ({tip[:12]}) did not land; it is abandoned, and "
                      "its candidates are collected again")
            return
        landed = _merges(config.checkout, base, tip)
        self._log(f"the batch in flight ({tip[:12]}) landed before the restart: recording it")
        entries, _ = registry_entries(self.store, config.repo)
        sessions = {item.branch: item.session for item in entries}
        result = LandingResult(landed=list(landed), landed_tip=tip)
        self._report(LandingResult() if not landed else result, [], sessions, landing_tip,
                     entries, now, RoundReport())

    def _round(self, report: RoundReport, now: int) -> None:
        config = self.config
        self._phase("collecting", now)
        try:
            landing_tip = fetch_landing_tip(config.checkout, config.remote, config.landing_branch)
        except LandingError as error:
            self._alert("forge", f"cannot reach {config.remote} for {config.landing_branch}: "
                        f"{error}")
            return
        self._clear("forge")
        plugin = self._load_plugin(landing_tip)
        if plugin is None:
            return
        entries, bad = registry_entries(self.store, config.repo)
        self._events("entry:", [f"registry entry {path} cannot be read: {error}"
                                for path, error in bad])
        sessions = {item.branch: item.session for item in entries}
        now_dt = datetime.fromtimestamp(now, timezone.utc)
        tips = fetch_tips(config.checkout, [item.branch for item in entries], config.remote)
        collected = collect(config.checkout, entries, tips, landing_tip, self.state.previous,
                            self.state.arrivals, now_dt, config.max_staleness)
        if collected.missing:
            fetch_commits(config.checkout, list(collected.missing.values()), config.remote)
            collected = collect(config.checkout, entries, tips, landing_tip,
                                self.state.previous, self.state.arrivals, now_dt,
                                config.max_staleness)
            self._unserved(collected.missing, entries, sessions, plugin)
        self.state.arrivals = dict(collected.arrivals)
        by_branch = {item.branch: item for item in entries}
        for branch, snapshot in collected.already_landed.items():
            self._handled(by_branch, branch, snapshot)

        result = LandingResult()
        if collected.candidates:
            runner = self._runner(plugin)
            result = land(
                config.checkout, self._gate(runner), collected.candidates, sessions,
                config.landing_branch, plugin.batch_max, config.state_dir / "cache",
                self.state.strikes, remote=config.remote,
                submodule_hosts=plugin.submodule_hosts,
                deadline=time.monotonic() + MERGE_BUDGET, diagnostics=plugin.diagnostics,
            ) if runner is not None else LandingResult()
        self._report(result, collected.ineligible, sessions, landing_tip, entries, now, report)

    def _report(self, result: LandingResult, ineligible, sessions: Mapping[str, str],
                landing_tip: str, entries: Sequence[BranchEntry], now: int,
                report: RoundReport) -> None:
        config, plugin = self.config, self.plugin
        self._phase("reporting", now)
        now_dt = datetime.fromtimestamp(now, timezone.utc)
        to_bounce, postponed_alerts = judge_postponed(self.state, result.postponed, now)
        extra: list[BounceRecord] = []
        for item, reason in to_bounce:
            extra.append(from_postponed(config.repo, item, reason, config.landing_branch,
                                        landing_tip, sessions.get(item.branch, ""), now_dt,
                                        POSTPONE_LIMIT))
        alerts = report_round(
            self.store, config.repo, config.checkout, config.landing_branch, sessions,
            landing_tip, list(ineligible), result, plugin.notify if plugin else None,
            plugin.diagnostics if plugin else (), now_dt, gate_host=self.host,
            extra_records=extra,
        )
        by_branch = {item.branch: item for item in entries}
        for branch, snapshot in result.landed:
            self._handled(by_branch, branch, snapshot)
            report.landed.append((branch, snapshot))
        if result.landed:
            self.state.last_landing_at = now
            self.state.count("landed", len(result.landed))
        bounced = ([(b.candidate.branch, b.candidate.snapshot, b.reason) for b in result.bounces]
                   + [(i.branch, i.snapshot, i.reason) for i in result.left_out]
                   + [(i.branch, i.snapshot, i.rule) for i in ineligible]
                   + [(r.branch, r.snapshot, r.reason) for r in extra])
        for branch, snapshot, reason in bounced:
            self._handled(by_branch, branch, snapshot)
            self.state.count(f"bounces:{reason}")
        for item in result.already_landed:
            self._handled(by_branch, item.branch, item.snapshot)
        report.bounced += bounced
        lines = list(result.alerts) + list(alerts) + postponed_alerts
        report.alerts += lines
        self._events("round:", lines)
        if self.runner is not None and self.runner.broken:
            self._alert("broken", f"the gate checkout cannot be trusted: {self.runner.broken}")

        handled = {(b, s) for b, s in report.landed} | {(b, s) for b, s, _ in bounced}
        deferred = {(i.branch, i.snapshot) for i in result.deferred}
        postponed = {(i.branch, i.snapshot) for i in result.postponed}
        waiting = [(branch, snapshot, arrived) for (branch, snapshot), arrived
                   in sorted(self.state.arrivals.items(), key=lambda kv: kv[1])
                   if (branch, snapshot) not in handled]
        self._check_stall(waiting, deferred | postponed, now)
        recent = self._status.get("landed", []) + [
            {"branch": b, "snapshot": s, "at": now, "merge": result.landed_tip}
            for b, s in report.landed]
        recent_bounces = self._status.get("bounces", []) + [
            {"branch": b, "snapshot": s, "reason": r, "at": now} for b, s, r in bounced]
        self._status["landed"] = recent[-RECENT:]
        self._status["bounces"] = recent_bounces[-RECENT:]
        self._status["waiting"] = [
            {"branch": b, "snapshot": s, "arrived_at": int(a.timestamp()),
             "state": ("deferred" if (b, s) in deferred else
                       "postponed" if (b, s) in postponed else "candidate")}
            for b, s, a in waiting]
        self._phase("idle", now)
        self._write_metrics(now, waiting)

    # --- pieces of a round ----------------------------------------------------

    def _handled(self, by_branch: Mapping[str, BranchEntry], branch: str, snapshot: str) -> None:
        entry = by_branch.get(branch)
        if entry is not None:
            self.state.previous[(branch, entry.registered_at)] = snapshot
        self.state.arrivals.pop((branch, snapshot), None)

    def _unserved(self, missing: Mapping[str, str], entries: Sequence[BranchEntry],
                  sessions: Mapping[str, str], plugin: Plugin) -> None:
        """A closing tip origin no longer serves: handled, reported once."""
        by_branch = {item.branch: item for item in entries}
        for branch, snapshot in missing.items():
            item = by_branch.get(branch)
            if item is None or item.state != "closed" or item.closed_tip != snapshot:
                continue  # an active branch's tip will be fetched next round
            self._handled(by_branch, branch, snapshot)
            if (branch, snapshot) in self.state.unserved:
                continue
            self.state.unserved.add((branch, snapshot))
            line = (f"{self.config.repo}: {branch} closed at {snapshot[:12]}, which origin no "
                    "longer serves; nothing to land")
            self._log(line)
            if plugin.notify is not None and sessions.get(branch):
                delivery = send(plugin.notify, sessions[branch], line)
                if delivery.delivered_to is None:
                    self._log(f"could not tell {branch}: {'; '.join(delivery.errors)}")

    def _load_plugin(self, landing_tip: str) -> Plugin | None:
        try:
            plugin = load_plugin(self.config.checkout, landing_tip)
        except PluginError as error:
            self._alert("plugin", f"{error}; the queue keeps the last valid plug-in"
                        if self.plugin else f"{error}; the queue cannot run without one")
            return self.plugin
        if plugin.landing_branch != self.config.landing_branch:
            self._alert("plugin", f"the plug-in names {plugin.landing_branch} as the landing "
                        f"branch, but this instance lands {self.config.landing_branch}")
            return None
        self._clear("plugin")
        self.plugin = plugin
        return plugin

    def _read_plugin_locally(self) -> None:
        """At start, the landing tip's plug-in (or, when the forge cannot be
        reached, the one last fetched), so start-up alerts can be delivered;
        replaced by the landing tip's in each round."""
        config = self.config
        try:
            revision = fetch_landing_tip(config.checkout, config.remote, config.landing_branch)
        except LandingError:
            revision = f"refs/remotes/{config.remote}/{config.landing_branch}"
        try:
            self.plugin = load_plugin(config.checkout, revision)
        except PluginError:
            self.plugin = None

    def _runner(self, plugin: Plugin) -> GateRunner | None:
        config = self.config
        if self.keeper is None or self.keeper.settings != plugin.hold:
            if self.keeper is not None:
                self.keeper.release(self._clock())
            first = self.keeper is None
            self.keeper = HoldKeeper(config.checkout, config.remote, config.instance,
                                     plugin.hold, self._log)
            if first and self.lease is not None:
                # Holds a previous run of this instance left (lease holder only).
                self.keeper.release_leftovers()
        if self.runner is None or self.runner.settings != plugin.gate:
            if self.runner is not None and self.runner.broken:
                return None  # a new runner only after the operator's repair: restart
            self.runner = GateRunner(
                config.checkout, config.remote, config.landing_branch, plugin.gate, self.keeper,
                config.state_dir / "work", self._log, workspace_root=config.workspace_root,
                tick=self.tick, poll=self._poll)
        return self.runner

    def _gate(self, runner: GateRunner) -> Callable[[str, str], GateOutcome]:
        def gate(tip: str, base: str) -> GateOutcome:
            now = self._clock()
            self.state.in_flight = {"tip": tip, "base": base}
            self._save()
            merged = _merges(self.config.checkout, base, tip)
            self._status["gate"] = {"tip": tip, "base": base, "started_at": int(now),
                                    "candidates": [branch for branch, _ in merged]}
            self._phase("gating", int(now))
            before_unleased, before_steps = runner.unleased_total, runner.steps_total
            started = time.monotonic()
            try:
                return runner.run(tip, base)
            finally:
                self.state.counters["gate_duration_seconds"] = int(time.monotonic() - started)
                self.state.count("gate_unleased", runner.unleased_total - before_unleased)
                self.state.count("gate_steps", runner.steps_total - before_steps)
                self.state.in_flight = None
                self._status["gate"] = None
                self._save()
        return gate

    def _check_stall(self, waiting: Sequence[tuple[str, str, datetime]],
                     not_waiting_on_us: set[tuple[str, str]], now: int) -> None:
        counted = [(b, s, a) for b, s, a in waiting if (b, s) not in not_waiting_on_us]
        if not counted:
            self._clear("stalled")
            return
        branch, snapshot, arrived = counted[0]
        since = max(int(arrived.timestamp()), self.state.last_landing_at or 0)
        if now - since >= STALL_LIMIT:
            self._alert("stalled", f"{branch} at {snapshot[:12]} has waited "
                        f"{(now - int(arrived.timestamp())) // 60} min with no landing for "
                        f"{(now - since) // 60} min")
        else:
            self._clear("stalled")

    # --- alerts, status, metrics, state -----------------------------------------

    def _alert(self, key: str, text: str) -> None:
        """Raise an alert: sent once, until it clears."""
        if key in self.state.alerts:
            return
        line = f"landing-queue {self.config.repo} ({self.config.instance} on {self.host}): {text}"
        self._log("ALERT " + line)
        notify: NotifySettings | None = self.plugin.notify if self.plugin else None
        if notify is not None and self.config.alert_to:
            delivery = send(notify, self.config.alert_to, line)
            if delivery.delivered_to is None:
                self._log(f"the alert could not be delivered: {'; '.join(delivery.errors)}")
                return  # retried next round
        self.state.alerts[key] = int(self._clock())

    def _clear(self, key: str) -> None:
        if self.state.alerts.pop(key, None) is not None:
            self._log(f"alert cleared: {key}")

    def _events(self, prefix: str, lines: Sequence[str]) -> None:
        """Alerts for this round's lines; one that does not recur clears."""
        keys = {prefix + line for line in lines}
        for line in lines:
            self._alert(prefix + line, line)
        for key in [key for key in self.state.alerts if key.startswith(prefix)
                    and key not in keys]:
            self._clear(key)

    def _phase(self, phase: str, now: int) -> None:
        if self._status.get("phase") != phase:
            self._status["phase_since"] = now
        self._status.update(instance=self.config.instance, host=self.host, written_at=now,
                            phase=phase)
        self._status.setdefault("gate", None)
        self._status.setdefault("waiting", [])
        try:
            write_status(self.store, self.config.repo, self._status)
        except StoreError as error:
            self._log(f"cannot write the status record: {error}")

    def _write_metrics(self, now: int, waiting: Sequence[tuple[str, str, datetime]]) -> None:
        """The policy's metrics, as a node_exporter textfile."""
        path = self.config.metrics_file
        if path is None:
            return
        repo = self.config.repo
        label = f'repo="{repo}"'
        oldest = min((int(a.timestamp()) for _, _, a in waiting), default=now)
        last = self.state.last_landing_at
        lines = [
            ("landing_queue_depth", "gauge", [(label, len(waiting))]),
            ("landing_oldest_candidate_age_seconds", "gauge", [(label, now - oldest)]),
            ("landing_last_landed_age_seconds", "gauge",
             [(label, now - last if last is not None else -1)]),
            ("landing_gate_duration_seconds", "gauge",
             [(label, self.state.counters.get("gate_duration_seconds", 0))]),
            ("landing_bounces_total", "counter",
             [(f'{label},reason="{key.split(":", 1)[1]}"', value)
              for key, value in sorted(self.state.counters.items())
              if key.startswith("bounces:")]),
            ("landing_lease_reclaims_total", "counter",
             [(label, sum(v for k, v in self.state.counters.items()
                          if k.startswith("lease_reclaims:")))]),
            ("landing_gate_unleased_total", "counter",
             [(label, self.state.counters.get("gate_unleased", 0))]),
            ("landing_gate_steps_total", "counter",
             [(label, self.state.counters.get("gate_steps", 0))]),
            ("landing_landed_total", "counter", [(label, self.state.counters.get("landed", 0))]),
            ("landing_lease_held", "gauge", [(label, int(self.lease is not None))]),
            ("landing_alerts_active", "gauge", [(label, len(self.state.alerts))]),
            ("landing_hold_active", "gauge",
             [(label, int(bool(self.keeper and self.keeper.active)))]),
        ]
        text = []
        for name, kind, samples in lines:
            text.append(f"# TYPE {name} {kind}")
            text += [f"{name}{{{labels}}} {value}" for labels, value in samples]
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{os.getpid()}")
        temporary.write_text("\n".join(text) + "\n")
        os.replace(temporary, path)  # node_exporter never reads half a file

    def _save(self) -> None:
        save_state(self.state_path, self.state)


__all__ = ["ConfigError", "InstanceConfig", "Queue", "RoundReport", "judge_postponed",
           "sd_notify"]
