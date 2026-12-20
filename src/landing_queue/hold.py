"""The hold: refs that tell direct pushers a gate is running.

While the queue gates a batch, a contributor who pushes the landing branch
directly races the gate: if the push lands first, the gate's landing push
loses its compare-and-swap and the gate runs again. So while it gates, the
queue publishes a **hold** on the target's remote, and the repository's
pre-push hook reads it with one ``ls-remote`` and either refuses the direct
push or warns about it, as the project's ``hold.refuse`` setting says.

A hold is cooperative and best effort. It is not a safety property: the
landing push's compare-and-swap is. So nothing here ever fails a gate. A
hold that cannot be pushed, renewed or released is logged and the queue
gates without it, and an unreleased hold lapses at its ``expires``.

The ref
-------

``refs/landing/hold/<instance>/<started>-<expires>``, both times in whole
Unix seconds, pointing at the batch's base (a commit the remote already
has). ``<instance>`` is the queue instance's name with every character
outside ``[A-Za-z0-9._-]`` replaced by ``-`` (:func:`instance_component`).
The name carries everything a reader needs, so the hook needs no fetch.

The queue's side (:class:`HoldKeeper`)
--------------------------------------

* ``expires`` is at most ``ttl`` ahead, and the queue renews it every
  ``renew`` seconds with one atomic push that creates the renewed ref and
  deletes the old one. A queue that dies releases the branch within
  ``ttl``.
* **Cap.** A hold counts for at most ``cap`` seconds after ``started``,
  however often it is renewed, and the queue never writes an ``expires``
  later than ``started + cap``. So a reader may rely on ``expires`` alone.
* **Streak.** A hold taken less than ``gap`` seconds after the previous one
  was released keeps that one's ``started``, so back-to-back gates share
  one cap.
* **Gap.** When a streak reaches its cap, the queue releases its hold and
  takes none for ``gap`` seconds: the direct pushers' window, which they
  get however busy the queue is. The streak lives in memory; a restarted
  queue starts a new one.
* **Leftovers.** :meth:`HoldKeeper.release_leftovers` deletes every hold
  of this instance that a previous run left behind. Only the holder of the
  queue lease may call it, because another process under the same instance
  name would be gating under the same name.
* **The operator's override** is deleting the ref. A renewal that finds
  its hold gone does not recreate it: the queue gates on without a hold.
* **Its own repository.** The keeper takes, renews and releases holds
  while candidate code runs in the gate checkout, and that code can write
  the checkout's ``.git/config``. git runs programs that configuration
  names (``remote.<name>.receivepack``, ``core.sshCommand``, a URL
  rewritten to ``ext::``), so a push from the checkout would run them in
  the queue process, outside the gate's wrap. The keeper therefore works
  in a bare repository of its own (:func:`prepare_hold_repository`): its
  configuration is the operator's remote settings, copied from the
  checkout once, when the keeper is made between gates, and it reads the
  checkout's objects through ``objects/info/alternates`` (objects carry no
  configuration).
* **With hooks.** Every hold push runs the repository's pre-push hooks
  (the landing policy's "no write skips a hook"): never ``--no-verify``,
  never a ``core.hooksPath`` that switches them off. The hooks that run
  are a copy of the checkout's hooks directory (``core.hooksPath`` when
  set), taken with the remote settings, before any candidate code ran,
  and named with ``-c core.hooksPath``; so a hook a check rewrote in the
  checkout never runs in the queue's process. The hooks recognise a push
  of hold refs only by the exact name
  (:func:`landing_queue.refnames.is_hold_ref`) and pass it. A refusal is
  obeyed: that hold is not published, and the queue gates without it.
  The keeper pushes nothing but hold refs.

The hook's side (:func:`check_holds`)
-------------------------------------

A hold is in force while ``now < expires`` (and, when the reader keeps its
own cap constant, ``now < started + cap``; such a constant must be at least
the project's ``hold.cap``, or it cuts every hold short). Holds of the
pusher's own instance (:data:`INSTANCE_VARIABLES`) are skipped, so the
queue's own landing push is never held off by its own hold. **An
unreadable hold means not held**: an ``ls-remote`` that fails or takes
longer than :data:`LS_REMOTE_TIMEOUT`, or any other error, gives no hold,
and a ref whose stamp does not parse is ignored while the others still
count.

Times are passed in by the caller, so every rule here is testable without
waiting. The format is the one the landing-queue policy calls "the hold",
so hooks written for either implementation read the other's holds.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.refnames import is_commit_id, is_hold_ref

#: Where hold refs live on the target's remote.
HOLD_PREFIX = "refs/landing/hold/"

#: How long the hook waits for ``ls-remote`` before it treats the holds as
#: unreadable, and so as not held. This bounds the remote round trip, as
#: the policy does. Before it, :func:`gitcmd.git_env` reads the local
#: ``core.sshCommand`` (milliseconds, at most 30 s), and stopping a timed-out
#: command takes up to 7 s more, so a hook that needs a hard wall-clock
#: bound must enforce it around the whole check.
LS_REMOTE_TIMEOUT = 60.0

#: How long the queue waits for one hold push. A hold is advice, so a slow
#: remote costs the hold, never the gate's time. One keeper call makes at
#: most three remote calls (push, list, push), so on a stalled remote it can
#: block for about a minute and a half, longer than ``ttl``: the queue loop
#: runs renewals off the gate's own thread.
PUSH_TIMEOUT = 30.0

#: The largest ``ttl`` or ``cap`` accepted. It keeps ``expires`` within the
#: 12 digits a hold stamp may have, for as long as Unix time has 10.
MAX_SECONDS = 10**9

#: The environment variables naming the pusher's own instance, whose holds
#: the hook skips. The first is this project's; the second is the name
#: hooks already deployed for the landing-queue policy read, kept so a
#: repository can move between implementations without changing its hook.
INSTANCE_VARIABLES = ("LANDING_QUEUE_HOLD_INSTANCE", "AH_LANDING_HOLD_INSTANCE")

# The last component of a hold ref: "<started>-<expires>", 1 to 12 digits
# each, as the policy fixes it. Anything else is not a hold.
_STAMP = re.compile(r"(\d{1,12})-(\d{1,12})")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")


class HoldError(Exception):
    """A hold setting or an instance name is invalid."""


@dataclass(frozen=True)
class HoldSettings:
    """A project's hold settings, in seconds.

    The defaults are the landing-queue policy's values. A project states
    its own in its plug-in's ``[hold]`` table.

    Attributes:
        cap: The longest a streak of holds counts, from its ``started``.
        gap: How long after a streak reaches its cap no hold is taken, and
            how soon after a release a new hold still continues the streak.
        ttl: How far ahead a hold's ``expires`` is set.
        renew: How often a held hold is renewed. At most ``ttl / 2``, so
            one failed renewal does not let the hold lapse mid-gate.
        refuse: Whether the hook refuses a direct push while a hold is in
            force (``True``), or only warns and lets it through.
    """

    cap: int = 1800
    gap: int = 600
    ttl: int = 180
    renew: int = 60
    refuse: bool = True

    def validate(self) -> None:
        """Raise :class:`HoldError` naming the first setting that is wrong."""
        if self.ttl <= 0:
            raise HoldError("hold.ttl must be positive")
        if self.renew <= 0 or 2 * self.renew > self.ttl:
            raise HoldError(
                f"hold.renew ({self.renew} s) must be positive and at most half of "
                f"hold.ttl ({self.ttl} s)"
            )
        if self.cap < self.ttl:
            raise HoldError(f"hold.cap ({self.cap} s) must be at least hold.ttl ({self.ttl} s)")
        if self.cap > MAX_SECONDS:
            raise HoldError(f"hold.cap must be at most {MAX_SECONDS} s")
        # A gap of 0 would give direct pushers no window at all after a
        # capped streak, which the policy guarantees them.
        if self.gap <= 0:
            raise HoldError("hold.gap must be positive")


@dataclass(frozen=True, order=True)
class Hold:
    """One hold ref, as its name gives it."""

    instance: str
    started: int
    expires: int

    @property
    def ref(self) -> str:
        return f"{HOLD_PREFIX}{self.instance}/{self.started}-{self.expires}"

    def in_force(self, now: int, cap: int | None = None) -> bool:
        """Whether this hold still counts at ``now``, under an optional cap."""
        if now >= self.expires:
            return False
        return cap is None or now < self.started + cap


def instance_component(name: str) -> str:
    """The ``<instance>`` component of a hold ref, for an instance name.

    Every character outside ``[A-Za-z0-9._-]`` becomes ``-``. A result that
    git would still refuse as a ref component (one starting or ending with
    ``.``, holding ``..`` or ending in ``.lock``; git-check-ref-format(1))
    has its dots replaced too.

    Raises:
        HoldError: the name is empty.
    """
    if not name:
        raise HoldError("a hold needs a non-empty instance name")
    component = _UNSAFE.sub("-", name)
    if (
        component.startswith(".")
        or component.endswith(".")
        or ".." in component
        or component.endswith(".lock")
    ):
        component = component.replace(".", "-")
    return component


def parse_hold_ref(ref: str) -> Hold | None:
    """The hold a full ref name describes, or ``None`` if it is not one."""
    if not ref.startswith(HOLD_PREFIX):
        return None
    instance, _, stamp = ref[len(HOLD_PREFIX):].rpartition("/")
    match = _STAMP.fullmatch(stamp)
    if not instance or match is None:
        return None
    return Hold(instance=instance, started=int(match.group(1)), expires=int(match.group(2)))


def _list_hold_refs(
    checkout: Path, remote: str, timeout: float
) -> list[tuple[str, str]]:
    """``(ref, object id)`` for every ref under :data:`HOLD_PREFIX` on ``remote``.

    Raises:
        gitcmd.GitError: ls-remote failed or ran longer than ``timeout``.
    """
    done = gitcmd.run(
        checkout, "ls-remote", "--end-of-options", remote, f"{HOLD_PREFIX}*", timeout=timeout
    )
    if done.returncode != 0:
        raise gitcmd.GitError(f"git ls-remote {remote} failed: {gitcmd.text(done.stderr)}")
    refs = []
    for line in gitcmd.text(done.stdout).splitlines():
        oid, _, ref = line.partition("\t")
        # ls-remote patterns match the tail of a ref name, so a ref that
        # merely ends like a hold (refs/x/refs/landing/hold/...) is dropped.
        if ref.startswith(HOLD_PREFIX):
            refs.append((ref, oid))
    return refs


def list_holds(checkout: Path, remote: str, timeout: float = LS_REMOTE_TIMEOUT) -> list[Hold]:
    """Every parseable hold on ``remote``, sorted.

    Raises:
        gitcmd.GitError: the remote could not be read.
    """
    holds = (parse_hold_ref(ref) for ref, _ in _list_hold_refs(checkout, remote, timeout))
    return sorted(hold for hold in holds if hold is not None)


# --- The keeper's own repository ---------------------------------------------

#: The checkout configuration a hold push needs, copied into the keeper's
#: repository: how the remote is reached and authenticated. Keys as
#: ``git config --list`` prints them (section and variable lower case).
#: ``remote.<name>.`` is added for the keeper's remote.
_COPIED_PREFIXES = ("url.", "credential.", "http.", "protocol.")
_COPIED_KEYS = ("core.sshcommand",)


def _is_local_path(value: str) -> bool:
    """Whether a remote URL is a local path rather than a URL or an
    scp-like ``host:path`` (git-push(1), GIT URLS)."""
    if "://" in value:
        return False
    colon, slash = value.find(":"), value.find("/")
    return colon < 0 or (0 <= slash < colon)


def _absolute(value: str, checkout: Path) -> str:
    """A relative local path is resolved against the checkout, as git
    there would; anything else is kept."""
    if _is_local_path(value) and not Path(value).is_absolute():
        return str((checkout / value).resolve())
    return value


def prepare_hold_repository(checkout: Path, remote: str, repository: Path) -> str:
    """Make ``repository`` a fresh bare repository for hold pushes to
    ``remote``; return the remote as the keeper names it there.

    Its ``hooks`` directory is a copy of the checkout's hooks directory,
    as git resolves it (``core.hooksPath`` when set), with links followed,
    so hold pushes run the repository's own pre-push hooks as they were
    now (:func:`hooks_dir`).

    The repository holds a copy of the checkout's remote settings (the
    remote's ``remote.<name>.*``, ``url.*``, ``credential.*``, ``http.*``,
    ``protocol.*`` and ``core.sshCommand``), read once, now, and reads the
    checkout's objects through ``objects/info/alternates``. A relative
    local path as the remote, or as its URL, is made absolute, since the
    keeper runs git in ``repository``, not in the checkout. Call it only
    while no candidate code runs in the checkout (between gates), since
    its configuration is what is copied.

    Raises:
        gitcmd.GitError: the checkout or the repository could not be read
            or written.
        OSError: the same, from the file system.
    """
    common = gitcmd.git(checkout, "rev-parse", "--path-format=absolute", "--git-common-dir")
    source = Path(gitcmd.git(checkout, "rev-parse", "--path-format=absolute",
                             "--git-path", "hooks"))
    _refuse_hooks_in_work_tree(checkout, source)
    listed = gitcmd.run(checkout, "config", "--local", "--includes", "--list", "-z")
    if listed.returncode != 0:
        raise gitcmd.GitError(f"cannot read the configuration of {checkout}: "
                              f"{gitcmd.text(listed.stderr)}")
    if repository.exists() or repository.is_symlink():
        shutil.rmtree(repository)
    repository.parent.mkdir(parents=True, exist_ok=True)
    done = gitcmd.run(repository.parent, "init", "--quiet", "--bare", "--", str(repository))
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot make {repository}: {gitcmd.text(done.stderr)}")
    own = f"remote.{remote.lower()}."
    named = False
    for entry in gitcmd.text(listed.stdout).split("\0"):
        key, _, value = entry.partition("\n")
        if not key:
            continue
        lowered = key.lower()
        if lowered.startswith(own):
            named = True
            if lowered.endswith((".url", ".pushurl")):
                value = _absolute(value, checkout)
            key = f"remote.{remote}.{key[len(own):]}"
        elif not (lowered.startswith(_COPIED_PREFIXES) or lowered in _COPIED_KEYS):
            continue
        added = gitcmd.run(repository, "config", "--file", str(repository / "config"),
                           "--add", "--end-of-options", key, value)
        if added.returncode != 0:
            raise gitcmd.GitError(f"cannot copy {key} into {repository}: "
                                  f"{gitcmd.text(added.stderr)}")
    alternates = repository / "objects" / "info" / "alternates"
    alternates.parent.mkdir(parents=True, exist_ok=True)
    alternates.write_text(str(Path(common) / "objects") + "\n")
    hooks = hooks_dir(repository)
    # git init's sample hooks are replaced by the checkout's own.
    shutil.rmtree(hooks, ignore_errors=True)
    if source.is_dir():
        shutil.copytree(source, hooks, symlinks=False, ignore_dangling_symlinks=True)
    else:
        hooks.mkdir()
    return remote if named else _absolute(remote, checkout)


def _refuse_hooks_in_work_tree(checkout: Path, source: Path) -> None:
    """Refuse hooks that live in the checkout's work tree.

    Between gates the checkout stays at the last tip it gated, whose files
    a candidate wrote. A hooks directory in the work tree (a worktree-
    relative ``core.hooksPath`` such as ``.githooks``), or a hook that is a
    link into it, would put a candidate's file among the hooks the queue
    runs on every hold push. Such hooks are refused, and the keeper then
    holds no hold.

    Raises:
        gitcmd.GitError: a hook would come from the work tree.
    """
    top = gitcmd.try_git(checkout, "rev-parse", "--show-toplevel")
    if not top:
        return  # a bare checkout has no work tree
    tree = Path(top).resolve()
    git_dirs = [Path(found).resolve() for found in (
        gitcmd.try_git(checkout, "rev-parse", "--absolute-git-dir"),
        gitcmd.try_git(checkout, "rev-parse", "--path-format=absolute", "--git-common-dir"),
    ) if found]

    def under(path: Path, root: Path) -> bool:
        return path == root or root in path.parents

    def inside(path: Path) -> bool:
        """In the work tree: under its top, and not in the repository's
        own git directory (which candidate code does not write through a
        checkout)."""
        resolved = path.resolve()
        return under(resolved, tree) and not any(under(resolved, d) for d in git_dirs)

    if inside(source):
        raise gitcmd.GitError(f"refusing the hooks at {source}: they are in the work tree, "
                              "which candidate code wrote")
    if not source.is_dir():
        return
    for directory, subdirs, files in os.walk(source):
        for name in subdirs + files:
            entry = Path(directory) / name
            if entry.is_symlink() and inside(entry):
                raise gitcmd.GitError(f"refusing the hook {entry}: it links into the work "
                                      "tree, which candidate code wrote")


def hooks_dir(repository: Path) -> Path:
    """Where :func:`prepare_hold_repository` puts the copy of the
    checkout's hooks in ``repository``."""
    return repository / "hooks"


# --- The hook's side ---------------------------------------------------------


@dataclass(frozen=True)
class HoldCheck:
    """What the hook found.

    Attributes:
        in_force: The holds that count against this push, sorted.
        unreadable: Why the holds could not be read, or ``None``. When set,
            ``in_force`` is empty: an unreadable hold means not held.
        ignored: Refs under the hold prefix whose names do not parse.
    """

    in_force: tuple[Hold, ...]
    unreadable: str | None
    ignored: tuple[str, ...]


def exempt_instances(environ: Mapping[str, str]) -> frozenset[str]:
    """The instances whose holds a pusher with this environment skips.

    Each value is mapped through :func:`instance_component`, so naming the
    instance as configured (``gate@ci:4``) exempts its holds just as
    the component (``gate-ci-4``) does.
    """
    return frozenset(
        instance_component(environ[name]) for name in INSTANCE_VARIABLES if environ.get(name)
    )


def check_holds(
    checkout: Path,
    remote: str,
    now: int,
    exempt: frozenset[str] = frozenset(),
    cap: int | None = None,
    timeout: float = LS_REMOTE_TIMEOUT,
) -> HoldCheck:
    """The holds in force on ``remote`` against a push at ``now``.

    Never raises: any error reads as "not held", with the reason in
    ``unreadable``, because a hold is advice and a broken check must never
    stop a push that the full gate would accept.

    Holds belong to the remote, not to a branch: this counts every hold,
    whatever the push's destination. The caller applies the result only to
    a push to the landing branch; a push to any other branch is never held.

    Args:
        checkout: Any local repository; ``remote`` is resolved from it.
        remote: A remote name or URL.
        now: The current time, in Unix seconds.
        exempt: Instances whose holds are skipped (:func:`exempt_instances`).
        cap: The reader's own cap constant, if it keeps one.
        timeout: How long to wait for the remote (see
            :data:`LS_REMOTE_TIMEOUT`).
    """
    try:
        now = _seconds(now)
        refs = _list_hold_refs(checkout, remote, timeout)
        in_force = []
        ignored = []
        for ref, _ in refs:
            hold = parse_hold_ref(ref)
            if hold is None:
                ignored.append(ref)
            elif hold.instance not in exempt and hold.in_force(now, cap):
                in_force.append(hold)
        return HoldCheck(in_force=tuple(sorted(in_force)), unreadable=None, ignored=tuple(ignored))
    except Exception as error:  # noqa: BLE001 - every failure means "not held"
        return HoldCheck(in_force=(), unreadable=str(error) or type(error).__name__, ignored=())


def hold_message(holds: Iterable[Hold], now: int, branch: str, refuse: bool, cap: int) -> str:
    """The hook's message for the holds in force.

    It names the holding instances and the time until the latest cap among
    them (``started + cap``, with the project's ``hold.cap``), which bounds
    the wait; the hold usually ends sooner, when the gate's push finishes.
    """
    now = _seconds(now)
    holds = list(holds)
    names = ", ".join(sorted({hold.instance for hold in holds}))
    ends = [hold.started + cap for hold in holds]
    latest = max(ends, default=now)
    minutes = max(1, math.ceil((latest - now) / 60))
    clock = time.strftime("%H:%M", time.localtime(latest))
    if refuse:
        return (
            f"the landing queue is landing on {branch} (held by {names}); "
            f"retry in {minutes} min (by {clock} at the latest). "
            "Push your registered branch instead, and the queue lands it."
        )
    return (
        f"the landing queue is gating on {branch} (held by {names}, at most {minutes} min "
        f"left, until {clock}). This push goes through, but if it lands first the queue "
        "must gate again. Pushing your registered branch instead lands it through the queue."
    )


# --- The queue's side --------------------------------------------------------


def _seconds(now: float) -> int:
    """``now`` as whole Unix seconds.

    A hold stamp holds digits only, so a fractional time (``time.time()``)
    written into a ref would make a hold every reader ignores.
    """
    return math.floor(now)


def _locked(method):
    """Run a :class:`HoldKeeper` method under the keeper's lock."""

    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    wrapper.__name__ = method.__name__
    wrapper.__doc__ = method.__doc__
    return wrapper



def store_env(store: Path | None) -> dict[str, str]:
    """The environment that names the queue's record store to the hooks
    of a push the queue makes: every such push carries it."""
    return {} if store is None else {"LANDING_STORE": str(store)}


class HoldKeeper:
    """Takes, renews and releases one queue instance's holds.

    Every method is best effort: a failure is passed to ``log`` and the
    keeper carries on as if no hold were held, so the gate never waits on,
    or fails because of, a hold. The methods are serialised by a lock, so
    a heartbeat thread may renew while the gate's thread takes and releases.

    The intended use is one :meth:`take` when a gate push is admitted,
    :meth:`renew` whenever :meth:`renew_due` says so, and one
    :meth:`release` when that push ends, however it ends.

    Attributes:
        instance: The ``<instance>`` component of this keeper's refs.
        holds_total: Holds taken, for the ``landing_holds_total`` metric.
        capped_total: Streaks that reached their cap, for
            ``landing_hold_capped_total``.
    """

    def __init__(
        self,
        checkout: Path,
        remote: str,
        instance: str,
        settings: HoldSettings,
        log: Callable[[str], None],
        *,
        repository: Path,
        store: Path | None = None,
    ) -> None:
        """
        Args:
            checkout: A local repository holding the bases the holds point
                at (the gate checkout). The keeper never runs git in it;
                see ``repository``.
            remote: The target's remote, as a name or URL.
            instance: The queue instance's name; see :func:`instance_component`.
                It must be the same across restarts (a host name, never one
                that includes a pid), or :meth:`release_leftovers` cannot find
                the holds of the run before. Instances of one repository must
                also differ after sanitising (``gate@a`` and ``gate:a`` are
                both ``gate-a``), or they share an exemption and delete each
                other's leftovers.
            settings: The project's hold settings; validated here.
            log: Receives one line per failure or notable event.
            repository: Where the keeper makes its own bare repository
                (:func:`prepare_hold_repository`), replacing whatever is
                there; a path the queue owns, outside the checkout. Make
                the keeper between gates: the checkout's remote settings
                are copied now. A repository that cannot be made is
                logged, and the keeper then holds no hold.

        Raises:
            HoldError: the settings or the instance name are invalid.
        """
        settings.validate()
        self.checkout = checkout
        self.remote = remote
        # The queue's record store, named on every push it makes, so the
        # pre-push hook never takes its no-store path (policy: a queue push
        # always names its store).
        self.store = store
        self.repository: Path | None = repository
        self.hooks_dir = hooks_dir(repository)
        self._remote_here = remote
        try:
            self._remote_here = prepare_hold_repository(checkout, remote, repository)
        except (gitcmd.GitError, OSError) as error:
            log(f"cannot prepare the hold repository {repository}: {error}; "
                "no hold is taken")
            self.repository = None
        self.instance = instance_component(instance)
        self.settings = settings
        self._log = log
        self._lock = threading.RLock()
        self._current: Hold | None = None
        self._target: str | None = None
        self._pushed_at = 0
        # Set when the operator deleted this gate's hold; cleared by release.
        self._overridden = False
        self._streak_started: int | None = None
        self._released_at: int | None = None
        self._gap_until: int | None = None
        self.holds_total = 0
        self.capped_total = 0

    @property
    def active(self) -> bool:
        """Whether a hold is held, for the ``landing_hold_active`` metric."""
        return self._current is not None

    def exemption_env(self) -> dict[str, str]:
        """The environment for the queue's own landing push, so its hook
        skips this instance's holds."""
        return {name: self.instance for name in INSTANCE_VARIABLES}

    @_locked
    def take(self, target: str, now: float) -> Hold | None:
        """Take a hold pointing at ``target``, the batch's base.

        Returns the hold, or ``None`` when none was taken: the gap is open,
        the operator deleted this gate's hold, or the push failed. A hold
        already held is returned unchanged.
        """
        now = _seconds(now)
        if self._current is not None:
            return self._current
        if self._overridden:
            return None
        if not self._is_local_commit(target):
            self._log(f"cannot take a hold at {target!r}: not a commit in {self.checkout}")
            return None
        if self._gap_until is not None and now < self._gap_until:
            return None
        started = now
        settings = self.settings
        if (
            self._streak_started is not None
            and self._released_at is not None
            and now - self._released_at < settings.gap
        ):
            started = self._streak_started
            capped_at = started + settings.cap
            if now >= capped_at:
                # The streak reached its cap while no hold was held: the
                # direct pushers' gap runs from that moment. It is still
                # open now, because the release was less than a gap ago.
                self._end_streak(gap_from=max(capped_at, self._released_at))
                return None
        hold = Hold(self.instance, started, self._expires(started, now))
        if not self._push(f"take hold {hold.ref}", [f"{target}:{hold.ref}"], {}):
            # The push may have landed with its reply lost (a timeout); then
            # the ref would hold direct pushers off with nobody renewing or
            # releasing it. Delete it if it is there.
            found = self._own_holds()
            if found and hold in found:
                self._delete("delete unconfirmed hold", {hold: found[hold]})
            return None
        self._current, self._target, self._pushed_at = hold, target, now
        self._streak_started = started
        self.holds_total += 1
        return hold

    def renew_due(self, now: float) -> bool:
        """Whether :meth:`renew` should run now."""
        return self._current is not None and _seconds(now) - self._pushed_at >= self.settings.renew

    @_locked
    def renew(self, now: float) -> Hold | None:
        """Push the held hold's ``expires`` forward.

        At the cap, the hold is released and the gap opens instead. If the
        atomic replacement fails, the keeper lists the remote for this
        hold's refs (this instance, the same ``started``) and replaces what
        it finds; if it finds none, someone deleted the hold (the
        operator's override), and no hold is taken again until
        :meth:`release`.

        Returns the hold now held, or ``None`` when none is.
        """
        now = _seconds(now)
        current, target = self._current, self._target
        if current is None or target is None:
            return None
        if now >= current.started + self.settings.cap:
            self.release(now)
            self._end_streak(gap_from=now)
            return None
        renewed = Hold(self.instance, current.started, self._expires(current.started, now))
        if renewed == current:
            return current
        if self._push(
            f"renew hold {current.ref}",
            [f"{target}:{renewed.ref}", f":{current.ref}"],
            {current.ref: target},
            quiet=True,
        ):
            self._current, self._pushed_at = renewed, now
            return renewed
        found = self._own_holds()
        if found is None:
            # The remote cannot be read; keep the old hold, which lapses at
            # its expires unless a later renewal gets through.
            return current
        # Only this hold's own refs count: a leftover of an earlier hold
        # (a release that failed) must not make a deleted hold look alive.
        mine = {
            hold.ref: oid
            for hold, oid in found.items()
            if hold.started == current.started and hold != renewed
        }
        if not mine and renewed not in found:
            self._log(
                f"hold {current.ref} was deleted from {self.remote}; "
                "gating on without a hold"
            )
            self._current = None
            self._overridden = True
            self._released_at = now
            return None
        if self._push(
            f"replace holds {', '.join(mine)}",
            [f"{target}:{renewed.ref}", *(f":{ref}" for ref in mine)],
            mine,
        ):
            self._current, self._pushed_at = renewed, now
            return renewed
        return current

    @_locked
    def release(self, now: float) -> None:
        """Delete the held hold, at the end of a gate push.

        It also ends an operator's override, so the next gate push may take
        a hold again. Without a hold, nothing is pushed.
        """
        now = _seconds(now)
        self._overridden = False
        current, target = self._current, self._target
        if current is None or target is None:
            return
        self._current = None
        self._released_at = now
        if self._push(
            f"release hold {current.ref}",
            [f":{current.ref}"],
            {current.ref: target},
            quiet=True,
        ):
            return
        # The ref may have been renamed under us (a renewal whose reply was
        # lost); delete whatever of this hold is there. Failing that, it
        # lapses at its expires.
        found = self._own_holds()
        if found:
            mine = {hold: oid for hold, oid in found.items() if hold.started == current.started}
            if mine:
                self._delete("release holds", mine)

    @_locked
    def release_leftovers(self) -> int:
        """Delete this instance's holds left by a previous run.

        Only the queue lease's holder may call this (see the module
        docstring). The hold this keeper holds is spared. Returns how many
        were deleted.
        """
        found = self._own_holds()
        if not found:
            return 0
        leftovers = {hold: oid for hold, oid in found.items() if hold != self._current}
        if leftovers and self._delete("delete leftover holds", leftovers):
            return len(leftovers)
        return 0

    def _expires(self, started: int, now: int) -> int:
        return min(now + self.settings.ttl, started + self.settings.cap)

    def _end_streak(self, gap_from: int) -> None:
        self.capped_total += 1
        self._gap_until = gap_from + self.settings.gap
        self._streak_started = None
        self._released_at = None

    def _is_local_commit(self, target: str) -> bool:
        # An all-zero id would be pushed as a deletion, so only a commit the
        # checkout really has may be a hold's target.
        if not is_commit_id(target) or self.repository is None:
            return False
        try:
            done = gitcmd.run(
                self.repository, "cat-file", "-e", f"{target}^{{commit}}", timeout=PUSH_TIMEOUT
            )
        except gitcmd.GitError:
            return False
        return done.returncode == 0

    def _own_holds(self) -> dict[Hold, str] | None:
        """This instance's holds on the remote, each with the object it
        points at, or ``None`` if the remote is unreadable."""
        if self.repository is None:
            return None
        try:
            refs = _list_hold_refs(self.repository, self._remote_here, PUSH_TIMEOUT)
        except gitcmd.GitError as error:
            self._log(f"cannot list holds on {self.remote}: {error}")
            return None
        holds = {}
        for ref, oid in refs:
            hold = parse_hold_ref(ref)
            if hold is not None and hold.instance == self.instance:
                holds[hold] = oid
        return holds

    def _delete(self, what: str, holds: dict[Hold, str]) -> bool:
        refs = {hold.ref: oid for hold, oid in holds.items()}
        return self._push(f"{what} {', '.join(refs)}", [f":{ref}" for ref in refs], refs)

    def _push(
        self, what: str, refspecs: list[str], expect: dict[str, str], quiet: bool = False
    ) -> bool:
        """Push ``refspecs`` atomically, with the copied pre-push hooks;
        ``True`` on success.

        ``core.hooksPath`` is pinned to the copy (:func:`hooks_dir`), so
        neither the checkout as a check left it nor a global setting
        decides which hooks run. Every destination must be a hold ref
        (:func:`landing_queue.refnames.is_hold_ref`); anything else is
        refused here, unpushed.

        ``expect`` maps each ref the push deletes to the object it must
        still point at. git reports deleting a ref the remote lacks as a
        success, so without this lease a hold renamed or deleted under the
        keeper would go unnoticed, and an atomic renewal would recreate a
        hold the operator had deleted.

        ``quiet`` leaves an expected failure (one the caller recovers from)
        out of the log.
        """
        if self.repository is None:
            return False
        for spec in refspecs:
            destination = spec.rpartition(":")[2]
            if not is_hold_ref(destination):
                self._log(f"cannot {what}: {destination!r} is not a hold ref")
                return False
        leases = [f"--force-with-lease={ref}:{oid}" for ref, oid in expect.items()]
        from landing_queue.gate import throwaway_global_env  # gate imports this module
        try:
            with throwaway_global_env() as hook_env:
                done = self._push_with(hook_env, leases, refspecs)
        except OSError as error:
            self._log(f"cannot {what}: {error}")
            return False
        except gitcmd.GitError as error:
            self._log(f"cannot {what}: {error}")
            return False
        if done.returncode != 0:
            if not quiet:
                self._log(f"cannot {what}: {gitcmd.text(done.stderr)}")
            return False
        return True

    def _push_with(self, hook_env: dict[str, str], leases: list[str], refspecs: list[str]):
        """Run the atomic hold push with ``hook_env`` (see :meth:`_push`).

        Raises:
            gitcmd.GitError: git could not run or timed out.
        """
        assert self.repository is not None
        return gitcmd.run(
            self.repository,
            "-c",
            f"core.hooksPath={self.hooks_dir}",
            "push",
            "--quiet",
            "--atomic",
            *leases,
            "--end-of-options",
            self._remote_here,
            *refspecs,
            timeout=PUSH_TIMEOUT,
            extra_env={**hook_env, **store_env(self.store)},
        )
