"""The gate: check the batch tip once, then land it by compare-and-swap.

The queue gates a batch once, on its tip ``T``, and lands it with one push
that succeeds only if the landing branch is still at the batch's base ``A``
(policy "Gate once" and "Land"). This module runs that gate.

One gate step
-------------

The gate is **one process**, the queue's ``step`` subcommand, started
under the project's ``gate.wrap`` (an admission or lease wrapper, such as
a RunQuota launcher)::

    <gate.wrap...> python -m landing_queue.cli step --tip T --base A ...

The step (:func:`run_step`) does, in the gate checkout:

1. **Clean.** The checkout must have no tracked changes and no untracked
   files that are not ignored, before ``T`` is checked out and after. A
   file the queue did not put there could change the verdict without
   changing the content that lands. Ignored files (build caches) stay.
2. **Siblings and submodules.** Sibling checkouts move to ``T``'s pins
   (:mod:`landing_queue.siblings`), and submodules to the commits ``T``
   records.
3. **Check.** The plug-in's ``gate.step`` runs on the clean tree. With
   ``gate.certificate`` set, a certificate for exactly ``T``'s tree must
   exist afterwards (:mod:`landing_queue.certificates`): the check
   certifies a working tree, and a tree that changed while it ran is not
   ``T``. A gate re-run for a tree whose certificate the queue already
   accepted reuses it instead of checking again.
4. **Push.** ``T`` to ``refs/heads/<branch>`` with a lease on ``A``: a
   fast-forward, since ``T`` descends from ``A``, that the remote applies
   only while the branch is still at ``A``. It never skips hooks, so the
   repository's own pre-push gate runs.

The check runs the candidates' code, as the queue's own user. Some
precautions keep a check from changing, by accident, what the queue does
afterwards: the step pushes to the URL the runner resolved before the step
started, with the hooks directory the checkout had then; it restores the
checkout's ``config``, hooks and ``info`` (exclude rules) after the check,
and the runner restores them again to the state it found before its first
gate; whatever the check leaves running is killed. They are **not a
defence against a hostile check**: code running as the queue's user can do
whatever that user can. The check, the pins command and the push (whose
hooks may run candidate code) get a throwaway global git configuration
(``GIT_CONFIG_GLOBAL``) that includes the user's, so an inherited
``git config --global`` writes only to it and cannot redirect the push or
the runner's reads of the remote; but a process that clears its
environment, or writes the user's files directly, still can. Running the check as a separate user is what would
close that. The operator accepted this as a known risk on 2026-12-07,
to be revisited with the per-organisation App.
The step's status file is also within the check's reach. The runner
therefore confirms every outcome after the push began against the
remote, ignores the results of a step that died by a signal, and counts a
queue error reported after candidate code ran as no verdict. That last
rule also turns the step's own few late queue errors (a tip that does not
descend from the base, an unrestorable ``.git``) into no verdict, while
the runner's own ``.git`` check still stops the queue. A check behind a
wrap that hides the step's exit status could still have a forged
``red`` stand, against its own batch.
Ignored files (build caches) are kept between gates by design, so a check
can also leave a poisoned cache for the next one.

The runner
----------

The queue process (:class:`GateRunner`) starts the step and takes the hold
(:mod:`landing_queue.hold`) **when the step announces that it has
started**, which is after the wrap admitted it. The step waits until the
hold is in place before it checks anything. Waiting for admission is
therefore neither gate time nor hold time. A thread keeps the hold renewed
and releases it when the step ends, however it ends, so one keeper holds a
streak across gates and a stalled remote never blocks the runner.

``gate.timeout`` runs from the step's start. The step ends its own work a
margin before it (:func:`margin`); the runner then stops the step, its
wrap and the check's process group, and kills them all at the ceiling.
The runner believes no outcome it cannot confirm: a step that says it
landed is checked against the remote, and a gate that ended without a
verdict after its push began is re-read too, since the push may have
landed.

Verdicts
--------

A failed gate is ``red`` only on a verdict about ``T``'s content:

* the check exited with a status the plug-in declares a verdict
  (``gate.red_exit``; any non-zero status when it declares none);
* the sibling pins command said ``T``'s pins are inconsistent;
* a pre-push hook refused the push, unless the plug-in's patterns say the
  refusal was environmental (below).

Everything else gives **no verdict**: something killed by a signal (an
OOM kill), a check that exited with a status the plug-in does not call a
verdict (a dev shell that did not build), a remote that could not be
reached or rejected the update, a check that changed the checkout or
issued no certificate for ``T``. The caller does not bounce on a first
no-verdict outcome (:class:`Strikes`). A timeout is its own outcome. A
gate checkout that was broken before the check ran is a **queue error**:
the queue alerts and bounces no one.

A failed push is judged by **re-reading the landing branch on the
remote**, never from git's exit status (1 for every failure) or its
messages alone: at ``T``, or past it, the push landed; anywhere other than
``A``, it lost a race. Only when the branch is still at ``A`` is the
output read, with this precedence:

1. a ``gate.red_patterns`` match: red, whatever else matches;
2. git itself killed by a signal: no verdict;
3. a connection failure, a ``[remote rejected]`` or ``[rejected]`` ref
   line, or a ``gate.transient_patterns`` match: retried on the same tip,
   then no verdict;
4. a ``gate.infra_patterns`` match: no verdict;
5. anything else: red.

A pattern may name the refusing hook with a ``(?P<hook>...)`` group, and
the outcome carries the hook's name and the last lines of its output.

See git-push(1), ``--porcelain`` and ``--force-with-lease``.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import itertools
import json
import os
import re
import shutil
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path

import landing_queue
from landing_queue import certificates, gitcmd, hookset, localconfig, processes
from landing_queue.gatecall import GateCallError
from landing_queue.pushhooks import PushHooks, PushHooksError
from landing_queue.refguard import guard_ref_move
from landing_queue.signing import Signer, SigningError
from landing_queue.derived import DerivedSettings
from landing_queue.hold import HoldKeeper, store_env
from landing_queue.refnames import is_commit_id

#: Outcome kinds.
LANDED = "landed"
RED = "red"
LOST_RACE = "lost-race"
NO_VERDICT = "no-verdict"
TIMEOUT = "timeout"
QUEUE_ERROR = "queue-error"
#: The derived paths could not be regenerated on the tip (Q2): the
#: generator failed, or wrote a path that is not derived.
REGEN_FAILED = "regeneration-failed"
#: A regenerate-only step ended well (:meth:`GateRunner.regenerate`).
REGENERATED = "regenerated"
#: A repair step's command succeeded, or failed (:meth:`GateRunner.repair`).
REPAIRED = "repaired"
REPAIR_FAILED = "repair-failed"
#: The certificate fast path's steps (:meth:`GateRunner.prepare`,
#: :meth:`GateRunner.land_verified`, :meth:`GateRunner.audit`): a tip
#: checked out with its siblings at its pins, ready to be verified; a
#: verified tip refused the fast path (its derived paths are stale), and
#: so left for a batch; a tip the audit's check passed.
PREPARED = "prepared"
#: With the switch on, a gated tip the step leaves for the queue to push:
#: the step never pushes it itself (it has none of the queue's credentials).
READY = "ready"
NOT_FAST = "not-fast"
CHECKED = "checked"

#: The gate ceiling when the plug-in sets none and has no hold cap to
#: follow; the plug-in loader uses the hold cap instead.
DEFAULT_TIMEOUT = 1800

#: How long the step may wait for admission by default before the runner
#: gives up on it; the wrap's queue is not gate time, but it is bounded.
DEFAULT_ADMISSION_LIMIT = 4 * 3600.0

#: How often the runner logs that the step still waits for admission.
WAIT_REPORT = 300.0

#: Retries of a push the remote rejected, or that failed transiently, on
#: the same tip, and the delay before each.
PUSH_RETRY_DELAYS = (30.0, 120.0)

#: How long the step waits for the runner to say the hold is in place.
#: The hold is advice and best effort, so the step goes on without it.
HOLD_ACK_WAIT = 60.0

#: How long reading or fetching the landing branch may take.
REMOTE_TIMEOUT = 60.0

#: How long the runner waits for the hold thread to release the hold.
HOLD_RELEASE_WAIT = 120.0

#: Gate logs older than this are removed when a gate starts.
LOG_RETENTION = 7 * 86400.0

#: Lines of output an outcome carries: the end of the failing output, and
#: separately the remote's own lines.
TAIL_LINES = 30
REMOTE_LINES = 10

#: The RunQuota launchers export this to the command they run under a
#: lease; its absence means the step runs unleased.
LEASE_VARIABLE = "RUNQUOTA_PARENT_LEASE"

# Exit statuses a shell or launcher reports for a child killed by signal n.
_SIGNAL_EXITS = range(129, 129 + 64)
_REF_LINE = re.compile(r"^[!=+* -]\t[^\t]*\t(?P<status>.*)$", re.MULTILINE)
_GIT_SIGNAL = re.compile(r"died of signal \d+|killed by signal \d+")
# Whether this process is a child subreaper (see become_subreaper).
_subreaper = False
# The parts of the git directory a check must not change for later steps.
_PROTECTED_GIT_PATHS = ("config", "hooks", "info")


@dataclass(frozen=True)
class GateSettings:
    """The plug-in's ``[gate]`` table.

    Attributes:
        step: The check command, run in the gate checkout on the clean
            tip; ``None`` when the push's own hooks are the whole gate.
        wrap: The command prefix the step process runs under (admission,
            a lease); empty for none.
        timeout: The gate ceiling in seconds, from the step's start
            through the end of its push. The push runs the repository's
            own pre-push hooks, so it must cover the check and a full
            hooked push.
        certificate: The target a passing check certifies; ``None`` when
            the check issues no certificate. Needs ``step``.
        red_exit: The check's exit statuses that are verdicts on the
            tree. Empty: every non-zero status that is not a signal.
        red_patterns: Regular expressions over the push output that mark
            a refusal as red; they win over every other pattern.
        infra_patterns: Ones that mark a refusal as environmental.
        transient_patterns: Ones that mark it as worth retrying.
        verify: The certificate fast path's verifier, an argv with the
            placeholders ``{base}``, ``{keys}`` and ``{checkout}``; ``None``
            turns the fast path off (:mod:`landing_queue.fastpath`).
        audit_rate: The share of fast-path landings the audit re-checks,
            from 0 to 1.
        stall_alert: How long a candidate may wait with no landing before
            the stalled alert (Q9), in seconds; ``None`` for the default,
            :meth:`stall_limit`. Longer than ``timeout`` when set.
    """

    step: tuple[str, ...] | None = None
    wrap: tuple[str, ...] = ()
    timeout: int = DEFAULT_TIMEOUT
    certificate: str | None = None
    red_exit: frozenset[int] = frozenset()
    red_patterns: tuple[str, ...] = ()
    infra_patterns: tuple[str, ...] = ()
    transient_patterns: tuple[str, ...] = ()
    verify: tuple[str, ...] | None = None
    audit_rate: float = 1.0
    stall_alert: int | None = None

    def stall_limit(self) -> int:
        """The wait, with no landing, that raises the stalled alert.

        A candidate that arrives just after a landing waits for the gate in
        progress, up to ``timeout``, before a landing can follow, and a red
        batch costs at least two gates before anything lands (the red one,
        then the re-gate without its culprit). So the default covers two
        gates and half an hour, and is never under an hour: three and a
        half hours for a 90-minute gate. Otherwise the alert would fire on
        every red batch, in normal operation.
        """
        if self.stall_alert is not None:
            return self.stall_alert
        return max(STALL_ALERT_FLOOR, 2 * self.timeout + STALL_ALERT_MARGIN)


#: The stalled alert's shortest default wait, and the margin it keeps over
#: two gates (:meth:`GateSettings.stall_limit`).
STALL_ALERT_FLOOR = 3600
STALL_ALERT_MARGIN = 1800


@dataclass(frozen=True)
class GateOutcome:
    """How a gate ended.

    Attributes:
        kind: One of :data:`LANDED`, :data:`RED`, :data:`LOST_RACE`,
            :data:`NO_VERDICT`, :data:`TIMEOUT`, :data:`QUEUE_ERROR`,
            :data:`REGEN_FAILED`, or :data:`REGENERATED` for a
            regenerate-only step.
        detail: What, within the kind: ``check``, ``pins``, ``pre-push``,
            ``killed``, ``environment``, ``checkout-changed``,
            ``certificate``, ``remote-rejected``, ``transient``,
            ``remote-unreachable``, ``stopped``, ``admission``,
            ``checkout``, ``push``, ``step``, ``unconfirmed`` (a result
            the remote does not bear out), ``git-dir`` (``.git`` could not
            be restored).
        message: One line for a log, an alert or a bounce.
        lines: The end of the output that decided it, capped.
        remote_lines: The remote's ``remote:`` lines, capped.
        hook: The refusing hook, when a pattern named it.
        log: The step's log file on the gate host.
        tree: ``T``'s tree.
        certificate: The certificate that covered ``T``, if any.
        reused: Whether that certificate was one the queue had already
            accepted, so the check did not run.
        leased: Whether the step ran under a lease; ``None`` if unknown.
        waited: Seconds the step waited for admission.
        landed_tip: The commit that landed: the tip, or the tip with its
            derived paths regenerated and amended in (Q2).
        refusal: Whether the push was refused by a hook or the remote's
            checks (red or not): the output repair rules are matched
            against (Q12), never a check's.
    """

    kind: str
    detail: str = ""
    message: str = ""
    lines: tuple[str, ...] = ()
    remote_lines: tuple[str, ...] = ()
    hook: str | None = None
    log: str | None = None
    tree: str | None = None
    certificate: str | None = None
    reused: bool = False
    leased: bool | None = None
    waited: float = 0.0
    landed_tip: str | None = None
    refusal: bool = False

    def to_json(self) -> dict:
        data = asdict(self)
        data["lines"] = list(self.lines)
        data["remote_lines"] = list(self.remote_lines)
        return data

    @classmethod
    def from_json(cls, data: Mapping) -> "GateOutcome":
        if not isinstance(data, Mapping) or not isinstance(data.get("kind"), str):
            raise TypeError("an outcome needs a kind")
        known = {name: data[name] for name in cls.__dataclass_fields__ if name in data}
        known["lines"] = tuple(str(line) for line in known.get("lines", ()))
        known["remote_lines"] = tuple(str(line) for line in known.get("remote_lines", ()))
        return cls(**known)


def is_signal_exit(returncode: int) -> bool:
    """Whether an exit status means death by a signal: negative from
    :mod:`subprocess`, or 128 + n from a shell or launcher in between."""
    return returncode < 0 or returncode in _SIGNAL_EXITS


def margin(timeout: float) -> float:
    """How long before the ceiling the step stops its own work.

    The runner stops the step halfway through the margin and kills
    whatever is left at the ceiling, so everything has ended by
    ``timeout``, and a hold capped at ``timeout`` does not lapse while a
    gate still runs.
    """
    return min(60.0, timeout / 4)


# --------------------------------------------------------------------------
# The step, run inside the wrap
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class StepRequest:
    """What the runner asks the step to gate.

    Attributes:
        checkout: The gate checkout, holding ``tip``.
        tip: ``T``, the batch tip.
        base: ``A``, the landing tip the batch was built on. The plug-in
            is read from it.
        branch: The landing branch's short name.
        url: The landing repository's URL, as the runner resolved it
            before the step started; pushed to and read back from.
        log: The file the step appends its commands' output to.
        state_dir: The queue's gate directory: certificates the queue has
            accepted are recorded here, and push output is written here.
        workspace_root: Where sibling pins are relative to, or ``None``
            when the project has no siblings.
        protected: Paths no sibling pin may name (the record store, say);
            the gate checkout is always protected.
        allow_file_urls: Let submodules use the file transport. Tests only.
        ack: A file the runner creates once it has taken the hold (or
            failed to); the step waits for it after announcing its start,
            so the hold is in place before the check runs. ``None`` when
            no runner holds a hold.
        scratch: A directory of this gate's own for the throwaway git
            configurations; the runner removes it after the gate, however
            the step ended. ``None``: the step makes one in ``state_dir``
            and removes it itself.
        plugin_revision: The commit to read the plug-in from: the one the
            queue last read a valid plug-in at. ``None``: ``base``. An
            invalid plug-in that landed must not stop every gate after it
            (the queue keeps the last valid plug-in it ran).
        regenerate_only: Only regenerate the derived paths on the tip and
            say whether that worked (:data:`REGENERATED`); no check, no push.
        repair_index: Only run the plug-in's repair rule with this index on
            the tip (the landing tip), and say whether it worked
            (:data:`REPAIRED`, :data:`REPAIR_FAILED`); no check, no push.
        mode: The certificate fast path's modes, or ``None``:
            ``prepare`` checks the tip out with its siblings at its pins and
            stops (:data:`PREPARED`), so the queue can run the verifier on
            it; ``verified`` lands a tip a verifier found covered: its
            derived paths must regenerate to nothing new (else
            :data:`NOT_FAST`), and it is pushed without the check and
            without a local certificate; ``audit`` runs the check alone
            (:data:`CHECKED` or ``red``), no certificate, no push.
        managed_hooks: The managed-hooks manifest. With it, the gate
            checkout's hooks directory must hold exactly the ``product``
            hook set before each ref move; ``None``: that check is off (and
            the queue says so at start and in ``status``).
        store: The queue's record store, named to the landing push's hooks
            (``LANDING_STORE``): a queue push always names its store.
        push_user_config: With the switch off, the landing push's hooks get
            a copy of the queue user's own global configuration (its
            credential helper), though the step itself, which runs candidate
            code, gets none: from the user's own files, or
        push_user_global: the queue's ``GIT_CONFIG_GLOBAL`` when it had one.
        queue_pushes: The switch on: the step never pushes; it ends with
            :data:`READY` on the tip it gated, for the queue to push.
        signer: The queue's signer with the switch on: the regeneration
            amend is signed, and the queue's commits are verified against
            the pinned key before the landing push. ``None``: unsigned.
    """

    checkout: Path
    tip: str
    base: str
    branch: str
    url: str
    log: Path
    state_dir: Path
    workspace_root: Path | None = None
    protected: tuple[Path, ...] = ()
    allow_file_urls: bool = False
    ack: Path | None = None
    scratch: Path | None = None
    plugin_revision: str | None = None
    regenerate_only: bool = False
    repair_index: int | None = None
    mode: str | None = None
    managed_hooks: hookset.Manifest | None = None
    store: Path | None = None
    signer: Signer | None = None
    push_user_config: bool = False
    push_user_global: str | None = None
    queue_pushes: bool = False


#: The values of :attr:`StepRequest.mode`.
STEP_MODES = ("prepare", "verified", "audit")


class StatusWriter:
    """Appends the step's events to the status file, one JSON object per
    line, so the runner can follow them while the step runs."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def write(self, event: str, **fields) -> None:
        line = json.dumps({"event": event, "time": time.time(), **fields})
        with open(self.path, "a", encoding="utf-8") as stream:
            stream.write(line + "\n")
            stream.flush()


class StepStopped(BaseException):
    """The step was asked to stop (SIGTERM). A ``BaseException``, so it
    unwinds through ``except Exception`` and stops running children."""


def run_step(
    request: StepRequest,
    status: StatusWriter,
    environ: Mapping[str, str] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> GateOutcome:
    """Gate ``request.tip`` and push it; return how it ended.

    The ``started`` event is written first, before anything that can
    take time. The outcome is also written, as the ``result`` event.
    """
    own_scratch = request.scratch is None
    if own_scratch:
        request.state_dir.mkdir(parents=True, exist_ok=True)
        request = _replace_request(request, scratch=Path(
            tempfile.mkdtemp(prefix="gate-scratch-", dir=request.state_dir)))
    try:
        return _run_step(request, status, environ, clock, sleep)
    except StepStopped:
        # The runner stopped the step (its ceiling, or the queue stopping),
        # possibly in the middle of candidate code or of the step's own
        # clean-up. Leave the checkout as the step found it, clean at the
        # tip, so the next gate does not find "changes the queue did not
        # make": its children first, so none writes after the reset.
        reap_descendants()
        _reset(request.checkout, request.tip)
        raise
    finally:
        if own_scratch:
            shutil.rmtree(request.scratch, ignore_errors=True)


def _replace_request(request: StepRequest, **changes) -> StepRequest:
    data = {name: getattr(request, name) for name in StepRequest.__dataclass_fields__}
    data.update(changes)
    return StepRequest(**data)


def _run_step(
    request: StepRequest,
    status: StatusWriter,
    environ: Mapping[str, str] | None,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> GateOutcome:
    from landing_queue import siblings
    from landing_queue.plugin import PluginError, load_plugin  # import cycle

    env = os.environ if environ is None else environ
    leased = bool(env.get(LEASE_VARIABLE))
    status.write("started", pid=os.getpid(), leased=leased)
    started = clock()
    if request.ack is not None:
        while not request.ack.exists() and clock() - started < HOLD_ACK_WAIT:
            sleep(0.05)

    def finish(outcome: GateOutcome) -> GateOutcome:
        outcome = _with(outcome, leased=leased, log=str(request.log))
        status.write("result", outcome=outcome.to_json())
        return outcome

    checkout = request.checkout
    # Before any git command in the checkout: a planted key (core.fsmonitor,
    # say) would run on the first one.
    problems = guard_ref_move(checkout, request.managed_hooks)
    if problems:
        return finish(GateOutcome(QUEUE_ERROR, "checkout", "the gate checkout is not as the "
                                  "queue left it", lines=tuple(problems)))
    try:
        plugin = load_plugin(checkout, request.plugin_revision or request.base)
    except PluginError as error:
        return finish(GateOutcome(QUEUE_ERROR, "checkout", f"cannot read the plug-in: {error}"))
    settings = plugin.gate
    deadline = started + settings.timeout - margin(settings.timeout)

    def remaining() -> float:
        return deadline - clock()

    try:
        dirty = _dirt(checkout, remaining())
    except gitcmd.GitError as error:
        return finish(GateOutcome(QUEUE_ERROR, "checkout", f"cannot read the checkout: {error}"))
    if dirty:
        return finish(GateOutcome(
            QUEUE_ERROR, "checkout",
            "the gate checkout has changes the queue did not make", lines=dirty,
        ))
    # From here on a failure can come from the tip itself (a path the file
    # system refuses, a submodule that cannot be checked out), so it gives
    # no verdict rather than stopping the queue, and the checkout, clean
    # before, is made clean again.
    try:
        _git(checkout, remaining(), "checkout", "--quiet", "--detach", request.tip)
        _update_submodules(request, remaining())
        _remove_departed_submodules(checkout, remaining())
        problem = _not_at(checkout, request.tip, remaining())
        if problem:
            _reset(checkout, "HEAD")
            return finish(GateOutcome(NO_VERDICT, "checkout", problem))
        dirty = _dirt(checkout, remaining())
        if dirty:
            _reset(checkout, request.tip)
            return finish(GateOutcome(
                NO_VERDICT, "checkout", "checking out the tip left changes", lines=dirty,
            ))
        tree = _git(checkout, remaining(), "rev-parse", f"{request.tip}^{{tree}}")
        hooks = _hooks_dir(checkout, remaining())
        snapshot = _GitDirSnapshot(Path(_git(checkout, remaining(), "rev-parse",
                                             "--absolute-git-dir")), hooks)
    except gitcmd.GitError as error:
        _reset(checkout, "HEAD")
        if remaining() <= 0:
            return finish(GateOutcome(TIMEOUT, "checkout", str(error)))
        return finish(GateOutcome(NO_VERDICT, "checkout", f"cannot check out the tip: {error}",
                                  lines=_tail(str(error))))

    # Candidate code (the pins command, the check) gets a throwaway global
    # git configuration of its own.
    try:
        candidate_env = {"GIT_CONFIG_GLOBAL": str(throwaway_global_config(request.scratch, env))}
    except OSError as error:
        return finish(GateOutcome(NO_VERDICT, "environment",
                                  f"cannot make the gate's git configuration: {error}", tree=tree))

    if plugin.sibling_pins and request.workspace_root is not None:
        status.write("phase", name="siblings")
        try:
            pins = siblings.read_pins(plugin.sibling_pins, checkout,
                                      timeout=max(0.1, remaining()),
                                      extra_env=candidate_env)
            siblings.move_siblings(
                pins, request.workspace_root, protected=(checkout, *request.protected),
                fetch_timeout=max(0.1, min(remaining(), gitcmd.DEFAULT_TIMEOUT)),
                managed_hooks=request.managed_hooks,
            )
        except siblings.PinsInconsistent as error:
            return finish(GateOutcome(
                RED, "pins", "the tip's sibling pins are inconsistent", tree=tree,
                lines=_tail(error.output),
            ))
        except siblings.SiblingError as error:
            if remaining() <= 0:
                return finish(GateOutcome(TIMEOUT, "siblings", str(error), tree=tree))
            return finish(GateOutcome(
                NO_VERDICT, "environment", "cannot move the sibling checkouts", tree=tree,
                lines=_tail(str(error)),
            ))

    if request.repair_index is not None:
        return finish(_with(_repair(request, plugin, candidate_env, snapshot, remaining,
                                    status), tree=tree))
    if request.mode == "prepare":
        # The verifier runs on this checkout next, in the queue's process.
        return finish(GateOutcome(PREPARED, "prepared", f"{request.tip[:12]} is checked out "
                                  "with its siblings at its pins", tree=tree))

    regenerated = None
    if plugin.derived.regenerate is not None and request.mode != "audit":
        # Before the phase starts: a generator that cannot be found is the
        # tree's fault when it is a path in the tree (a candidate deleted
        # it), and the queue's own when it is a command on PATH; neither
        # has run any candidate code.
        missing = _generator_missing(plugin.derived.regenerate, checkout, env)
        if missing is not None:
            if missing.kind == REGEN_FAILED:
                _reset(checkout, request.tip)
            return finish(_with(missing, tree=tree))
        status.write("phase", name="regenerate")
        result = _regenerate(request, plugin.derived, candidate_env, snapshot, remaining, status)
        if isinstance(result, GateOutcome):
            return finish(_with(result, tree=tree))
        if result is not None and request.mode == "verified":
            # The certified tree is what lands, or nothing: a tree whose
            # derived paths are stale goes to a batch, which regenerates.
            _reset(checkout, request.tip)
            return finish(GateOutcome(NOT_FAST, "derived-stale",
                                      "its derived paths do not match its sources", tree=tree,
                                      lines=_log_tail(request.log)))
        if result is not None:
            # The amended tip is what is checked and pushed from here on.
            regenerated = result
            request = dataclasses.replace(request, tip=result)
            status.write("regenerated", tip=result)
            try:
                tree = _git(checkout, remaining(), "rev-parse", f"{result}^{{tree}}")
            except gitcmd.GitError as error:
                _reset(checkout, request.tip)
                return finish(GateOutcome(NO_VERDICT, "regenerate", str(error), tree=tree))
    if request.regenerate_only:
        return finish(GateOutcome(REGENERATED, "changed" if regenerated else "unchanged",
                                  f"regenerated at {request.tip[:12]}", tree=tree,
                                  landed_tip=regenerated, lines=_log_tail(request.log)))

    content_id = certificates.tree_content_id(checkout, tree)
    accepted = _AcceptedCertificates(request.state_dir)
    covering = None
    if settings.certificate and request.mode is None:
        covering = accepted.covering(content_id, settings.certificate, env)
    reused = covering is not None
    # A verified tip lands on the owner's certificate, which the queue's
    # verifier judged; the check is what the fast path skips.
    checking = request.mode != "verified"

    if settings.step and not reused and checking:
        status.write("phase", name="check")
        try:
            returncode = _run_logged(list(settings.step), checkout, request.log, remaining(),
                                     extra_env=candidate_env, status=status)
        except gitcmd.CommandTimeout as error:
            snapshot.restore()
            _reset(checkout, request.tip)
            return finish(GateOutcome(TIMEOUT, "check", str(error), tree=tree,
                                      lines=_log_tail(request.log)))
        except OSError as error:
            return finish(GateOutcome(NO_VERDICT, "environment",
                                      f"cannot run the check {settings.step[0]!r}: {error}",
                                      tree=tree))
        # A dev shell may install hooks on entry, so a changed .git is put
        # back and noted, never held against the tree.
        restored, intact = snapshot.restore()
        if restored:
            status.write("restored", paths=restored)
        if not intact:
            return finish(GateOutcome(QUEUE_ERROR, "git-dir",
                                      "the check changed .git in a way that cannot be undone",
                                      tree=tree, lines=tuple(restored)))
        if returncode != 0:
            _reset(checkout, request.tip)
            lines = _log_tail(request.log)
            if is_signal_exit(returncode):
                return finish(GateOutcome(NO_VERDICT, "killed",
                                          f"the check was killed ({_describe(returncode)})",
                                          tree=tree, lines=lines))
            if not settings.red_exit or returncode in settings.red_exit:
                return finish(GateOutcome(RED, "check",
                                          f"the check failed (exit status {returncode})",
                                          tree=tree, lines=lines))
            # Its own detail: the check, the tree's code, said this, not
            # the host (the fast path's audit tells the two apart).
            return finish(GateOutcome(NO_VERDICT, "check-status",
                                      f"the check exited with status {returncode}, "
                                      "which the plug-in does not call a verdict",
                                      tree=tree, lines=lines))
        try:
            problem = _dirt(checkout, remaining()) or _not_at(checkout, request.tip, remaining())
        except gitcmd.GitError as error:
            problem = str(error)
        if problem:
            lines = problem if isinstance(problem, tuple) else (problem,)
            _reset(checkout, request.tip)
            return finish(GateOutcome(NO_VERDICT, "checkout-changed",
                                      "the check changed the gate checkout", tree=tree,
                                      lines=lines))
        if settings.certificate and request.mode is None:
            found = certificates.find_covering(content_id, settings.certificate, env)
            if found.path is None:
                return finish(GateOutcome(
                    NO_VERDICT, "certificate",
                    f"the check passed, but no '{settings.certificate}' certificate covers "
                    f"{content_id}",
                    tree=tree,
                    lines=tuple(f"searched {path}" for path in found.searched) + found.problems,
                ))
            covering = str(found.path)
            accepted.record(content_id, settings.certificate, found.path)

    if request.mode == "audit":
        # Never pushed: the audit asks only whether the check passes.
        return finish(GateOutcome(CHECKED, "check", f"the check passed on {tree[:12]}",
                                  tree=tree, lines=_log_tail(request.log)))
    try:
        descends = gitcmd.run(checkout, "merge-base", "--is-ancestor", request.base,
                              request.tip, timeout=max(1.0, remaining())).returncode == 0
    except gitcmd.GitError:
        descends = False
    if not descends:
        # The lease below would accept any tip; only a descendant of A is
        # a fast-forward.
        return finish(GateOutcome(QUEUE_ERROR, "checkout",
                                  f"{request.tip[:12]} does not descend from {request.base[:12]}",
                                  tree=tree))
    if request.queue_pushes:
        # The switch on: the queue's own process pushes, with credentials
        # this step never has; the step ends with its verdict on the tip.
        if request.signer is None:
            return finish(GateOutcome(QUEUE_ERROR, "step", "a tip is left for the queue's push "
                                      "only with the switch on (a signer)", tree=tree))
        unverified = _unverified_queue_commits(request)
        if unverified:
            return finish(GateOutcome(QUEUE_ERROR, "signing", "a commit the queue made does "
                                      "not verify against its pinned signing key",
                                      tree=tree, lines=tuple(unverified)))
        return finish(GateOutcome(READY, "", f"{request.tip[:12]} is ready for the queue's push",
                                  tree=tree, certificate=covering, reused=reused))
    status.write("phase", name="push")
    # The push needs the queue user's credential helper, which the step's
    # own environment no longer carries (the check must not see it): with
    # the switch off, the push's copy is made from the user's own global
    # configuration. The push's hooks may run candidate code too, so they
    # get a fresh copy, never the file itself.
    source = env
    if request.push_user_config:
        source = {key: value for key, value in env.items() if key != "GIT_CONFIG_GLOBAL"}
        if request.push_user_global is not None:
            source["GIT_CONFIG_GLOBAL"] = request.push_user_global
    try:
        push_env = {"GIT_CONFIG_GLOBAL": str(throwaway_global_config(request.scratch, source)),
                    **store_env(request.store)}
    except OSError as error:
        return finish(GateOutcome(NO_VERDICT, "environment",
                                  f"cannot make the push's git configuration: {error}",
                                  tree=tree, certificate=covering, reused=reused))
    outcome = _push(request, settings, hooks, remaining, sleep, push_env)
    return finish(_with(outcome, tree=tree, certificate=covering, reused=reused,
                        landed_tip=request.tip if outcome.kind == LANDED else None))


def _repair(
    request: StepRequest,
    plugin,
    extra_env: dict[str, str],
    snapshot: "_GitDirSnapshot",
    remaining: Callable[[], float],
    status: StatusWriter,
) -> GateOutcome:
    """Run a repair rule's command on the checked-out landing tip (Q12).

    The command is the landing tip's plug-in's, run in the gate checkout as
    the check is: under the throwaway git configuration, with ``.git``
    restored after it and the checkout made clean at the tip again. What
    it repairs lives outside the tree (an engine build, a cache).
    """
    checkout, tip = request.checkout, request.tip
    rules = plugin.repairs
    if not 0 <= request.repair_index < len(rules):
        return GateOutcome(QUEUE_ERROR, "repair",
                           f"the plug-in has no repair rule {request.repair_index}")
    command = list(rules[request.repair_index].command)
    status.write("phase", name="repair")
    try:
        returncode = _run_logged(command, checkout, request.log, remaining(),
                                 extra_env=extra_env, status=status)
    except gitcmd.CommandTimeout as error:
        snapshot.restore()
        _reset(checkout, tip)
        return GateOutcome(TIMEOUT, "repair", str(error), lines=_log_tail(request.log))
    except OSError as error:
        return GateOutcome(REPAIR_FAILED, "repair", f"cannot run the repair {command[0]!r}: "
                           f"{error}")
    restored, intact = snapshot.restore()
    if restored:
        status.write("restored", paths=restored)
    _reset(checkout, tip)
    if not intact:
        return GateOutcome(QUEUE_ERROR, "git-dir",
                           "the repair changed .git in a way that cannot be undone",
                           lines=tuple(restored))
    lines = _log_tail(request.log)
    if returncode == 0:
        return GateOutcome(REPAIRED, "repair", f"the repair {command[0]!r} succeeded",
                           lines=lines)
    if is_signal_exit(returncode):
        return GateOutcome(NO_VERDICT, "killed",
                           f"the repair was killed ({_describe(returncode)})", lines=lines)
    return GateOutcome(REPAIR_FAILED, "repair",
                       f"the repair {command[0]!r} failed (exit status {returncode})",
                       lines=lines)


def _generator_missing(argv: tuple[str, ...], checkout: Path,
                       env: Mapping[str, str]) -> GateOutcome | None:
    """Why ``argv[0]`` cannot be started, or ``None`` when it can.

    A name with a ``/`` is a path, relative to the checkout: missing or not
    executable there, it is the tree's fault (:data:`REGEN_FAILED`) when it
    is inside the checkout. A bare name is looked up on ``PATH``: missing,
    it is the queue's (:data:`QUEUE_ERROR`).
    """
    program = argv[0]
    if "/" in program:
        path = Path(program) if os.path.isabs(program) else checkout / program
        if path.is_file() and os.access(path, os.X_OK):
            return None
        inside = os.path.realpath(path).startswith(os.path.realpath(checkout) + os.sep)
        message = (f"cannot run derived.regenerate {program!r}: not an executable file"
                   + (" in the tree" if inside else ""))
        return GateOutcome(REGEN_FAILED if inside else QUEUE_ERROR, "regenerate", message)
    if shutil.which(program, path=env.get("PATH")) is None:
        return GateOutcome(QUEUE_ERROR, "regenerate",
                           f"cannot run derived.regenerate {program!r}: not found on PATH")
    return None


def _changed_paths(checkout: Path, timeout: float) -> list[str]:
    """Every path the work tree changes against HEAD, untracked ones
    included and ignored ones not (git-status(1), ``--porcelain -z``)."""
    done = gitcmd.run(checkout, "-c", "status.renames=false", "status", "--porcelain=v1", "-z",
                      "--untracked-files=all", "--ignore-submodules=none",
                      timeout=max(1.0, timeout))
    if done.returncode != 0:
        raise gitcmd.GitError(f"git status failed: {gitcmd.text(done.stderr)}")
    return [os.fsdecode(record[3:]) for record in done.stdout.split(b"\0") if len(record) > 3]


def _regenerate(
    request: StepRequest,
    derived: DerivedSettings,
    extra_env: dict[str, str],
    snapshot: "_GitDirSnapshot",
    remaining: Callable[[], float],
    status: StatusWriter,
) -> str | None | GateOutcome:
    """Regenerate the derived paths on the checked-out tip (Q2).

    Returns ``None`` when nothing changed, the amended tip's id when the
    derived paths changed, or the outcome that ends the gate: the generator
    failed or wrote anything that is not a derived regular file
    (:data:`REGEN_FAILED`, with its output), it was killed (no verdict), or
    it ran past the ceiling. The checkout is clean at the tip again
    whenever the gate ends here.

    The generator is candidate code (it is in the merged tree), so it runs
    as the check does, under the gate's throwaway git configuration, with
    ``.git`` restored after it; and nothing it does to the repository is
    trusted. HEAD must still be the tip; the changes are read against the
    tip's tree; and the amended commit is built in a private index from the
    tip's tree, taking only derived paths from the work tree, each as a
    regular file (a symbolic link, a nested repository or a gitlink in a
    derived directory is refused). Its parents and message are the tip's.
    """
    checkout, tip = request.checkout, request.tip
    try:
        returncode = _run_logged(list(derived.regenerate), checkout, request.log, remaining(),
                                 extra_env=extra_env, status=status)
    except gitcmd.CommandTimeout as error:
        snapshot.restore()
        _reset(checkout, tip)
        return GateOutcome(TIMEOUT, "regenerate", str(error), lines=_log_tail(request.log))
    except OSError as error:
        # Found a moment ago (_generator_missing): the tree's when a path.
        kind = REGEN_FAILED if "/" in derived.regenerate[0] else QUEUE_ERROR
        return GateOutcome(kind, "regenerate",
                           f"cannot run derived.regenerate {derived.regenerate[0]!r}: {error}")
    restored, intact = snapshot.restore()
    if restored:
        status.write("restored", paths=restored)
    if not intact:
        return GateOutcome(QUEUE_ERROR, "git-dir",
                           "the regeneration changed .git in a way that cannot be undone",
                           lines=tuple(restored))

    def fail(message: str, lines: tuple[str, ...] = ()) -> GateOutcome:
        _reset(checkout, tip)
        return GateOutcome(REGEN_FAILED, "regenerate", message,
                           lines=(*lines, *_log_tail(request.log)))

    if returncode != 0:
        if is_signal_exit(returncode):
            # Killed (for memory, most often): no verdict on the candidate.
            _reset(checkout, tip)
            return GateOutcome(NO_VERDICT, "killed",
                               f"the regeneration was killed ({_describe(returncode)})",
                               lines=_log_tail(request.log))
        return fail(f"the regeneration failed (exit status {returncode})")
    try:
        timeout = max(1.0, remaining())
        moved = _not_at(checkout, tip, timeout)
        if moved:
            return fail(f"the regeneration moved HEAD: {moved}")
        changed = _changed_paths(checkout, timeout)
    except gitcmd.GitError as error:
        _reset(checkout, tip)
        return GateOutcome(NO_VERDICT, "regenerate", str(error))
    stray = [path for path in changed if not derived.covers(path)]
    if stray:
        return fail("the regeneration changed paths that are not derived: "
                    + ", ".join(stray[:10]) + (" ..." if len(stray) > 10 else ""),
                    tuple(f"changed {path}" for path in stray[:50]))
    if not changed:
        return None
    entries: list[tuple[str, str | None, str | None]] = []  # path, mode, blob
    for path in changed:
        full = checkout / path
        try:
            info = os.lstat(full)
        except FileNotFoundError:
            entries.append((path, None, None))
            continue
        except OSError as error:
            return fail(f"cannot read {path} after the regeneration: {error}")
        if path.endswith("/") or not stat.S_ISREG(info.st_mode):
            return fail(f"the regeneration left {path} as something other than a regular file "
                        "(a symbolic link, a directory or a repository)")
        mode = "100755" if info.st_mode & 0o111 else "100644"
        try:
            content = full.read_bytes()
        except OSError as error:
            return fail(f"cannot read {path} after the regeneration: {error}")
        # --path applies the tree's attributes (filters), as git add would;
        # the name is an option value, never a pathspec.
        done = gitcmd.run(checkout, "hash-object", "-w", "--stdin", f"--path={path}",
                          input_bytes=content, timeout=max(1.0, remaining()))
        blob = gitcmd.text(done.stdout)
        if done.returncode != 0 or not is_commit_id(blob):
            return fail(f"cannot store {path}: {gitcmd.text(done.stderr)}")
        entries.append((path, mode, blob))
    try:
        timeout = max(1.0, remaining())
        raw = gitcmd.run(checkout, "cat-file", "commit", tip, timeout=timeout)
        if raw.returncode != 0:
            raise gitcmd.GitError(f"cannot read {tip[:12]}: {gitcmd.text(raw.stderr)}")
        # The tip's own message, byte for byte: what follows the headers.
        message = raw.stdout.split(b"\n\n", 1)[1] if b"\n\n" in raw.stdout else b""
        parents = _git(checkout, timeout, "rev-parse", f"{tip}^@").split()
        with tempfile.TemporaryDirectory(prefix="landing-queue-regen-") as directory:
            env = {"GIT_INDEX_FILE": str(Path(directory) / "index")}
            gitcmd.git(checkout, "read-tree", f"{tip}^{{tree}}", extra_env=env)
            for path, mode, blob in entries:
                args = (["update-index", "--force-remove", "--", path] if blob is None else
                        ["update-index", "--add", "--cacheinfo", f"{mode},{blob},{path}"])
                done = gitcmd.run(checkout, *args, extra_env=env, timeout=timeout)
                if done.returncode != 0:
                    raise gitcmd.GitError(f"cannot stage {path}: {gitcmd.text(done.stderr)}")
            tree = gitcmd.git(checkout, "write-tree", extra_env=env)
        parent_args = [arg for parent in parents for arg in ("-p", parent)]
        if request.signer is not None:
            # The switch on: signed and verified against the pinned key;
            # a failure ends the gate, never with an unsigned amend.
            try:
                amended = request.signer.commit_tree(
                    checkout, tree, [*parent_args, "-F", "-"], input_bytes=message,
                    extra_env=gitcmd.queue_commit_env(checkout))
                request.signer.verify(checkout, amended)
            except SigningError as error:
                # The queue's own failure, which alerts: never no verdict,
                # and never an unsigned amend.
                _reset(checkout, tip)
                return GateOutcome(QUEUE_ERROR, "signing",
                                   f"the regeneration amend could not be signed with the "
                                   f"queue's key: {error}")
        else:
            done = gitcmd.run(checkout, "commit-tree", "--no-gpg-sign", tree, *parent_args,
                              "-F", "-", input_bytes=message, timeout=timeout,
                              extra_env=gitcmd.queue_commit_env(checkout))
            amended = gitcmd.text(done.stdout)
            if done.returncode != 0 or not is_commit_id(amended):
                raise gitcmd.GitError(f"git commit-tree failed: {gitcmd.text(done.stderr)}")
        # commit-tree runs no hook (the landing policy: this commit stays
        # plumbing), so the commit itself is checked before anything else
        # uses it: the tip's parents and message, and a tree that differs
        # from the tip's only in derived paths. A failure is the queue's
        # own defect: nothing is pushed and no one is bounced.
        from landing_queue.batch import CommitCheckError, check_regeneration
        try:
            check_regeneration(checkout, tip, amended, derived)
        except CommitCheckError as error:
            _reset(checkout, tip)
            return GateOutcome(QUEUE_ERROR, "regenerate",
                               f"the regeneration commit fails its check: {error}")
        _reset(checkout, amended)
        problem = _not_at(checkout, amended, timeout) or _dirt(checkout, timeout)
        if problem:
            raise gitcmd.GitError(f"the amended tip did not check out cleanly: {problem}")
    except gitcmd.GitError as error:
        _reset(checkout, tip)
        return GateOutcome(NO_VERDICT, "regenerate", f"cannot amend the tip: {error}")
    return amended


def _push(
    request: StepRequest,
    settings: GateSettings,
    hooks: str,
    remaining: Callable[[], float],
    sleep: Callable[[float], None],
    push_env: dict[str, str],
) -> GateOutcome:
    """Push the tip, retrying on the same tip while that may help."""
    delays = list(PUSH_RETRY_DELAYS)
    for attempt in itertools.count(1):
        outcome = _push_once(request, settings, hooks, remaining, attempt, push_env)
        if outcome.kind != "retry":
            return outcome
        if not delays or remaining() <= delays[0]:
            return _with(outcome, kind=NO_VERDICT,
                         message=outcome.message + "; retries exhausted")
        sleep(delays.pop(0))
    raise AssertionError("unreachable")


#: The git variables the gate step gets, as the gate-user design names
#: them; every other GIT_* variable of the queue's is dropped.
_GATE_GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0",
                 "GIT_TERMINAL_PROMPT": "0"}


#: Variables that reach a credential: an ssh agent, a forge token, an
#: askpass helper. Any name holding one of the words below is treated alike.
_CREDENTIAL_VARIABLES = frozenset({"SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS",
                                   "SSH_ASKPASS_REQUIRE", "GH_TOKEN", "GITHUB_TOKEN",
                                   "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"})
_CREDENTIAL_WORDS = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "ASKPASS", "AUTH_SOCK")


def _is_credential_variable(name: str) -> bool:
    upper = name.upper()
    return upper in _CREDENTIAL_VARIABLES or any(word in upper for word in _CREDENTIAL_WORDS)


#: With the switch on, the gate step's environment is exactly these, as the
#: gate-user design lists them (env -i): a fixed PATH, a home of the
#: attempt's own, and nothing else of the queue's.
#:
#: The PATH is the NixOS system profile, the deployment target's. It is only
#: the default: the runner gives the step its own ``gate_path`` (see
#: :class:`GateRunner`), so a caller on a host without that profile (a test
#: suite off NixOS) gives the step a PATH that holds git there.
GATE_PATH = "/run/current-system/sw/bin"
#: The certificate store's location, which the runner gives the step after
#: the allow-list: the queue's configuration, not a credential.
CERTIFICATE_STORE_VARIABLES = ("TEST_CERTIFICATES_DIR", "TEST_CERTIFICATES_SYSTEM_DIR")
GATE_CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
GATE_ALLOW_LIST = ("PATH", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
                   "XDG_STATE_HOME", "LANG", "USER", "LOGNAME", "SSL_CERT_FILE",
                   "NIX_SSL_CERT_FILE", "PYTHONNOUSERSITE", "GIT_CONFIG_NOSYSTEM",
                   "GIT_CONFIG_GLOBAL", "GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT")


def certificate_store_env(config: Mapping[str, str]) -> dict[str, str]:
    """The certificate store's two variables from the queue's configuration:
    exactly ``TEST_CERTIFICATES_DIR`` and ``TEST_CERTIFICATES_SYSTEM_DIR``,
    by name, each only when absolute, normalised."""
    env = {}
    for name in CERTIFICATE_STORE_VARIABLES:
        value = config.get(name, "")
        if value and os.path.isabs(value):
            env[name] = os.path.normpath(value)
    return env


def gate_step_env(env: Mapping[str, str], global_config: Path, *,
                  full_allow_list: bool = False, home: Path | None = None,
                  path: str | None = None) -> dict[str, str]:
    """The environment for the gate step, from the queue's ``env``.

    The step runs candidate code, so it never inherits the queue's
    ``GIT_CONFIG_GLOBAL``: with the switch on that is the pinned file, which
    holds the queue's credential helper, and with the switch off the gate
    runs as the queue's own user, so no file permission keeps it out. Every
    ``GIT_*`` variable is dropped (``GIT_CONFIG_PARAMETERS`` and
    ``GIT_CONFIG_KEY_*`` among them, which can carry hooks or a helper)
    except those the design names: the system configuration off, a global
    configuration of the gate's own (``global_config``, made empty here),
    no optional locks and no prompt. No variable that reaches a credential
    gets through either: an ssh agent's socket or pid, a forge token, an
    askpass helper, or any name holding TOKEN, SECRET, PASSWORD,
    CREDENTIAL, ASKPASS or AUTH_SOCK.

    With the switch on (``full_allow_list``) the step's ``PATH`` is
    ``path``, or :data:`GATE_PATH` when it is ``None``; with the switch off
    the step keeps the queue's own ``PATH`` and ``path`` is not used.
    """
    global_config.parent.mkdir(parents=True, exist_ok=True)
    global_config.write_text("")
    if full_allow_list:
        # The switch on: exactly the design's list, nothing of the queue's
        # environment but the user's names and language.
        if home is None:
            raise ValueError("the full allow-list needs the attempt's home")
        home.mkdir(parents=True, exist_ok=True)
        allowed = {"PATH": GATE_PATH if path is None else path, "HOME": str(home),
                   "XDG_CONFIG_HOME": str(home / ".config"),
                   "XDG_CACHE_HOME": str(home / ".cache"),
                   "XDG_DATA_HOME": str(home / ".local" / "share"),
                   "XDG_STATE_HOME": str(home / ".local" / "state"),
                   "LANG": "C.UTF-8", "SSL_CERT_FILE": GATE_CA_FILE,
                   "NIX_SSL_CERT_FILE": GATE_CA_FILE, "PYTHONNOUSERSITE": "1"}
        for name in ("USER", "LOGNAME"):
            if name in env:
                allowed[name] = env[name]
        return {**allowed, **_GATE_GIT_ENV, "GIT_CONFIG_GLOBAL": str(global_config)}
    kept = {key: value for key, value in env.items()
            if not key.startswith("GIT_") and not _is_credential_variable(key)}
    return {**kept, **_GATE_GIT_ENV, "GIT_CONFIG_GLOBAL": str(global_config)}


def _unverified_queue_commits(request: StepRequest) -> list[str]:
    """With a signer (the switch on), why the queue's own commits on the
    way from the base to the tip do not all verify against the pinned key;
    empty when they do, or when there is no signer.

    The first-parent history from ``base`` to ``tip`` is the queue's: the
    batch's merges and its regeneration amend, or the fast path's and the
    docs lane's merge (the ``verified`` mode lands a merge the queue made,
    not a candidate's own tip). With the switch on, the landing branch
    never moves to a commit the queue did not make and sign.
    """
    if request.signer is None:
        return []
    try:
        commits = gitcmd.git(request.checkout, "rev-list", "--first-parent",
                             f"{request.base}..{request.tip}").split()
    except gitcmd.GitError as error:
        return [f"cannot list the queue's commits: {error}"]
    problems = []
    for commit in commits:
        try:
            request.signer.verify(request.checkout, commit)
        except SigningError as error:
            problems.append(str(error))
    return problems


def hooked_push(hooks: str | Path, *args: str) -> list[str]:
    """git's arguments for a landing push with its hooks from ``hooks``: the
    one place the landing pushes name their hooks directory, so a check
    cannot point ``core.hooksPath`` elsewhere and no push runs without its
    hooks. The step's push gives the managed hooks captured before the
    check; the queue's own push gives its hook wrappers."""
    return ["-c", f"core.hooksPath={hooks}", "push", *args]


def _push_once(
    request: StepRequest,
    settings: GateSettings,
    hooks: str,
    remaining: Callable[[], float],
    attempt: int,
    push_env: dict[str, str],
) -> GateOutcome:
    target = f"refs/heads/{request.branch}"
    # Again before the push: the check ran in this checkout as the queue's
    # user, and could have changed its configuration or hooks.
    problems = guard_ref_move(request.checkout, request.managed_hooks)
    if problems:
        return GateOutcome(QUEUE_ERROR, "push", "the gate checkout is not as the queue "
                           "left it", lines=tuple(problems))
    unverified = _unverified_queue_commits(request)
    if unverified:
        return GateOutcome(QUEUE_ERROR, "push", "a commit the queue made does not verify "
                           "against its pinned signing key", lines=tuple(unverified))
    # The pinned hooks directory: a check cannot switch the pre-push gate
    # off by pointing core.hooksPath elsewhere.
    argv = ["git", *hooked_push(hooks, "--porcelain",
                                f"--force-with-lease={target}:{request.base}", request.url,
                                f"{request.tip}:{target}")]
    # Each attempt's output goes to its own file, so nothing else writing
    # to the step log can change how the refusal is read.
    output_file = request.log.with_name(f"{request.log.name}.push-{attempt}")
    try:
        returncode = _run_logged(argv, request.checkout, output_file, remaining(),
                                 extra_env={"LC_ALL": "", "LC_MESSAGES": "C", **push_env})
        timed_out = False
    except gitcmd.CommandTimeout:
        returncode, timed_out = -1, True
    except OSError as error:
        return GateOutcome(NO_VERDICT, "environment", f"cannot run git push: {error}")
    output = _read_and_append(output_file, request.log, argv)
    lines, remote_lines = _tail(output), _remote_lines(output)
    if returncode == 0:
        return GateOutcome(LANDED, "", f"landed {request.tip[:12]} on {request.branch}")

    # The remote's state decides first: git's exit status is 1 for every
    # kind of failure, and a push that timed out may have landed.
    state = remote_state(request.checkout, request.url, request.branch, request.tip,
                         request.base, min(REMOTE_TIMEOUT, max(1.0, remaining())),
                         managed_hooks=request.managed_hooks)
    if state == "landed":
        return GateOutcome(LANDED, "", f"landed {request.tip[:12]}; the push's reply was lost")
    if state == "moved":
        return GateOutcome(LOST_RACE, "", f"{request.branch} moved during the gate",
                           lines=lines, remote_lines=remote_lines)
    if timed_out:
        return GateOutcome(TIMEOUT, "push", "the push ran past the gate's ceiling",
                           lines=lines, remote_lines=remote_lines)

    red = _match(settings.red_patterns, output)
    if red is not None:
        # A red pattern is the pre-push check's verdict on the tree: never a
        # refusal a repair rule could claim (red wins over every pattern).
        return GateOutcome(RED, "pre-push", "a pre-push check refused the tip", lines=lines,
                           remote_lines=remote_lines, hook=red or None)
    if is_signal_exit(returncode) or _GIT_SIGNAL.search(output):
        return GateOutcome(NO_VERDICT, "killed", "the push was killed by a signal",
                           lines=lines, remote_lines=remote_lines)
    statuses = [match.group("status") for match in _REF_LINE.finditer(output)]
    if state is None or returncode == 128:
        return GateOutcome("retry", "remote-unreachable", "the remote could not be reached",
                           lines=lines, remote_lines=remote_lines)
    if any(status.startswith("[remote rejected]") for status in statuses):
        return GateOutcome("retry", "remote-rejected", "the remote rejected the update",
                           lines=lines, remote_lines=remote_lines)
    transient = _match(settings.transient_patterns, output)
    if transient is not None or any(status.startswith("[rejected]") for status in statuses):
        # A [rejected] ref while the branch is back at A: it moved and moved
        # back; trying again is all there is to do.
        return GateOutcome("retry", "transient", "the push failed transiently", lines=lines,
                           remote_lines=remote_lines, hook=transient or None)
    infra = _match(settings.infra_patterns, output)
    if infra is not None:
        return GateOutcome(NO_VERDICT, "environment",
                           "a pre-push hook refused for a reason outside the tip",
                           lines=lines, remote_lines=remote_lines, hook=infra or None,
                           refusal=True)
    return GateOutcome(RED, "pre-push", "a pre-push hook refused the tip", lines=lines,
                       remote_lines=remote_lines, refusal=True)


def remote_state(
    checkout: Path, url: str, branch: str, tip: str, base: str, timeout: float = REMOTE_TIMEOUT,
    managed_hooks: hookset.Manifest | None = None,
) -> str | None:
    """Where the landing branch is on the remote, relative to a gate.

    Returns ``"landed"`` when it is at ``tip`` or contains it, ``"base"``
    when it is still at ``base``, ``"moved"`` when it is anywhere else
    (including nowhere), and ``None`` when the remote cannot be read,
    including through a checkout that fails the check before a ref move
    (it may fetch into the checkout).
    """
    if guard_ref_move(checkout, managed_hooks):
        return None
    target = f"refs/heads/{branch}"
    try:
        done = gitcmd.run(checkout, "ls-remote", url, target, timeout=timeout)
    except gitcmd.GitError:
        return None
    if done.returncode != 0:
        return None
    commit = ""
    for line in gitcmd.text(done.stdout).splitlines():
        sha, _, ref = line.partition("\t")
        if ref == target:
            commit = sha
    if commit == tip:
        return "landed"
    if commit == base:
        return "base"
    if not commit:
        return "moved"
    # Someone may have landed on top of the tip already.
    try:
        if gitcmd.run(checkout, "cat-file", "-e", f"{commit}^{{commit}}",
                      timeout=timeout).returncode != 0:
            gitcmd.run(checkout, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                       url, commit, timeout=timeout)
        ancestor = gitcmd.run(checkout, "merge-base", "--is-ancestor", tip, commit,
                              timeout=timeout)
    except gitcmd.GitError:
        return "moved"
    return "landed" if ancestor.returncode == 0 else "moved"


def _match(patterns: Iterable[str], output: str) -> str | None:
    """The hook a pattern names ('' when it names none), or None if no
    pattern matches."""
    for pattern in patterns:
        found = re.search(pattern, output, re.MULTILINE)
        if found is not None:
            return (found.groupdict().get("hook") or "").strip()
    return None


class _GitDirSnapshot:
    """The checkout's config, hooks and exclude rules, as they were before
    the check, so they can be put back after it.

    Every entry is recorded with its type: a regular file with its mode
    and bytes, a symbolic link with its target, a directory, and anything
    else (a FIFO, a socket) as such. So an added link or special file is
    a change too, and is removed.
    """

    def __init__(self, git_dir: Path, hooks: str) -> None:
        self._paths = [git_dir / name for name in _PROTECTED_GIT_PATHS]
        hooks_path = Path(hooks)
        if hooks_path.is_absolute() and hooks_path not in self._paths:
            self._paths.append(hooks_path)
        self._saved = {path: self._read(path) for path in self._paths}

    @staticmethod
    def _entry(path: Path) -> tuple:
        info = path.lstat()
        mode = info.st_mode
        if stat.S_ISLNK(mode):
            return ("link", os.readlink(path))
        if stat.S_ISDIR(mode):
            return ("dir", stat.S_IMODE(mode))
        if stat.S_ISREG(mode):
            return ("file", stat.S_IMODE(mode), path.read_bytes())
        return ("other", stat.S_IFMT(mode))

    @classmethod
    def _read(cls, path: Path) -> dict[str, tuple] | None:
        """``{relative path: entry}``, ``"."`` being ``path`` itself;
        ``None`` when it does not exist or cannot be read."""
        try:
            top = cls._entry(path)
        except FileNotFoundError:
            return {}
        except OSError:
            return None
        entries = {".": top}
        if top[0] == "dir":
            try:
                for root, dirs, files in os.walk(path):
                    for name in sorted(dirs + files):
                        child = Path(root) / name
                        entries[str(child.relative_to(path))] = cls._entry(child)
            except OSError:
                return None
        return entries

    def restore(self) -> tuple[list[str], bool]:
        """Put everything back.

        Returns the names of what had changed, and whether everything now
        matches the snapshot again; never raises. A mismatch means the
        checkout cannot be trusted for another gate.
        """
        changed = []
        for path in self._paths:
            saved = self._saved[path]
            if self._read(path) == saved:
                continue
            changed.append(path.name)
            try:
                self._replace(path, saved)
            except OSError:
                pass
        intact = all(self._read(path) == self._saved[path] for path in self._paths)
        return changed, intact

    @staticmethod
    def _replace(path: Path, saved: dict[str, tuple] | None) -> None:
        if saved is None:
            return  # nothing readable was recorded; the mismatch stays
        if path.is_dir() and not path.is_symlink():
            # A check may have made the tree read-only to keep a file in it.
            for root, dirs, _files in os.walk(path):
                for name in dirs:
                    child = Path(root) / name
                    if not child.is_symlink():
                        child.chmod(0o700)
            path.chmod(0o700)
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()
        # Shallower entries first, so a parent exists before its children;
        # directory modes are set last, so a read-only one does not stop its own
        # restore.
        directories = []
        for name, entry in sorted(saved.items(), key=lambda item: (item[0] != ".", len(Path(item[0]).parts), item[0])):
            target = path if name == "." else path / name
            if entry[0] == "dir":
                target.mkdir(exist_ok=True)
                directories.append((target, entry[1]))
            elif entry[0] == "link":
                target.symlink_to(entry[1])
            elif entry[0] == "file":
                target.write_bytes(entry[2])
                target.chmod(entry[1])
            # Special files are not recreated; their absence is a mismatch.
        for target, mode in reversed(directories):
            target.chmod(mode)


class _AcceptedCertificates:
    """Certificates the queue accepted after a check it ran.

    The certificate store is shared with everything else the queue's user
    runs, so a certificate found there says nothing about a check the
    queue ran. Only one recorded here, still in the store and still
    covering, lets a re-run gate skip the check. This keeps out
    certificates from the user's other work; it does not keep out a
    hostile check, which runs as the same user (see the module notes).
    """

    def __init__(self, state_dir: Path) -> None:
        self._dir = state_dir / "accepted-certificates"

    def _marker(self, content_id: str, target: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{content_id}-{target}")
        return self._dir / safe

    def covering(self, content_id: str, target: str, env: Mapping[str, str]) -> str | None:
        try:
            recorded = self._marker(content_id, target).read_text().strip()
        except OSError:
            return None
        found = certificates.find_covering(content_id, target, env)
        return str(found.path) if found.path is not None and str(found.path) == recorded else None

    def record(self, content_id: str, target: str, path: Path) -> None:
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            self._marker(content_id, target).write_text(f"{path}\n")
        except OSError:
            pass  # only reuse is lost


def global_config_files(env: Mapping[str, str]) -> list[Path]:
    """The global git configuration files git would read, in its order.

    ``GIT_CONFIG_GLOBAL`` replaces them all (an empty value means none);
    otherwise ``$XDG_CONFIG_HOME/git/config`` (``$HOME/.config`` when the
    variable is unset or empty) and then ``~/.gitconfig``, each only when
    its base is known. See git-config(1), "FILES" and "ENVIRONMENT".
    """
    if "GIT_CONFIG_GLOBAL" in env:
        value = env["GIT_CONFIG_GLOBAL"]
        return [Path(value)] if value else []
    home = env.get("HOME") or None
    xdg = env.get("XDG_CONFIG_HOME") or (os.path.join(home, ".config") if home else None)
    files = []
    if xdg:
        files.append(Path(xdg, "git", "config"))
    if home:
        files.append(Path(home, ".gitconfig"))
    return files


@contextlib.contextmanager
def throwaway_global_env(env: Mapping[str, str] | None = None):
    """The environment, for one command whose hooks are code the queue does
    not trust, that points ``GIT_CONFIG_GLOBAL`` at a throwaway copy of the
    user's global configuration (:func:`throwaway_global_config`), removed
    afterwards. The queue's own hold and record-store pushes run the
    repository's hooks with it, as the landing push does, so a hook's
    ``git config --global`` never reaches what the queue's git reads.

    Raises:
        OSError: the copy could not be made.
    """
    directory = Path(tempfile.mkdtemp(prefix="landing-queue-gitconfig-"))
    try:
        path = throwaway_global_config(directory, env if env is not None else os.environ)
        yield {"GIT_CONFIG_GLOBAL": str(path)}
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def throwaway_global_config(directory: Path, env: Mapping[str, str]) -> Path:
    """A new file to point ``GIT_CONFIG_GLOBAL`` at, for code the queue
    does not trust.

    It gives the code the settings it would have seen: every git command
    reads the user's global files in git's order, and
    ``git config --global`` reads and writes the copy of the one file it
    would have used (``~/.gitconfig`` when it exists). A relative ``include.path`` or ``includeIf "gitdir:./..."`` in them is
    made absolute, against the directory of the file it is in, so it
    still names the same file (git-config(1), "Includes"). What an
    inherited ``git config --global`` writes goes to this file, never to
    the user's. A process that clears its environment, or writes the
    files directly, is not covered. ``XDG_CONFIG_HOME`` itself is left
    alone: other tools (Nix, for one) read their user configuration
    from it.

    Raises:
        OSError: the file could not be made.
    """
    directory.mkdir(parents=True, exist_ok=True)
    # git reads every existing global file for a lookup, but
    # git config --global reads and writes only one: ~/.gitconfig when it
    # exists, else the XDG file. So that one is copied in, and an XDG file
    # read before it is included by path, ahead of it, as git orders them.
    existing = [Path(os.path.abspath(f)) for f in global_config_files(env) if Path(f).is_file()]
    parts = []
    for source in existing[:-1]:
        parts.append(f'[include]\n\tpath = "{_quote(str(source))}"\n')
    for source in existing[-1:]:
        try:
            parts.append(source.read_bytes().decode("utf-8", errors="surrogateescape") + "\n")
        except OSError:
            pass  # unreadable: git would fail on it; the copy goes without it
    fd, name = tempfile.mkstemp(prefix="gitconfig-", dir=directory)  # 0600, O_EXCL
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as stream:
        stream.write("".join(parts))
    if existing:
        _absolute_includes(Path(name), existing[-1].parent)
    return Path(name)


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _absolute_includes(copy: Path, base: Path) -> None:
    """Make the relative include paths in ``copy`` absolute against
    ``base``, the directory of the file it was copied from.

    git itself reads and edits the file, so every form git accepts (a key
    on its section's line, comments, continued lines, quoting) is handled
    as git handles it. ``~/`` and ``%(prefix)/`` paths are left alone.
    One difference remains: the same relative path included twice ends up
    included twice at its later place (``--replace-all`` moves both), which
    changes no single-valued lookup, only the order ``--get-all`` gives
    for a key set both in that file and between the two includes.

    Raises:
        OSError: git could not be run, or refused the file.
    """

    def git_config(*args: str) -> str:
        try:
            done = gitcmd.run(copy.parent, "config", "--file", str(copy), *args, timeout=30)
        except gitcmd.GitError as error:
            raise OSError(str(error)) from error
        # Exit 1 from --get-regexp means no match.
        if done.returncode not in (0, 1):
            raise OSError(f"git config {' '.join(args)}: {gitcmd.text(done.stderr)}")
        return done.stdout.decode("utf-8", errors="surrogateescape")

    listing = git_config("--no-includes", "-z", "--get-regexp", r"^include(if\..*)?\.path$")
    entries = []
    for record in listing.split("\0"):
        if record:
            key, _, value = record.partition("\n")
            entries.append((key, value))
    for key, value in entries:
        if value and not value.startswith(("/", "~", "%(prefix)/")):
            git_config("--fixed-value", "--replace-all", key, os.path.join(base, value), value)
    for condition in {key[len("includeif."):-len(".path")] for key, _ in entries
                      if key.startswith("includeif.")}:
        for prefix in ("gitdir:", "gitdir/i:"):
            if condition.startswith(prefix + "./"):
                absolute = prefix + str(base) + "/" + condition[len(prefix) + 2:]
                git_config("--rename-section", f"includeIf.{condition}", f"includeIf.{absolute}")


def _git(checkout: Path, timeout: float, *args: str) -> str:
    """``git <args>`` within the gate's remaining time."""
    if timeout <= 0:
        raise gitcmd.GitError(f"git {args[0]}: no time was left in the gate")
    done = gitcmd.run(checkout, *args, timeout=timeout)
    if done.returncode != 0:
        raise gitcmd.GitError(f"git {' '.join(args)}: {gitcmd.text(done.stderr)}")
    return gitcmd.text(done.stdout)


def _dirt(checkout: Path, timeout: float) -> tuple[str, ...]:
    """Tracked changes and untracked files that are not ignored."""
    out = _git(checkout, timeout, "status", "--porcelain=v1", "--untracked-files=all",
               "--ignore-submodules=none")
    return tuple(out.splitlines()[:TAIL_LINES])


def step_pythonpath(package_root: Path, checkout: Path, inherited: str) -> str:
    """The step's ``PYTHONPATH``: the queue's own package root first, then
    each inherited entry that is absolute and outside the gate checkout.
    Relative and empty entries are dropped."""
    tree = checkout.resolve()
    kept = [str(package_root)]
    for entry in inherited.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        resolved = Path(entry).resolve()
        if resolved == tree or tree in resolved.parents:
            continue
        if str(resolved) not in kept and entry not in kept:
            kept.append(entry)
    return os.pathsep.join(kept)


def _not_at(checkout: Path, tip: str, timeout: float) -> str | None:
    head = _git(checkout, timeout, "rev-parse", "HEAD")
    return None if head == tip else f"the gate checkout is at {head[:12]}, not {tip[:12]}"


def _hooks_dir(checkout: Path, timeout: float) -> str:
    """The hooks directory git uses in the checkout, as an absolute path."""
    path = Path(_git(checkout, timeout, "rev-parse", "--git-path", "hooks"))
    return str(path if path.is_absolute() else (checkout / path).resolve())


def _reset(checkout: Path, tip: str) -> None:
    """Return the checkout to the clean tip after a check changed it.

    The checkout was clean before the check, so whatever is untracked now
    (and not ignored) was made by the check, and is removed.
    """
    # Only into a checkout still as the queue left it; otherwise the next
    # step's guard refuses it.
    if localconfig.check_checkout(checkout):
        return
    for args in (("reset", "--quiet", "--hard", tip), ("clean", "-ffdq")):
        try:
            gitcmd.run(checkout, *args, timeout=gitcmd.DEFAULT_TIMEOUT)
        except gitcmd.GitError:
            return


def _remove_departed_submodules(checkout: Path, timeout: float) -> None:
    """Remove the work trees of submodules the new tip no longer has.

    git leaves a submodule's directory in place when a checkout moves to a
    tree without it. The checkout was clean before the move, so an
    untracked directory holding a ``.git`` afterwards can only be such a
    leftover; it is removed, and nothing else is.
    """
    out = _git(checkout, timeout, "status", "--porcelain=v1", "-z", "--untracked-files=normal")
    for entry in out.split("\0"):
        if not entry.startswith("?? ") or not entry.endswith("/"):
            continue
        path = entry[3:]
        if (checkout / path / ".git").exists():
            _git(checkout, timeout, "clean", "-ffdq", "--", path)


def _update_submodules(request: StepRequest, timeout: float) -> None:
    """Check the top-level submodules out at the commits the tip records.

    A candidate's ``.gitmodules`` is untrusted, so only the transports the
    batch's publication check allows are enabled. Nested submodules are
    not checked out.
    """
    if not _git(request.checkout, timeout, "ls-files", "--", ".gitmodules"):
        return
    # https only (file in tests): the local-configuration allow-list takes
    # no other URL, so a submodule fetched another way would leave a
    # configuration the next ref move refuses.
    transports = ["https"] + (["file"] if request.allow_file_urls else [])
    options = ["-c", "protocol.allow=never"]
    for transport in transports:
        options += ["-c", f"protocol.{transport}.allow=always"]
    # Not --recursive: the batch checks the hosts and publication of the
    # top-level submodules only, so a nested one's url would send the gate
    # host, with its credentials, wherever a candidate chose.
    _git(request.checkout, timeout, *options, "submodule", "update", "--init",
         "--checkout", "--force")


def _run_logged(
    argv: list[str],
    cwd: Path,
    log: Path,
    timeout: float,
    extra_env: dict[str, str] | None = None,
    status: StatusWriter | None = None,
) -> int:
    """Run ``argv`` with its output appended to ``log``; return its status.

    It runs in a process group of its own. When it exits, whatever it left
    running in that group is killed; on a timeout, or when the step itself
    is stopped, the group is stopped. ``status`` receives the group's id,
    so the runner can stop it too if the step dies first.

    Raises:
        OSError: it could not start.
        gitcmd.CommandTimeout: it ran longer than ``timeout`` seconds.
    """
    if timeout <= 0:
        raise gitcmd.CommandTimeout(f"no time was left to run {argv[0]}")
    env = gitcmd.git_env(cwd)
    env.update(extra_env or {})
    with open(log, "ab") as stream:
        process = subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
            env=env, start_new_session=True,
        )
        if status is not None:
            status.write("child", pgid=process.pid)
        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            stop_group(process.pid, grace=min(10.0, max(0.5, timeout / 8)))
            process.wait()
            reap_descendants()
            raise gitcmd.CommandTimeout(f"{argv[0]} ran longer than {timeout:g} s") from None
        except BaseException:
            stop_group(process.pid, grace=2.0)
            process.wait()
            reap_descendants()
            raise
        _kill_group(process.pid)
        reap_descendants()
        return returncode


def become_subreaper() -> bool:
    """Make this process the reaper of its orphaned descendants.

    A process that leaves its process group (``setsid``) escapes a group
    kill. With ``PR_SET_CHILD_SUBREAPER`` (prctl(2), Linux 3.4+), when its
    parent exits it is re-parented to this process instead of init, so
    :func:`reap_descendants` can still find and kill it. Returns whether
    it took effect; elsewhere it does nothing.
    """
    global _subreaper
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        _subreaper = libc.prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    except (OSError, AttributeError):
        _subreaper = False
    return _subreaper


def reap_descendants(rounds: int = 50, budget: float = 5.0) -> None:
    """Kill and reap every child of this process, and the orphans that
    come back to it as a subreaper, until none is left (bounded).

    Only in a process that :func:`become_subreaper` made one (the step
    process): anywhere else its other children are not the gate's.
    """
    if not _subreaper:
        return
    me = os.getpid()
    # Bounded in rounds and time: a process that forks without end can
    # outrun it, and then only the service's own cgroup stops it.
    stop_at = time.monotonic() + budget
    for _ in range(rounds):
        if time.monotonic() >= stop_at:
            break
        children = _children_of(me)
        if not children:
            break
        for pid in children:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        end = min(time.monotonic() + 1.0, stop_at)
        while time.monotonic() < end:
            try:
                pid, _status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid == 0:
                time.sleep(0.01)
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def _children_of(parent: int) -> list[int]:
    """The live child processes of ``parent``, from /proc (Linux)."""
    children = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return children
    for entry in entries:
        if entry.isdigit() and processes.parent_pid(int(entry)) == parent:
            try:
                state = Path(f"/proc/{entry}/stat").read_text()
            except OSError:
                continue
            if state[state.rfind(")") + 2:].split()[0] != "Z":
                children.append(int(entry))
    return children


#: The variable carrying each gate's random token to the processes its
#: step starts, the proof that a reported process group is the gate's.
GATE_TOKEN_VARIABLE = "LANDING_QUEUE_GATE_TOKEN"

#: How long the runner waits for the process groups it killed to be gone.
_KILL_WAIT = 5.0


def stop_group(pgid: int, grace: float) -> None:
    """SIGTERM a process group, then SIGKILL it after ``grace`` seconds."""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    end = time.monotonic() + grace
    while time.monotonic() < end:
        if not _group_exists(pgid):
            return
        time.sleep(0.05)
    _kill_group(pgid)


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _read_and_append(output_file: Path, log: Path, argv: list[str]) -> str:
    """Read a push attempt's output, and copy it into the step log."""
    try:
        data = output_file.read_bytes()
    except OSError:
        data = b""
    try:
        with open(log, "ab") as stream:
            stream.write(f"\n$ {' '.join(argv)}\n".encode() + data)
    except OSError:
        pass
    return data.decode("utf-8", errors="replace")


def _log_tail(log: Path) -> tuple[str, ...]:
    """The last lines of a log, reading at most its last 256 KiB."""
    try:
        with open(log, "rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - 262144))
            return _tail(stream.read().decode("utf-8", errors="replace"))
    except OSError:
        return ()


def _tail(text: str, count: int = TAIL_LINES) -> tuple[str, ...]:
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    return tuple(line[:400] for line in lines[-count:])


def _remote_lines(text: str) -> tuple[str, ...]:
    lines = [line.rstrip() for line in text.splitlines() if line.startswith("remote:")]
    lines = [line for line in lines if line != "remote:"]
    return tuple(line[:400] for line in lines[-REMOTE_LINES:])


def _describe(returncode: int) -> str:
    number = -returncode if returncode < 0 else returncode - 128
    try:
        return f"{signal.Signals(number).name}"
    except ValueError:
        return f"signal {number}"


def _with(outcome: GateOutcome, **changes) -> GateOutcome:
    data = {name: getattr(outcome, name) for name in GateOutcome.__dataclass_fields__}
    data.update(changes)
    return GateOutcome(**data)


# --------------------------------------------------------------------------
# The runner, in the queue process
# --------------------------------------------------------------------------


def _same_process(identity: processes.ProcessIdentity) -> bool:
    """Whether the process still runs and is the one recorded (its start
    time matches; never on a host where start times are unknown)."""
    return bool(identity.start) and processes.local_identity(identity.pid).start == identity.start


def cgroup_of(pid: int | None = None) -> str | None:
    """The cgroup v2 directory of a process (``/proc/<pid>/cgroup``, the
    ``0::`` line), or ``None`` where there is none to read."""
    try:
        text = Path(f"/proc/{pid or 'self'}/cgroup").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("0::"):
            return "/sys/fs/cgroup" + line[3:]
    return None


def oom_kills(cgroup: str) -> int | None:
    """How many processes the kernel's OOM killer has killed in a cgroup
    and below it (``memory.events``, ``oom_kill``; see the kernel's
    cgroup-v2 documentation), or ``None`` when it cannot be read."""
    try:
        for line in Path(cgroup, "memory.events").read_text().splitlines():
            name, _, value = line.partition(" ")
            if name == "oom_kill":
                return int(value)
    except (OSError, ValueError):
        return None
    return None


class _HoldThread:
    """Takes, renews and releases the hold off the runner's thread.

    A keeper call can block for as long as its push timeout on a stalled
    remote; the runner meanwhile keeps polling the step and calling its
    ``tick``.
    """

    def __init__(self, keeper: HoldKeeper | None, base: str, ack: Path,
                 log: Callable[[str], None]) -> None:
        self._keeper = keeper
        self._base = base
        self._ack = ack
        self._log = log
        self._start = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="landing-queue-hold", daemon=True)
        self._thread.start()

    def begin(self) -> None:
        self._start.set()

    def end(self) -> None:
        self._stop.set()
        self._start.set()
        if not self.finish():
            self._log("the hold thread did not finish; the next gate waits for it")

    def finish(self) -> bool:
        """Wait for the thread; True once it has ended. A thread still in
        a keeper call would release the next gate's hold, so no gate
        starts while it lives."""
        self._thread.join(HOLD_RELEASE_WAIT)
        return not self._thread.is_alive()

    def _run(self) -> None:
        self._start.wait()
        try:
            if self._stop.is_set() or self._keeper is None:
                return
            try:
                self._keeper.take(self._base, time.time())
            except Exception as error:  # the hold is advice; never fail the gate
                self._log(f"taking the hold failed: {error!r}")
            finally:
                self._touch_ack()
            while not self._stop.wait(1.0):
                try:
                    if self._keeper.renew_due(time.time()):
                        self._keeper.renew(time.time())
                except Exception as error:
                    self._log(f"renewing the hold failed: {error!r}")
        finally:
            self._touch_ack()
            if self._keeper is not None:
                try:
                    self._keeper.release(time.time())
                except Exception as error:
                    self._log(f"releasing the hold failed: {error!r}")

    def _touch_ack(self) -> None:
        try:
            self._ack.touch()
        except OSError:
            pass


class GateRunner:
    """Runs one gate step under the project's wrap, and holds the hold.

    Args:
        checkout: The gate checkout.
        remote: Its remote for the landing repository; its push URL is
            resolved before each gate, and the step uses that URL.
        branch: The landing branch's short name.
        settings: The ``[gate]`` settings of the plug-in at the base, for
            the wrap and the ceiling.
        keeper: The queue instance's hold keeper, or ``None`` for no hold.
        work_dir: Where the step's status and log files go.
        log: Receives one line per notable event.
        workspace_root, protected, allow_file_urls: Passed to the step
            (:class:`StepRequest`).
        tick: Called about twice a second while the step runs, so the
            caller can renew its lease and ping its watchdog.
        admission_limit: How long the step may wait for admission before
            the runner gives up (no verdict, ``admission``).
        derived: The plug-in's derived paths (Q2). The step regenerates them
            on the tip and pushes the amended tip; the runner accepts that
            tip only when it keeps the tip's parents and changes only
            derived paths.
        cgroup_of, oom_kills: How the runner reads OOM kills: the cgroup of
            a process (``None``: this one) and the kills counted in it.
            A check whose process the kernel killed for memory often fails
            as if it were red (a compiler's error exit, a hook's "Failed"),
            so when the count rose during the gate, in the runner's cgroup
            or the step's, a red or no-verdict outcome becomes no verdict,
            ``killed``. Where nothing can be read, outcomes stand.
    """

    _sequence = itertools.count()

    def __init__(
        self,
        checkout: Path,
        remote: str,
        branch: str,
        settings: GateSettings,
        keeper: HoldKeeper | None,
        work_dir: Path,
        log: Callable[[str], None],
        workspace_root: Path | None = None,
        protected: tuple[Path, ...] = (),
        allow_file_urls: bool = False,
        tick: Callable[[], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        wait_report: float = WAIT_REPORT,
        admission_limit: float = DEFAULT_ADMISSION_LIMIT,
        poll: float = 0.5,
        derived: DerivedSettings | None = None,
        cgroup_of: Callable[[int | None], str | None] = cgroup_of,
        oom_kills: Callable[[str], int | None] = oom_kills,
    ) -> None:
        self._cgroup_of = cgroup_of
        self._oom_kills = oom_kills
        self.checkout = checkout
        self.remote = remote
        self.branch = branch
        self.settings = settings
        self.keeper = keeper
        self.work_dir = work_dir
        self._log = log
        self.workspace_root = workspace_root
        self.protected = protected
        self.allow_file_urls = allow_file_urls
        # The managed-hooks manifest the step checks hooks against; None: off.
        self.managed_hooks: Path | None = None
        # The switch on: the queue's hook wrappers, written and checked
        # for each push, the only hooks its own landing push runs; None:
        # that push refuses.
        self.push_hooks: PushHooks | None = None
        # The queue's record store, named to the landing push's hooks.
        self.store: Path | None = None
        # The queue's signer with the switch on; None: unsigned.
        self.signer: Signer | None = None
        # The certificate store's variables from the queue's configuration
        # (certificate_store_env); None: this process's own.
        self.certificate_env: dict[str, str] | None = None
        # The step's PATH with the switch on (gate_step_env). The default is
        # the deployment target's system profile; a caller on another host
        # gives one of its own instead of the step finding no git.
        self.gate_path: str = GATE_PATH
        self._tick = tick or (lambda: None)
        self._clock = clock
        self._wait_report = wait_report
        self._admission_limit = admission_limit
        self._poll = poll
        #: Steps that ran without a lease, and steps run, for the
        #: ``landing_gate_unleased_total`` metric.
        self.unleased_total = 0
        self.steps_total = 0
        # The checkout's .git config, hooks and exclude rules as the runner
        # found them before its first gate; restored after every gate.
        self._hold: _HoldThread | None = None
        #: The commit the step reads the plug-in from (see
        #: StepRequest.plugin_revision); the queue sets it to where it last
        #: read a valid plug-in. ``None``: the batch's base.
        self.plugin_revision: str | None = None
        #: The plug-in's derived paths: a tip the step amended is accepted
        #: only when it changes nothing else (see _amended). The queue sets
        #: it with plugin_revision.
        self.derived: DerivedSettings = derived or DerivedSettings()
        self._regenerate_only = False
        self._repair_index: int | None = None
        self._mode: str | None = None
        #: Set when a gate left the checkout's .git in a state that could
        #: not be restored: every later gate is refused (a queue error)
        #: until a new runner is made, after the operator's repair.
        self.broken: str | None = None

    def run(self, tip: str, base: str) -> GateOutcome:
        """Gate ``tip``, built on ``base``, and push it."""
        if self.broken:
            return GateOutcome(QUEUE_ERROR, "git-dir", self.broken)
        # One gate at a time in a work directory: the runner removes the
        # scratch directories it finds there as a crashed gate's.
        try:
            self.work_dir.mkdir(parents=True, exist_ok=True)
            lock = open(self.work_dir / ".gate.lock", "a")
        except OSError as error:
            return GateOutcome(QUEUE_ERROR, "checkout", f"cannot prepare the gate: {error}")
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return GateOutcome(QUEUE_ERROR, "step",
                                   f"another gate is running in {self.work_dir}")
            return self._run_locked(tip, base)
        finally:
            lock.close()

    def regenerate(self, commit: str) -> GateOutcome:
        """Regenerate the derived paths on ``commit`` alone, under the wrap,
        and say whether that works (:data:`REGENERATED`, or
        :data:`REGEN_FAILED` with the generator's output). Nothing is
        checked or pushed, and no hold is taken: it tells a generator a
        candidate broke from one broken on the landing tip (Q2)."""
        self._regenerate_only = True
        try:
            return self.run(commit, commit)
        finally:
            self._regenerate_only = False

    def repair(self, base: str, index: int) -> GateOutcome:
        """Run the plug-in's repair rule ``index`` on ``base``, the landing
        tip, under the wrap (:data:`REPAIRED`, :data:`REPAIR_FAILED`, with
        its output). Nothing is checked or pushed, and no hold is taken
        (Q12)."""
        self._repair_index = index
        try:
            return self.run(base, base)
        finally:
            self._repair_index = None

    def prepare(self, tip: str, base: str) -> GateOutcome:
        """Check ``tip`` out in the gate checkout with its siblings at its
        pins, under the wrap, for the certificate fast path's verifier
        (:data:`PREPARED`). Nothing is checked or pushed, and no hold is
        taken. The checkout is left at ``tip`` for the verifier."""
        return self._in_mode("prepare", tip, base)

    def land_verified(self, tip: str, base: str) -> GateOutcome:
        """Land ``tip``, a merge whose tree a verifier found covered by a
        certificate, under the wrap and the hold: its derived paths must
        regenerate to nothing new (else :data:`NOT_FAST`), and it is pushed
        without the check, with the managed pre-push gate."""
        return self._in_mode("verified", tip, base)

    def audit(self, tip: str, settings: GateSettings | None = None,
              derived: DerivedSettings | None = None) -> GateOutcome:
        """Run the check alone on ``tip``, a fast-path landing, under the
        wrap (:data:`CHECKED`, or ``red``). Nothing is pushed, and no hold
        is taken.

        With ``settings`` (and ``derived``), the check is the one of the
        plug-in ``tip`` itself carries, read from ``tip``: a landing is
        judged by the plug-in it landed under, never by one a later batch
        changed, under which an old tree may have no answer at all
        (an external review). The runner's own settings are restored
        afterwards.
        """
        if settings is None:
            return self._in_mode("audit", tip, tip)
        kept = (self.settings, self.plugin_revision, self.derived)
        self.settings, self.plugin_revision = settings, tip
        self.derived = derived or DerivedSettings()
        try:
            return self._in_mode("audit", tip, tip)
        finally:
            self.settings, self.plugin_revision, self.derived = kept

    def _in_mode(self, mode: str, tip: str, base: str) -> GateOutcome:
        self._mode = mode
        try:
            return self.run(tip, base)
        finally:
            self._mode = None

    def _run_locked(self, tip: str, base: str) -> GateOutcome:
        if self._hold is not None and not self._hold.finish():
            return GateOutcome(QUEUE_ERROR, "step",
                               "the previous gate's hold is still being released")
        try:
            url = self._push_url()
            # Taken before every gate, after the last one was restored, so
            # changes the operator makes between gates are kept.
            git_dir = Path(gitcmd.git(self.checkout, "rev-parse", "--absolute-git-dir"))
            baseline = _GitDirSnapshot(git_dir, _hooks_dir(self.checkout, 60.0))
            self.work_dir.mkdir(parents=True, exist_ok=True)
            self._prune_logs()
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            name = f"gate-{stamp}-{os.getpid()}-{next(self._sequence)}-{tip[:12]}"
            status_path = self.work_dir / f"{name}.status"
            ack_path = self.work_dir / f"{name}.ack"
            self._scratch = self.work_dir / f"{name}.scratch"
            log_path = self.work_dir / f"{name}.log"
            status_path.write_text("")
        except (OSError, gitcmd.GitError) as error:
            return GateOutcome(QUEUE_ERROR, "checkout", f"cannot prepare the gate: {error}")
        self._baseline = baseline
        self._restored_early = []
        try:
            outcome = self._run(tip, base, url, status_path, ack_path, log_path)
        finally:
            restored, intact = baseline.restore()
            # _run restores as soon as the step ends; what it put back is
            # reported with what is put back now.
            restored = list(dict.fromkeys([*self._restored_early, *restored]))
            if restored:
                self._log(f"restored .git {', '.join(restored)} after the gate of {tip[:12]}")
            if not intact:
                self.broken = (f"the gate of {tip[:12]} changed the checkout's .git "
                               f"({', '.join(restored)}) beyond repair; no gate runs until "
                               "the operator restores it")
                self._log(self.broken)
            for path in (status_path, ack_path):
                try:
                    path.unlink()
                except OSError:
                    pass
            shutil.rmtree(self._scratch, ignore_errors=True)
        if self.broken and outcome.kind != LANDED:
            return _with(outcome, kind=QUEUE_ERROR, detail="git-dir", message=self.broken)
        return outcome

    def _run(self, tip: str, base: str, url: str, status_path: Path, ack_path: Path,
             log_path: Path) -> GateOutcome:
        package_root = Path(landing_queue.__file__).resolve().parent.parent
        tree = Path(self.checkout).resolve()
        if package_root == tree or tree in package_root.parents:
            # The queue's own code must never come from a tree it gates.
            return GateOutcome(QUEUE_ERROR, "environment",
                               f"the queue's package root {package_root} is inside the gate "
                               "checkout; install the queue outside it")
        argv = [*self.settings.wrap, *self._step_argv(tip, base, url, status_path, log_path)]
        if self._regenerate_only:
            argv.append("--regenerate-only")
        elif self._repair_index is not None:
            argv += ["--repair-index", str(self._repair_index)]
        elif self._mode in ("prepare", "audit"):
            argv.append("--prepare-only" if self._mode == "prepare" else "--check-only")
        else:
            if self._mode == "verified":
                argv.append("--verified")
            argv += ["--ack", str(ack_path)]
        # Never the queue's pinned global configuration (it holds the queue's
        # credential helper) nor any other git variable but the design's.
        queue_env = gitcmd.git_env(self.checkout)
        env = gate_step_env(queue_env, self.work_dir / "gate-gitconfig",
                            full_allow_list=self.signer is not None,
                            home=self.work_dir / "gate-home", path=self.gate_path)
        # The certificate store's location is the queue's own configuration,
        # which the step needs to issue and find certificates: exactly its
        # two variables, by name, absolute and normalised, from the queue's
        # configuration (never whatever the queue inherited), set after the
        # allow-list like PYTHONPATH below.
        env.update(self.certificate_env if self.certificate_env is not None
                   else certificate_store_env(os.environ))
        # Inherited from a queue that itself runs under a lease, it would
        # make an unleased step look leased.
        env.pop(LEASE_VARIABLE, None)
        env["PYTHONPATH"] = step_pythonpath(package_root, self.checkout,
                                            env.get("PYTHONPATH", ""))
        # No user site directory or its .pth files (-s says the same).
        env["PYTHONNOUSERSITE"] = "1"
        if self.keeper is not None:
            env.update(self.keeper.exemption_env())
        # This gate's mark on every process the step starts (_note_children).
        token = secrets.token_hex(16)
        env[GATE_TOKEN_VARIABLE] = token

        launched = self._clock()
        oom_before: dict[str, int] = {}
        watched: list[str] = []
        self._note_oom(None, oom_before, watched)
        # A regenerate-only step pushes nothing, so it races no one: no hold.
        pushes = (not self._regenerate_only and self._repair_index is None
                  and self._mode in (None, "verified"))
        hold = self._hold = _HoldThread(self.keeper if pushes else None, base, ack_path,
                                        self._log)
        try:
            with open(log_path.with_suffix(".wrap.log"), "ab") as wrap_log:
                process = subprocess.Popen(
                    argv, cwd=self.checkout, stdin=subprocess.DEVNULL, stdout=wrap_log,
                    stderr=subprocess.STDOUT, env=env, start_new_session=True,
                )
        except OSError as error:
            hold.end()
            return GateOutcome(NO_VERDICT, "environment",
                               f"cannot start the gate step {argv[0]!r}: {error}",
                               log=str(log_path))
        self.steps_total += 1
        events: list[dict] = []
        offset = 0
        started_at: float | None = None
        step_identity: processes.ProcessIdentity | None = None
        children: dict[int, processes.ProcessIdentity] = {}
        stopped: str | None = None
        last_report = launched
        try:
            while True:
                offset = self._read_events(status_path, offset, events)
                now = self._clock()
                self._note_children(events, step_identity, children, token)
                if started_at is None:
                    start = next((e for e in events if e.get("event") == "started"), None)
                    if start is not None:
                        started_at = now
                        pid = start.get("pid")
                        if isinstance(pid, int) and processes.process_exists(pid):
                            step_identity = processes.local_identity(pid)
                            self._note_oom(pid, oom_before, watched)
                        if not start.get("leased"):
                            self.unleased_total += 1
                            self._log(f"gate step for {tip[:12]} runs without a lease")
                        hold.begin()
                self._tick()
                if process.poll() is not None:
                    break
                if started_at is None:
                    if now - launched >= self._admission_limit:
                        stopped = "admission"
                        break
                    if now - last_report >= self._wait_report:
                        last_report = now
                        self._log(f"gate step for {tip[:12]} waits for admission "
                                  f"({now - launched:.0f} s)")
                elif now >= started_at + self.settings.timeout - margin(self.settings.timeout) / 2:
                    stopped = "timeout"
                    break
                time.sleep(self._poll)
        except BaseException:
            self._stop_all(process, step_identity, children, 2.0)
            hold.end()
            raise
        if stopped is not None:
            self._log(f"gate step for {tip[:12]}: stopping it ({stopped})")
            grace = margin(self.settings.timeout) / 2 if stopped == "timeout" else 10.0
            self._stop_all(process, step_identity, children, grace)
        else:
            # The step has exited; anything it left running goes now.
            self._read_events(status_path, offset, events)
            self._note_children(events, step_identity, children, token)
            self._stop_all(process, step_identity, children, 0.0)
        hold.end()
        # Everything of the step has ended. Its .git is put back first:
        # every git command the runner runs from here (the remote's check,
        # the reset) would otherwise honour configuration, attributes or
        # hooks the check wrote, outside the wrap. _run_locked restores it
        # again, and judges the restore.
        restored, intact = self._baseline.restore()
        self._restored_early = restored
        if stopped is not None and intact:
            # A step stopped before its own clean-up leaves its work in the
            # checkout; the next gate would refuse that as changes the queue
            # did not make.
            _reset(self.checkout, tip)
        self._read_events(status_path, offset, events)
        waited = (started_at if started_at is not None else self._clock()) - launched
        outcome = self._outcome(process, events, stopped, started_at, log_path, waited)
        outcome = self._confirm(outcome, events, url, tip, base)
        killed = [path for path in watched if self._oom_rose(path, oom_before)]
        if killed and outcome.kind in (RED, NO_VERDICT, REGEN_FAILED, REPAIR_FAILED) and \
                outcome.detail != "killed":
            return _with(outcome, kind=NO_VERDICT, detail="killed", refusal=False,
                         message=f"the kernel killed a process for memory during the gate "
                                 f"(was: {outcome.kind} {outcome.detail}: {outcome.message})")
        return outcome

    def _note_oom(self, pid: int | None, counts: dict[str, int], watched: list[str]) -> None:
        """Record the OOM-kill counts of a process's cgroup and of each of
        its ancestors, once per cgroup.

        A wrap may run the step in a transient cgroup that is removed when
        the step exits; the counts are hierarchical, so the nearest
        ancestor that still exists afterwards still shows a kill in it.
        """
        cgroup = self._cgroup_of(pid)
        if cgroup is None:
            return
        if cgroup not in watched:
            watched.append(cgroup)
        for path in [cgroup, *map(str, Path(cgroup).parents)]:
            if path in counts or path in ("/", "/sys", "/sys/fs"):
                continue
            count = self._oom_kills(path)
            if count is not None:
                counts[path] = count

    def _oom_rose(self, cgroup: str, before: dict[str, int]) -> bool:
        """Whether the OOM-kill count rose in ``cgroup``, or in its nearest
        ancestor still readable when ``cgroup`` itself no longer is."""
        for path in [cgroup, *map(str, Path(cgroup).parents)]:
            if path not in before:
                continue
            now = self._oom_kills(path)
            if now is not None:
                return now > before[path]
        return False

    def _outcome(self, process: subprocess.Popen, events: list[dict], stopped: str | None,
                 started_at: float | None, log_path: Path, waited: float) -> GateOutcome:
        results = [e for e in events if e.get("event") == "result"]
        result: GateOutcome | None = None
        returncode = process.returncode if process.returncode is not None else -signal.SIGKILL
        if results and not (stopped is None and is_signal_exit(returncode)):
            # The step writes its result last, after everything it started
            # has been killed; a step killed by a signal wrote none of its
            # own, so whatever is there was written by something else.
            try:
                result = _with(GateOutcome.from_json(results[-1]["outcome"]), waited=waited)
            except (KeyError, TypeError) as error:
                result = GateOutcome(NO_VERDICT, "step", f"unreadable step result: {error}",
                                     log=str(log_path), waited=waited)
        if stopped == "admission":
            return GateOutcome(NO_VERDICT, "admission",
                               f"the gate step was not admitted within "
                               f"{self._admission_limit:.0f} s", log=str(log_path),
                               waited=waited)
        if stopped == "timeout" and (result is None or result.detail == "stopped"):
            return GateOutcome(TIMEOUT, "step", "the gate step did not finish within its ceiling",
                               log=str(log_path), waited=waited,
                               lines=_log_tail(log_path))
        if result is not None:
            return result
        wrap_tail = _log_tail(log_path.with_suffix(".wrap.log"))
        if is_signal_exit(returncode):
            return GateOutcome(NO_VERDICT, "killed",
                               f"the gate step was killed ({_describe(returncode)})",
                               lines=wrap_tail, log=str(log_path), waited=waited)
        where = "before the step started" if started_at is None else "without a result"
        return GateOutcome(NO_VERDICT, "environment",
                           f"the gate step exited with status {returncode} {where}",
                           lines=wrap_tail, log=str(log_path), waited=waited)

    def _confirm(self, outcome: GateOutcome, events: list[dict], url: str, tip: str,
                 base: str) -> GateOutcome:
        """Check an outcome against the remote where the step's word is
        not enough.

        A step that says it landed must have: the status file can be
        written by anything the check started. A gate that ended without a
        verdict after its push began may have landed, or lost a race.
        """
        phases = {e.get("name") for e in events if e.get("event") == "phase"}
        pushed = "push" in phases
        # A step that regenerated the derived paths pushes the amended tip.
        # Its word is checked like any other: the amendment must keep the
        # tip's parents and change only derived paths.
        claimed = [e.get("tip") for e in events if e.get("event") == "regenerated"
                   and not self._regenerate_only and self._repair_index is None
                   and self._mode is None]
        if claimed and isinstance(claimed[-1], str) and self._amended(tip, claimed[-1]):
            tip = claimed[-1]
        # Anything else the step says about a tip is checked against the
        # remote below, never taken as said: a false claim is either
        # refuted there or gives no verdict.
        outcome = _with(outcome, landed_tip=None)
        if outcome.refusal and not pushed:
            # Only a push can be refused; a refusal claimed before one is a
            # line the check wrote into the status file.
            outcome = _with(outcome, refusal=False)
        if outcome.kind == QUEUE_ERROR and phases & {"siblings", "regenerate", "repair", "check",
                                                     "push"}:
            # After candidate code ran, a queue error may have been written
            # by it; it must not stop the queue, so it counts as no verdict.
            outcome = _with(outcome, kind=NO_VERDICT,
                            message=outcome.message + " (after candidate code ran)")
        if outcome.kind == LOST_RACE and not pushed:
            return _with(outcome, kind=NO_VERDICT, detail="unconfirmed",
                         message="a lost race reported before any push")
        if outcome.kind == READY:
            if self.signer is None or pushed:
                return _with(outcome, kind=QUEUE_ERROR, detail="step",
                             message="the step reported a tip ready for the queue's push, "
                                     "which only a switch-on gate does")
            return self._queue_push(outcome, url, tip, base)
        # Once the push began, every outcome is checked: anything the check
        # started can write the status file.
        if outcome.kind == LANDED or pushed:
            state = remote_state(self.checkout, url, self.branch, tip, base)
            if state == "landed":
                return _with(outcome, landed_tip=tip) if outcome.kind == LANDED else _with(
                    outcome, kind=LANDED, detail="", landed_tip=tip,
                    message=f"landed {tip[:12]} ({outcome.kind} {outcome.detail} at the end)",
                )
            if outcome.kind == LANDED:
                return _with(outcome, kind=QUEUE_ERROR, detail="step",
                             message=f"the step reported landing {tip[:12]}, but {self.branch} "
                                     f"on the remote is {state or 'unreadable'}")
            if state == "moved" and outcome.kind != RED:
                return outcome if outcome.kind == LOST_RACE else _with(
                    outcome, kind=LOST_RACE, detail="",
                    message=f"{self.branch} moved during the gate "
                            f"({outcome.kind} {outcome.detail})")
            if outcome.kind == LOST_RACE and state == "base":
                return _with(outcome, kind=NO_VERDICT, detail="unconfirmed",
                             message=f"a lost race, but {self.branch} on the remote is "
                                     f"{state or 'unreadable'}")
        return outcome

    def _queue_push(self, outcome: GateOutcome, url: str, tip: str, base: str) -> GateOutcome:
        """Push a gated tip from the queue's own process (the switch on).

        The tip is the one the gate judged (``tip``, amended only as
        :meth:`_amended` allows), its tree is the one the step reported, and
        every commit the queue made on the way from ``base`` verifies against
        the pinned key, all checked here just before the push. The push runs
        its hooks only through the queue's hook wrappers (``push_hooks``):
        each wrapper hands the hook to the root runner, which runs it as the
        gate user with an empty environment, so no hook reads
        candidate content with the queue's credentials. Without them the push
        refuses as a queue error: it never runs with no hook at all.

        Before its first git command, the checkout's local configuration
        and hooks are read as data and must be on the allow-list: every git
        command here runs with the queue's credentials, so a key candidate
        code could have planted (``core.fsmonitor``, say) must never run.
        """
        planted = self._planted()
        if planted:
            return _with(outcome, kind=QUEUE_ERROR, detail="checkout",
                         message=f"{tip[:12]} cannot be pushed: the gate checkout is not as "
                                 "the queue left it", lines=tuple(planted))
        try:
            tree = gitcmd.git(self.checkout, "rev-parse", f"{tip}^{{tree}}")
            commits = gitcmd.git(self.checkout, "rev-list", "--first-parent",
                                 f"{base}..{tip}").split()
            for commit in commits:
                self.signer.verify(self.checkout, commit)
        except (gitcmd.GitError, SigningError) as error:
            return _with(outcome, kind=QUEUE_ERROR, detail="signing",
                         message=f"{tip[:12]} cannot be pushed: {error}")
        if outcome.tree is not None and tree != outcome.tree:
            return _with(outcome, kind=QUEUE_ERROR, detail="step",
                         message=f"{tip[:12]}'s tree is not the tree the gate judged")
        if self.push_hooks is None:
            return _with(outcome, kind=QUEUE_ERROR, detail="push-hooks",
                         message=f"{tip[:12]} cannot be pushed: no hook wrappers are given; the "
                                 "landing push runs its hooks through the queue's hook "
                                 "wrappers or not at all")
        if self.push_hooks.halt is not None:
            return _with(outcome, kind=QUEUE_ERROR, detail="push-hooks",
                         message=f"{tip[:12]} cannot be pushed: the queue's pushes stopped "
                                 f"({self.push_hooks.halt})")
        try:
            # Checked again here, just before the push: the chain copy
            # against its pin, and the wrapper written for this push alone,
            # byte for byte.
            command_id = self.push_hooks.prepare(tip, tree, self.remote, url)
        except PushHooksError as error:
            return _with(outcome, kind=QUEUE_ERROR, detail="managed_hook_unverified",
                         message=f"{tip[:12]} cannot be pushed: {error}")
        target = f"refs/heads/{self.branch}"
        try:
            try:
                done = gitcmd.run(self.checkout, *hooked_push(
                    self.push_hooks.wrappers, "--porcelain",
                    f"--force-with-lease={target}:{base}", "--end-of-options", url,
                    f"{tip}:{target}"), timeout=REMOTE_TIMEOUT)
            except gitcmd.GitError as error:
                done = None
                failure = str(error)
            state = remote_state(self.checkout, url, self.branch, tip, base)
            if state == "landed":
                return self._landed_by_queue(outcome, tip, tree, command_id)
        finally:
            self.push_hooks.finish(command_id)
        if state == "moved":
            return _with(outcome, kind=LOST_RACE, detail="",
                         message=f"{self.branch} moved before the queue's push")
        if done is not None:
            failure = gitcmd.text(done.stderr)
        return _with(outcome, kind=NO_VERDICT, detail="push",
                     message=f"the queue's push of {tip[:12]} did not land: {failure}")

    def _landed_by_queue(self, outcome: GateOutcome, tip: str, tree: str,
                         command_id: str) -> GateOutcome:
        """The queue's push of ``tip`` landed: what the runner said of its
        hook. A landing whose hook the runner did not judge passed (no
        verdict, or another outcome) stops the queue's pushes: it is still
        reported as landed, as it did, but never as a normal landing."""
        try:
            verdict = self.push_hooks.verdict(command_id, tree)
            said = verdict.outcome
        except GateCallError as error:
            said = f"no verdict: {error}"
        if said == "passed":
            return _with(outcome, kind=LANDED, detail="", landed_tip=tip,
                         message=f"landed {tip[:12]} (the queue's push)")
        self.push_hooks.halt = (f"{tip[:12]} landed, but the runner did not judge its "
                                f"pre-push hook passed ({said})")
        self._log(f"ALERT: {self.push_hooks.halt}; the queue's pushes are stopped")
        return _with(outcome, kind=LANDED, detail="hook-unverified", landed_tip=tip,
                     message=f"landed {tip[:12]} (the queue's push), but its hook was not "
                             f"judged passed ({said}); the queue's pushes are stopped")

    def _planted(self) -> list[str]:
        """What candidate code may have planted in the gate checkout, read
        as data before any queue git runs there: configuration or hooks off
        the allow-list, or history rewritten by replace refs, grafts or a
        shallow file (:func:`guard_ref_move`). Empty when there is none."""
        try:
            manifest = (hookset.parse_manifest(self.managed_hooks)
                        if self.managed_hooks is not None else None)
            return guard_ref_move(self.checkout, manifest)
        except hookset.HookSetError as error:
            return [str(error)]

    def _amended(self, tip: str, candidate: str) -> bool:
        """Whether ``candidate`` is ``tip`` with only derived paths changed:
        the same parents, and every changed path derived. Never with
        anything planted in the checkout (:meth:`_planted`), which is
        checked before this method's git runs there; the queue's push then
        refuses the checkout itself."""
        if not is_commit_id(candidate) or not self.derived.paths:
            return False
        if self._planted():
            return False
        try:
            parents = gitcmd.run(self.checkout, "rev-parse", f"{tip}^@", f"{candidate}^@",
                                 timeout=60)
            changed = gitcmd.run(self.checkout, "diff-tree", "-r", "--no-commit-id",
                                 "--name-only", "--no-renames", "-z", tip, candidate, timeout=60)
        except gitcmd.GitError:
            return False
        if parents.returncode != 0 or changed.returncode != 0:
            return False
        ids = gitcmd.text(parents.stdout).split()
        half = len(ids) // 2
        if len(ids) % 2 or ids[:half] != ids[half:]:
            return False
        paths = [os.fsdecode(name) for name in changed.stdout.split(b"\0") if name]
        return all(self.derived.covers(path) for path in paths)

    @staticmethod
    def _note_children(events: list[dict], step: processes.ProcessIdentity | None,
                       children: dict[int, processes.ProcessIdentity],
                       token: str | None = None) -> None:
        """Record the check's process groups the step reported.

        The status file can be written by anything the check runs, so a
        reported group counts only with proof that it is this gate's: its
        leader is a child of the step, or, since a step its check killed
        hands its children to another parent before the report is read,
        the leader was started with this gate's random token in its
        environment (:data:`GATE_TOKEN_VARIABLE`), which only processes
        the step started can carry, and no earlier than the step. It is
        remembered with its start time, so a pid reused later is never
        killed.
        """
        if step is None or not step.start:
            return
        for event in events:
            pgid = event.get("pgid") if event.get("event") == "child" else None
            if type(pgid) is not int or pgid <= 1 or pgid in children or pgid == os.getpgrp():
                continue
            identity = processes.local_identity(pgid)
            if not identity.start:
                continue
            if processes.parent_pid(pgid) != step.pid and not (
                    token and identity.start >= step.start
                    and processes.environment_holds(pgid, GATE_TOKEN_VARIABLE, token)):
                continue
            children[pgid] = identity

    def _stop_all(self, process: subprocess.Popen, step: processes.ProcessIdentity | None,
                  children: dict[int, processes.ProcessIdentity], grace: float) -> None:
        """Stop the wrap's group, the step's own group (a wrap may have put
        the step in a session of its own), and the check's groups."""
        groups = {process.pid}
        for pgid, identity in children.items():
            if _same_process(identity):
                groups.add(pgid)
        groups.discard(os.getpgrp())
        # The step itself by its pid: a wrap may have put it in a group of
        # its own or in a daemon's, and only the step is the runner's.
        step_alive = step is not None and _same_process(step)
        if step_alive and grace > 0:
            try:
                os.kill(step.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        if grace > 0:
            for pgid in groups:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass
            end = time.monotonic() + grace
            while time.monotonic() < end and (
                any(_group_exists(g) for g in groups) or (step_alive and _same_process(step))
            ):
                time.sleep(0.05)
        for pgid in groups:
            _kill_group(pgid)
        if step is not None and _same_process(step):
            try:
                os.kill(step.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        # SIGKILL is delivered, not awaited: wait (bounded) until the killed
        # groups are gone, so nothing of the gate still runs, or writes into
        # its directories, once run() has returned.
        end = time.monotonic() + _KILL_WAIT
        while time.monotonic() < end and any(_group_exists(g) for g in groups):
            time.sleep(0.02)

    def _push_url(self) -> str:
        url = gitcmd.git(self.checkout, "remote", "get-url", "--push", self.remote)
        if not url:
            raise gitcmd.GitError(f"{self.remote} has no push URL")
        return url

    def _prune_logs(self) -> None:
        """Remove old logs, and scratch directories gates left behind.

        Gates in a work directory hold its lock, so a ``.scratch``
        directory found while holding it was left by one that crashed.
        """
        cutoff = time.time() - LOG_RETENTION
        for path in self.work_dir.glob("gate-*"):
            try:
                if path.is_dir() and not path.is_symlink():
                    if path.suffix == ".scratch" or path.stat().st_mtime < cutoff:
                        shutil.rmtree(path, ignore_errors=True)
                elif path.stat().st_mtime < cutoff:
                    path.unlink()
            except OSError:
                pass

    def _step_argv(self, tip: str, base: str, url: str, status: Path, log: Path) -> list[str]:
        argv = [
            # -P: never take modules from the working directory;
            # -s: nor from the user site directory.
            sys.executable, "-P", "-s", "-m", "landing_queue.cli", "step",
            "--checkout", str(self.checkout), "--tip", tip, "--base", base,
            "--branch", self.branch, "--url", url, "--state-dir", str(self.work_dir),
            "--status", str(status), "--log", str(log),
        ]
        if self.workspace_root is not None:
            argv += ["--workspace-root", str(self.workspace_root)]
        for path in self.protected:
            argv += ["--protect", str(path)]
        if self.allow_file_urls:
            argv.append("--allow-file-urls")
        if self.managed_hooks is not None:
            argv += ["--managed-hooks", str(self.managed_hooks)]
        if self.store is not None:
            argv += ["--store", str(self.store)]
        if self.signer is None:
            # The switch off: the landing push (only) gets the queue user's
            # own global configuration, from which the step's environment
            # is scrubbed.
            argv.append("--push-user-config")
            if "GIT_CONFIG_GLOBAL" in os.environ:
                argv += ["--push-user-global", os.environ["GIT_CONFIG_GLOBAL"]]
        if self.signer is not None:
            # The switch on: the queue pushes, never the step.
            argv.append("--queue-pushes")
            argv += ["--signing-key", str(self.signer.key),
                     "--signing-program", str(self.signer.program),
                     "--signing-email", self.signer.email,
                     "--signing-key-sha256", self.signer.public_sha256]
        argv += ["--scratch", str(self._scratch)]
        if self.plugin_revision is not None:
            argv += ["--plugin-revision", self.plugin_revision]
        return argv

    @staticmethod
    def _read_events(path: Path, offset: int, events: list[dict]) -> int:
        """Read complete new lines from the status file."""
        try:
            with open(path, "rb") as stream:
                stream.seek(offset)
                data = stream.read()
        except OSError:
            return offset
        end = data.rfind(b"\n") + 1
        for line in data[:end].splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict):
                events.append(event)
        return offset + end


# --------------------------------------------------------------------------
# Never stuck: strikes against one snapshot
# --------------------------------------------------------------------------


@dataclass
class Strikes:
    """What the queue remembers about snapshots that got no verdict.

    A gate with no verdict, alone with one candidate, cannot tell whether
    the host or the tree is at fault: a lock that really pins an
    inconsistent sibling looks like a sibling the host failed to move. So
    the first such outcome only alerts and the candidate waits. A second
    one counts as the tree's fault, and bounces it, with its own reason
    ``no-verdict`` (no check failed, so not ``red``), but only when
    **another candidate has landed in between**, which shows the host is
    fine. Two timeouts of one snapshot gated alone bounce it as
    ``gate-timeout`` (policy "Never Stuck").

    The caller persists :meth:`to_json` across restarts.
    """

    landings: int = 0
    no_verdict: dict[str, int] = field(default_factory=dict)
    timeouts: dict[str, int] = field(default_factory=dict)

    def landed(self, snapshots: Iterable[str]) -> None:
        """A batch landed: count it, and forget its snapshots."""
        self.landings += 1
        for snapshot in snapshots:
            self.forget(snapshot)

    def strike(self, snapshot: str) -> bool:
        """Record a no-verdict gate of ``snapshot`` alone; True when it is
        now to be bounced."""
        first = self.no_verdict.get(snapshot)
        if first is not None and first < self.landings:
            del self.no_verdict[snapshot]
            return True
        self.no_verdict.setdefault(snapshot, self.landings)
        return False

    def timed_out(self, snapshot: str) -> bool:
        """Record a timeout of a gate of ``snapshot`` alone; True on the
        second."""
        count = self.timeouts.get(snapshot, 0) + 1
        if count >= 2:
            self.timeouts.pop(snapshot, None)
            return True
        self.timeouts[snapshot] = count
        return False

    def forget(self, snapshot: str) -> None:
        self.no_verdict.pop(snapshot, None)
        self.timeouts.pop(snapshot, None)

    def to_json(self) -> dict:
        return {"landings": self.landings, "no_verdict": dict(self.no_verdict),
                "timeouts": dict(self.timeouts)}

    @classmethod
    def from_json(cls, data: Mapping) -> "Strikes":
        return cls(int(data.get("landings", 0)), dict(data.get("no_verdict", {})),
                   dict(data.get("timeouts", {})))
