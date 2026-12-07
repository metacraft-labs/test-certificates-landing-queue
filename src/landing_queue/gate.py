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
3. **Check.** The plug-in's ``gate.step`` runs on the clean tree, unless
   a certificate already covers ``T``'s tree (a gate retried for the same
   tree). With ``gate.certificate`` set, a certificate for exactly ``T``'s
   tree must exist afterwards (:mod:`landing_queue.certificates`): the
   step certifies a working tree, and a tree that changed while it ran is
   not ``T``.
4. **Push.** ``git push <remote> T:refs/heads/<branch>``, never forced and
   never skipping hooks, so the repository's own pre-push gate runs.

The queue process (:class:`GateRunner`) starts the step, and takes the
hold (:mod:`landing_queue.hold`) **when the step announces that it has
started**, which is after the wrap admitted it. Waiting for admission is
therefore neither gate time nor hold time. The runner keeps the hold
renewed and releases it when the step ends, however it ends, so one
keeper holds a streak across gates. The gate's timeout
(``gate.timeout``) also starts then. The step enforces it on its own
children, and the runner stops the step a grace period later if the step
itself hangs.

Verdicts
--------

A failed gate is ``red`` only on a verdict about ``T``'s content:

* the check step exited with a status the plug-in declares a verdict
  (``gate.red_exit``; any non-zero status when it declares none);
* the sibling pins command said ``T``'s pins are inconsistent;
* a pre-push hook refused the push, unless the plug-in's patterns say the
  refusal was environmental (below).

Everything else gives **no verdict**: a check or the step killed by a
signal (an OOM kill), a check that exited with a status the plug-in does
not call a verdict (a dev shell that did not build), a remote that could
not be reached, a remote that rejected the update. A timeout is its own
outcome. A broken gate checkout, or a step that passed without
certifying ``T``, is a **queue error**: the queue alerts and bounces no
one.

A failed push is judged by **re-reading the landing branch on the
remote**, never from git's exit status (1 for every failure) or its
messages alone: at ``T`` the push landed (its reply was lost); anywhere
other than ``A``, it lost a race. Only when the branch is still at ``A``
is the output read, with this precedence:

1. a ``gate.red_patterns`` match: red, whatever else matches;
2. a ``[remote rejected]`` ref line, or a ``gate.transient_patterns``
   match, or a connection failure: retried on the same tip, then no
   verdict;
3. a ``gate.infra_patterns`` match: no verdict;
4. anything else: red.

A pattern may name the refusing hook with a ``(?P<hook>...)`` group, and
the outcome carries the hook's name and the last lines of its output.

See git-push(1), ``--porcelain``, for the ref lines.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path

import landing_queue
from landing_queue import certificates, gitcmd
from landing_queue.hold import HoldKeeper

#: Outcome kinds.
LANDED = "landed"
RED = "red"
LOST_RACE = "lost-race"
NO_VERDICT = "no-verdict"
TIMEOUT = "timeout"
QUEUE_ERROR = "queue-error"

#: The gate ceiling when the plug-in sets none: the hold's default cap, so
#: a hold cannot lapse mid-gate.
DEFAULT_TIMEOUT = 1800

#: How long the runner waits past the gate ceiling for the step to report,
#: before it stops the step itself.
GRACE = 60.0

#: How often the runner logs that the step still waits for admission.
WAIT_REPORT = 300.0

#: Retries of a push the remote rejected, or that failed transiently, on
#: the same tip, and the delay before each.
PUSH_RETRY_DELAYS = (30.0, 120.0)

#: How long the step waits for the runner to say the hold is in place.
#: The hold is advice and best effort, so the step goes on without it.
HOLD_ACK_WAIT = 60.0

#: How long reading the landing branch on the remote may take.
LS_REMOTE_TIMEOUT = 60.0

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


@dataclass(frozen=True)
class GateSettings:
    """The plug-in's ``[gate]`` table.

    Attributes:
        step: The check command, run in the gate checkout on the clean
            tip; ``None`` when the push's own hooks are the whole gate.
        wrap: The command prefix the step process runs under (admission,
            a lease); empty for none.
        timeout: The gate ceiling in seconds, from the step's start
            through the end of its push.
        certificate: The target a passing check certifies; ``None`` when
            the check issues no certificate.
        red_exit: The check's exit statuses that are verdicts on the
            tree. Empty: every non-zero status that is not a signal.
        red_patterns: Regular expressions over the push output that mark
            a refusal as red; they win over every other pattern.
        infra_patterns: Ones that mark a refusal as environmental.
        transient_patterns: Ones that mark it as worth retrying.
    """

    step: tuple[str, ...] | None = None
    wrap: tuple[str, ...] = ()
    timeout: int = DEFAULT_TIMEOUT
    certificate: str | None = None
    red_exit: frozenset[int] = frozenset()
    red_patterns: tuple[str, ...] = ()
    infra_patterns: tuple[str, ...] = ()
    transient_patterns: tuple[str, ...] = ()


@dataclass(frozen=True)
class GateOutcome:
    """How a gate ended.

    Attributes:
        kind: One of :data:`LANDED`, :data:`RED`, :data:`LOST_RACE`,
            :data:`NO_VERDICT`, :data:`TIMEOUT`, :data:`QUEUE_ERROR`.
        detail: What, within the kind: ``check``, ``pins``, ``pre-push``,
            ``killed``, ``environment``, ``remote-rejected``,
            ``transient``, ``remote-unreachable``, ``stopped``,
            ``checkout``, ``certificate``, ``push``.
        message: One line for a log, an alert or a bounce.
        lines: The end of the output that decided it, capped.
        remote_lines: The remote's ``remote:`` lines, capped.
        hook: The refusing hook, when a pattern named it.
        log: The step's log file on the gate host.
        tree: ``T``'s tree.
        certificate: The certificate that covered ``T``, if any.
        reused: Whether that certificate was found before the check ran,
            so the check did not run.
        leased: Whether the step ran under a lease; ``None`` if unknown.
        waited: Seconds the step waited for admission.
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

    def to_json(self) -> dict:
        data = asdict(self)
        data["lines"] = list(self.lines)
        data["remote_lines"] = list(self.remote_lines)
        return data

    @classmethod
    def from_json(cls, data: Mapping) -> "GateOutcome":
        known = {name: data[name] for name in cls.__dataclass_fields__ if name in data}
        known["lines"] = tuple(known.get("lines", ()))
        known["remote_lines"] = tuple(known.get("remote_lines", ()))
        return cls(**known)


def is_signal_exit(returncode: int) -> bool:
    """Whether an exit status means death by a signal: negative from
    :mod:`subprocess`, or 128 + n from a shell or launcher in between."""
    return returncode < 0 or returncode in _SIGNAL_EXITS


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
        remote: The checkout's remote for the landing repository.
        log: The file the step appends its commands' output to.
        workspace_root: Where sibling pins are relative to, or ``None``
            when the project has no siblings.
        protected: Paths no sibling pin may name (the record store, say);
            the gate checkout is always protected.
        allow_file_urls: Let submodules use the file transport. Tests only.
        ack: A file the runner creates once it has taken the hold (or
            failed to); the step waits for it after announcing its start,
            so the hold is in place before the check runs. ``None`` when
            no runner holds a hold.
    """

    checkout: Path
    tip: str
    base: str
    branch: str
    remote: str
    log: Path
    workspace_root: Path | None = None
    protected: tuple[Path, ...] = ()
    allow_file_urls: bool = False
    ack: Path | None = None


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
    from landing_queue.plugin import PluginError, load_plugin  # import cycle
    from landing_queue import siblings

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

    try:
        plugin = load_plugin(request.checkout, request.base)
    except PluginError as error:
        return finish(GateOutcome(QUEUE_ERROR, "checkout", f"cannot read the plug-in: {error}"))
    settings = plugin.gate
    deadline = started + settings.timeout

    def remaining() -> float:
        return deadline - clock()

    checkout = request.checkout
    try:
        dirty = _dirt(checkout)
        if dirty:
            return finish(GateOutcome(
                QUEUE_ERROR, "checkout",
                "the gate checkout has changes the queue did not make", lines=dirty,
            ))
        gitcmd.git(checkout, "checkout", "--quiet", "--detach", request.tip)
        _update_submodules(request, remaining())
        _remove_departed_submodules(checkout)
        problem = _not_at(checkout, request.tip)
        if problem:
            return finish(GateOutcome(QUEUE_ERROR, "checkout", problem))
        dirty = _dirt(checkout)
        if dirty:
            return finish(GateOutcome(
                QUEUE_ERROR, "checkout", "checking out the tip left changes", lines=dirty,
            ))
        tree = gitcmd.git(checkout, "rev-parse", f"{request.tip}^{{tree}}")
    except gitcmd.GitError as error:
        return finish(GateOutcome(QUEUE_ERROR, "checkout", f"cannot check out the tip: {error}"))

    if plugin.sibling_pins and request.workspace_root is not None:
        status.write("phase", name="siblings")
        try:
            pins = siblings.read_pins(plugin.sibling_pins, checkout, timeout=max(1.0, remaining()))
            siblings.move_siblings(
                pins, request.workspace_root, protected=(checkout, *request.protected),
                fetch_timeout=max(1.0, min(remaining(), gitcmd.DEFAULT_TIMEOUT)),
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

    content_id = certificates.tree_content_id(checkout, tree)
    covering: str | None = None
    reused = False
    if settings.certificate:
        found = certificates.find_covering(content_id, settings.certificate, env)
        if found.path is not None:
            covering, reused = str(found.path), True

    if settings.step and not reused:
        status.write("phase", name="check")
        try:
            returncode = _run_logged(list(settings.step), checkout, request.log, remaining())
        except gitcmd.CommandTimeout as error:
            return finish(GateOutcome(TIMEOUT, "check", str(error), tree=tree,
                                      lines=_log_tail(request.log)))
        except OSError as error:
            return finish(GateOutcome(NO_VERDICT, "environment",
                                      f"cannot run the check {settings.step[0]!r}: {error}",
                                      tree=tree))
        if returncode != 0:
            lines = _log_tail(request.log)
            if is_signal_exit(returncode):
                return finish(GateOutcome(NO_VERDICT, "killed",
                                          f"the check was killed ({_describe(returncode)})",
                                          tree=tree, lines=lines))
            if not settings.red_exit or returncode in settings.red_exit:
                return finish(GateOutcome(RED, "check",
                                          f"the check failed (exit status {returncode})",
                                          tree=tree, lines=lines))
            return finish(GateOutcome(NO_VERDICT, "environment",
                                      f"the check exited with status {returncode}, "
                                      "which the plug-in does not call a verdict",
                                      tree=tree, lines=lines))
        try:
            problem = _dirt(checkout) or _not_at(checkout, request.tip)
        except gitcmd.GitError as error:
            problem = str(error)
        if problem:
            lines = problem if isinstance(problem, tuple) else (problem,)
            return finish(GateOutcome(QUEUE_ERROR, "checkout",
                                      "the check left the gate checkout changed", tree=tree,
                                      lines=lines))
        if settings.certificate:
            found = certificates.find_covering(content_id, settings.certificate, env)
            if found.path is None:
                return finish(GateOutcome(
                    QUEUE_ERROR, "certificate",
                    f"the check passed, but no '{settings.certificate}' certificate covers "
                    f"{content_id}",
                    tree=tree,
                    lines=tuple(f"searched {path}" for path in found.searched) + found.problems,
                ))
            covering = str(found.path)

    status.write("phase", name="push")
    outcome = _push(request, settings, remaining, sleep)
    return finish(_with(outcome, tree=tree, certificate=covering, reused=reused))


def _push(
    request: StepRequest,
    settings: GateSettings,
    remaining: Callable[[], float],
    sleep: Callable[[float], None],
) -> GateOutcome:
    """Push the tip, retrying on the same tip while that may help."""
    delays = list(PUSH_RETRY_DELAYS)
    while True:
        outcome = _push_once(request, settings, remaining)
        if outcome.kind != "retry":
            return outcome
        if not delays or remaining() <= delays[0]:
            return _with(outcome, kind=NO_VERDICT,
                         message=outcome.message + "; retries exhausted")
        sleep(delays.pop(0))


def _push_once(
    request: StepRequest, settings: GateSettings, remaining: Callable[[], float]
) -> GateOutcome:
    target = f"refs/heads/{request.branch}"
    argv = ["git", "push", "--porcelain", request.remote, f"{request.tip}:{target}"]
    with open(request.log, "ab") as stream:
        stream.write(f"\n$ {' '.join(argv)}\n".encode())
        start = stream.tell()
    try:
        returncode = _run_logged(argv, request.checkout, request.log, remaining(),
                                 extra_env={"LC_ALL": "", "LC_MESSAGES": "C"})
    except gitcmd.CommandTimeout as error:
        return GateOutcome(TIMEOUT, "push", str(error), lines=_log_tail(request.log))
    except OSError as error:
        return GateOutcome(NO_VERDICT, "environment", f"cannot run git push: {error}")
    output = _read_from(request.log, start)
    lines, remote_lines = _tail(output), _remote_lines(output)
    if returncode == 0:
        return GateOutcome(LANDED, "", f"landed {request.tip[:12]} on {request.branch}")

    # The remote's state decides first: git's exit status is 1 for every
    # kind of failure.
    tip = _remote_tip(request, min(LS_REMOTE_TIMEOUT, max(1.0, remaining())))
    if tip == request.tip:
        return GateOutcome(LANDED, "", f"landed {request.tip[:12]}; the push's reply was lost")
    if tip is not None and tip != request.base:
        return GateOutcome(LOST_RACE, "",
                           f"{request.branch} moved to {(tip or 'nothing')[:12]} during the gate",
                           lines=lines, remote_lines=remote_lines)

    red = _match(settings.red_patterns, output)
    if red is not None:
        return GateOutcome(RED, "pre-push", "a pre-push check refused the tip", lines=lines,
                           remote_lines=remote_lines, hook=red)
    statuses = [match.group("status") for match in _REF_LINE.finditer(output)]
    if tip is None or returncode == 128:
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
                           lines=lines, remote_lines=remote_lines, hook=infra or None)
    return GateOutcome(RED, "pre-push", "a pre-push hook refused the tip", lines=lines,
                       remote_lines=remote_lines)


def _match(patterns: Iterable[str], output: str) -> str | None:
    """The hook a pattern names ('' when it names none), or None if no
    pattern matches."""
    for pattern in patterns:
        found = re.search(pattern, output, re.MULTILINE)
        if found is not None:
            return (found.groupdict().get("hook") or "").strip()
    return None


def _remote_tip(request: StepRequest, timeout: float) -> str | None:
    """The landing branch's commit on the remote; '' when it has none;
    None when the remote cannot be read."""
    target = f"refs/heads/{request.branch}"
    try:
        done = gitcmd.run(request.checkout, "ls-remote", request.remote, target, timeout=timeout)
    except gitcmd.GitError:
        return None
    if done.returncode != 0:
        return None
    for line in gitcmd.text(done.stdout).splitlines():
        commit, _, ref = line.partition("\t")
        if ref == target:
            return commit
    return ""


def _dirt(checkout: Path) -> tuple[str, ...]:
    """Tracked changes and untracked files that are not ignored."""
    out = gitcmd.git(checkout, "status", "--porcelain=v1", "--untracked-files=all",
                     "--ignore-submodules=none")
    return tuple(out.splitlines()[:TAIL_LINES])


def _not_at(checkout: Path, tip: str) -> str | None:
    head = gitcmd.git(checkout, "rev-parse", "HEAD")
    return None if head == tip else f"the gate checkout is at {head[:12]}, not {tip[:12]}"


def _remove_departed_submodules(checkout: Path) -> None:
    """Remove the work trees of submodules the new tip no longer has.

    git leaves a submodule's directory in place when a checkout moves to a
    tree without it. The checkout was clean before the move, so an
    untracked directory holding a ``.git`` afterwards can only be such a
    leftover; it is removed, and nothing else is.
    """
    out = gitcmd.git(checkout, "status", "--porcelain=v1", "-z", "--untracked-files=normal")
    for entry in out.split("\0"):
        if not entry.startswith("?? ") or not entry.endswith("/"):
            continue
        path = entry[3:]
        if (checkout / path / ".git").exists():
            gitcmd.git(checkout, "clean", "-ffdq", "--", path)


def _update_submodules(request: StepRequest, timeout: float) -> None:
    """Check submodules out at the commits the tip records.

    A candidate's ``.gitmodules`` is untrusted, so only the transports the
    batch's publication check allows are enabled.
    """
    if gitcmd.try_git(request.checkout, "ls-files", "--stage", "--", ".gitmodules") in (None, ""):
        return
    transports = ["https", "ssh", "git"] + (["file"] if request.allow_file_urls else [])
    options = ["-c", "protocol.allow=never"]
    for transport in transports:
        options += ["-c", f"protocol.{transport}.allow=always"]
    done = gitcmd.run(request.checkout, *options, "submodule", "update", "--init", "--recursive",
                      "--checkout", "--force", timeout=max(1.0, timeout))
    if done.returncode != 0:
        raise gitcmd.GitError(f"git submodule update: {gitcmd.text(done.stderr)}")


def _run_logged(
    argv: list[str],
    cwd: Path,
    log: Path,
    timeout: float,
    extra_env: dict[str, str] | None = None,
) -> int:
    """Run ``argv`` with its output appended to ``log``; return its status.

    It runs in its own process group, which is stopped on a timeout or
    when the step itself is stopped.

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
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop(process)
            raise gitcmd.CommandTimeout(f"{argv[0]} ran longer than {timeout:g} s") from None
        except BaseException:
            _stop(process)
            raise


def _stop(process: subprocess.Popen) -> None:
    """SIGTERM the process group, then SIGKILL it after a grace."""
    for sig, grace in ((signal.SIGTERM, 10.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def _read_from(log: Path, offset: int) -> str:
    with open(log, "rb") as stream:
        stream.seek(offset)
        return stream.read().decode("utf-8", errors="replace")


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


class GateRunner:
    """Runs one gate step under the project's wrap, and holds the hold.

    Args:
        checkout: The gate checkout.
        remote: Its remote for the landing repository.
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
    """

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
        grace: float = GRACE,
        wait_report: float = WAIT_REPORT,
        poll: float = 0.5,
    ) -> None:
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
        self._tick = tick or (lambda: None)
        self._clock = clock
        self._grace = grace
        self._wait_report = wait_report
        self._poll = poll
        #: Steps that ran without a lease, and steps run, for the
        #: ``landing_gate_unleased_total`` metric.
        self.unleased_total = 0
        self.steps_total = 0

    def run(self, tip: str, base: str) -> GateOutcome:
        """Gate ``tip``, built on ``base``, and push it."""
        self.work_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        name = f"gate-{stamp}-{tip[:12]}"
        status_path = self.work_dir / f"{name}.status"
        log_path = self.work_dir / f"{name}.log"
        status_path.write_text("")
        ack_path = self.work_dir / f"{name}.ack"
        argv = [*self.settings.wrap,
                *self._step_argv(tip, base, status_path, log_path), "--ack", str(ack_path)]
        env = gitcmd.git_env(self.checkout)
        package_root = str(Path(landing_queue.__file__).resolve().parent.parent)
        env["PYTHONPATH"] = os.pathsep.join(
            part for part in (package_root, env.get("PYTHONPATH", "")) if part
        )
        if self.keeper is not None:
            env.update(self.keeper.exemption_env())

        launched = self._clock()
        try:
            wrap_log = open(log_path.with_suffix(".wrap.log"), "ab")
        except OSError as error:
            return GateOutcome(QUEUE_ERROR, "checkout", f"cannot write {log_path}: {error}")
        try:
            process = subprocess.Popen(
                argv, cwd=self.checkout, stdin=subprocess.DEVNULL, stdout=wrap_log,
                stderr=subprocess.STDOUT, env=env, start_new_session=True,
            )
        except OSError as error:
            wrap_log.close()
            return GateOutcome(NO_VERDICT, "environment",
                               f"cannot start the gate step {argv[0]!r}: {error}",
                               log=str(log_path))
        self.steps_total += 1
        events: list[dict] = []
        offset = 0
        started_at: float | None = None
        timed_out = False
        last_report = launched
        try:
            while True:
                offset = self._read_events(status_path, offset, events)
                now = self._clock()
                if started_at is None and any(e.get("event") == "started" for e in events):
                    started_at = now
                    if not next(e for e in events if e.get("event") == "started").get("leased"):
                        self.unleased_total += 1
                        self._log(f"gate step for {tip[:12]} runs without a lease")
                    try:
                        if self.keeper is not None:
                            self.keeper.take(base, time.time())
                    finally:
                        ack_path.touch()
                if self.keeper is not None and self.keeper.renew_due(time.time()):
                    self.keeper.renew(time.time())
                self._tick()
                if process.poll() is not None:
                    break
                if started_at is None and now - last_report >= self._wait_report:
                    last_report = now
                    self._log(f"gate step for {tip[:12]} waits for admission "
                              f"({now - launched:.0f} s)")
                if started_at is not None and now > started_at + self.settings.timeout + self._grace:
                    timed_out = True
                    self._log(f"gate step for {tip[:12]} passed its ceiling; stopping it")
                    _stop(process)
                    break
                time.sleep(self._poll)
        except BaseException:
            _stop(process)
            raise
        finally:
            wrap_log.close()
            if self.keeper is not None:
                self.keeper.release(time.time())
        self._read_events(status_path, offset, events)
        waited = (started_at if started_at is not None else self._clock()) - launched
        results = [e for e in events if e.get("event") == "result"]
        if timed_out and not results:
            return GateOutcome(TIMEOUT, "step", "the gate step did not finish within its ceiling",
                               log=str(log_path), waited=waited)
        if results:
            try:
                return _with(GateOutcome.from_json(results[-1]["outcome"]), waited=waited)
            except (KeyError, TypeError) as error:
                return GateOutcome(QUEUE_ERROR, "step", f"unreadable step result: {error}",
                                   log=str(log_path), waited=waited)
        returncode = process.returncode
        wrap_tail = _log_tail(log_path.with_suffix(".wrap.log"))
        if is_signal_exit(returncode):
            return GateOutcome(NO_VERDICT, "killed",
                               f"the gate step was killed ({_describe(returncode)})",
                               lines=wrap_tail, log=str(log_path), waited=waited)
        where = "before the step started" if started_at is None else "without a result"
        return GateOutcome(NO_VERDICT, "environment",
                           f"the gate step exited with status {returncode} {where}",
                           lines=wrap_tail, log=str(log_path), waited=waited)

    def _step_argv(self, tip: str, base: str, status: Path, log: Path) -> list[str]:
        argv = [
            sys.executable, "-m", "landing_queue.cli", "step",
            "--checkout", str(self.checkout), "--tip", tip, "--base", base,
            "--branch", self.branch, "--remote", self.remote,
            "--status", str(status), "--log", str(log),
        ]
        if self.workspace_root is not None:
            argv += ["--workspace-root", str(self.workspace_root)]
        for path in self.protected:
            argv += ["--protect", str(path)]
        if self.allow_file_urls:
            argv.append("--allow-file-urls")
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
    one counts as the tree's fault, and bounces it as ``red``, but only
    when **another candidate has landed in between**, which shows the host
    is fine. Two timeouts of one snapshot bounce it as ``gate-timeout``
    (policy "Never Stuck").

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
        """Record a timeout of a gate containing ``snapshot``; True on the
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
