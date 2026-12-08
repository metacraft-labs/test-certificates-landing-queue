"""Candidate checks (Q14): plug-in commands that judge each candidate
before it is merged into a batch.

A project can refuse a candidate for a rule of its own, one no merge and no
gate would catch. agent-harbor's ``migration-order`` is the example: a
database migration a candidate adds must be newer than the newest one on
the landing branch, or the two branches' migrations would run in an order
neither author tested. The plug-in names each check, and that name is the
reason the candidate is bounced with.

A check is a ``[[candidate_check]]`` table in the plug-in, with a ``name``
and a ``command``. It runs once the candidate has merged cleanly onto the
batch so far (and its submodule commits are published), before its merge
commit is made. These placeholders in the command's arguments are
replaced; any other text is passed as written:

``{base}``
    The commit the candidate is merged onto: the landing tip, or the merge
    of the batch's previous candidate.
``{snapshot}``
    The candidate's snapshot.
``{tree}``
    The tree of that merge, with derived paths completed (Q2).

Where it runs
-------------

In a repository of the queue's own (``<state dir>/checks``), never in the
gate checkout. Its work tree is checked out at the plug-in's own revision,
the landing tip the plug-in was read from, and it reads the gate
checkout's objects through ``objects/info/alternates``, so every commit
and tree the batch is built from is there. So:

* A command given as a path in the repository is the landing tip's, never
  a candidate's: the queue reads the plug-in from the landing tip so that
  a candidate cannot weaken its own checks, and the same holds for the
  programs those checks run.
* Nothing a candidate's gate left behind is there. The gate checkout keeps
  ignored files on purpose (build caches), and a candidate's gate runs its
  code there; a compiled module or a tool binary left in it would
  otherwise run in the check. The checks' work tree is only ever checked
  out at plug-in revisions, and is cleaned of ignored files too
  (``clean -ffdx``) before and after each check.
* The gate checkout is never touched: not its work tree, not its
  submodules, and not changes an operator made there (the next gate
  refuses those, as before). Submodules are not checked out in the
  checks' work tree; a check sees them as gitlinks.

A check reads the candidate through git and runs none of its code, so it
runs in the queue's process, outside the gate's wrap, under
:data:`CHECK_TIMEOUT`. Its process group is ended when it finishes. No
check starts after the round's merge deadline; the queue's watchdog is
ticked before each. Cleaning ignored files means a check keeps no build
cache between runs: checks are meant to read a few objects, not to build.

Exit status
-----------

0 passes the candidate. :data:`REFUSE_EXIT` refuses it, and its output
(standard output and standard error, interleaved, capped) goes into the
bounce record. 1 is deliberately not a refusal: it is how an interpreter
reports an uncaught exception and how ``set -e`` stops a script, and a
check that crashes must not bounce anyone. Anything else, a timeout, a
command that cannot start, or a repository that cannot be prepared, is
the queue's error (:class:`CheckError`): nobody is judged, and the
candidate waits.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd

#: How long one check may run, in seconds. Checks are meant to read a few
#: objects; one that takes minutes is broken, and is the queue's error.
CHECK_TIMEOUT = 300.0

#: The exit status by which a check refuses a candidate.
REFUSE_EXIT = 10

#: A check's name, which is also the reason its bounces give: lower-case
#: words joined by single hyphens, at most :data:`NAME_CHARS` characters.
NAME_CHARS = 40

#: The placeholders replaced in a check's arguments.
PLACEHOLDERS = ("base", "snapshot", "tree")

#: The most of a refusal's output read, and kept, in bytes and lines; the
#: bounce record caps it again to its own limits.
OUTPUT_BYTES = 64 * 1024
OUTPUT_LINES = 400


@dataclass(frozen=True)
class CandidateCheck:
    """One ``[[candidate_check]]`` table.

    Attributes:
        name: The check's name, and the reason its bounces give.
        command: The argv, with :data:`PLACEHOLDERS` in its arguments.
    """

    name: str
    command: tuple[str, ...]


@dataclass(frozen=True)
class CheckFailure:
    """A check that refused a candidate (it exited :data:`REFUSE_EXIT`).

    Attributes:
        name: The check's name: the bounce's reason.
        output: Its output, as lines, capped.
    """

    name: str
    output: tuple[str, ...]


class OutOfTime(Exception):
    """The round's merge phase ran out of time before a check could run or
    finish: no verdict, and not the queue's error either. The candidate is
    left for the next round, untouched."""


class CheckError(Exception):
    """A check gave no answer: it exited with neither 0 nor
    :data:`REFUSE_EXIT`, ran out of time or could not start, or the checks'
    repository could not be prepared. The queue's error, never the
    candidate's."""


def is_check_name(name: str) -> bool:
    """Whether ``name`` has the shape of a check's name."""
    if not 0 < len(name) <= NAME_CHARS or not name[0].isascii() or not name[0].isalpha():
        return False
    words = name.split("-")
    return all(word and all(c.isascii() and (c.islower() or c.isdigit()) for c in word)
               for word in words)


def substitute(argument: str, values: dict[str, str]) -> str:
    """``argument`` with each ``{base}``, ``{snapshot}`` and ``{tree}``
    replaced; any other text, braces included, is kept."""
    for name in PLACEHOLDERS:
        argument = argument.replace("{" + name + "}", values[name])
    return argument


class CandidateChecks:
    """A plug-in's candidate checks, run in the queue's checks repository.

    Results are remembered per ``(base, snapshot, tree)``, answers and
    errors alike, so a round that rebuilds its batches does not run a
    check twice on the same merge, and a check that hangs costs one
    timeout per merge, not one per rebuild. Make one per round: the
    plug-in, and so its revision, can change between rounds.
    """

    def __init__(self, source: Path, repository: Path, revision: str,
                 checks: Sequence[CandidateCheck], timeout: float = CHECK_TIMEOUT,
                 tick: Callable[[], None] | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        """
        Args:
            source: The gate checkout, whose objects the checks read. It
                is never written.
            repository: The checks' own repository, a path the queue owns
                outside the gate checkout. It is made when missing, and
                made again when it is not the checks' repository.
            revision: The commit the plug-in was read from, as a full id;
                the checks run in its work tree.
            checks: The plug-in's checks, in the file's order.
            timeout: How long each command may run, in seconds.
            tick: Called before each check runs, for the caller's watchdog
                and lease (a round can run many checks).
            clock: The clock deadlines are read on (:func:`time.monotonic`).
        """
        self.source = source
        self.repository = repository
        self.revision = revision
        self.checks = tuple(checks)
        self.timeout = timeout
        self._tick = tick or (lambda: None)
        self._clock = clock
        self._results: dict[tuple[str, str, str], CheckFailure | CheckError | None] = {}

    def __bool__(self) -> bool:
        return bool(self.checks)

    def first_failure(self, base: str, snapshot: str, tree: str,
                      deadline: float | None = None) -> CheckFailure | None:
        """Run the checks, in order, on ``snapshot`` merged onto ``base``
        as ``tree``; the first refusal, or ``None`` when all pass.

        Args:
            deadline: A time on :attr:`clock` after which no check starts;
                one already running gets its whole timeout.

        Raises:
            CheckError: a check gave no answer. Later checks are not run.
            OutOfTime: the deadline came first. Nothing is remembered, so
                the next round runs the checks again.
        """
        key = (base, snapshot, tree)
        if key not in self._results:
            values = {"base": base, "snapshot": snapshot, "tree": tree}
            result: CheckFailure | CheckError | None = None
            for check in self.checks:
                try:
                    result = self._run(check, values, deadline)
                except CheckError as error:
                    result = error
                if result is not None:
                    break
            self._results[key] = result
        result = self._results[key]
        if isinstance(result, CheckError):
            raise result
        return result

    def _run(self, check: CandidateCheck, values: dict[str, str],
             deadline: float | None) -> CheckFailure | None:
        argv = [substitute(argument, values) for argument in check.command]
        self._tick()
        # No check starts after the deadline; one that has started gets its
        # whole timeout, so a check that hangs always ends as the queue's
        # error, alerted, and never as a candidate that silently runs out
        # of time every round (the separate review). The overrun is one
        # timeout at most, and the watchdog was ticked just before.
        if deadline is not None and deadline - self._clock() <= 0:
            raise OutOfTime(f"no time left for the candidate check {check.name!r}")
        self._at_revision(check)
        try:
            status, output = _run_capped(argv, self.repository, self.timeout)
        except OSError as error:
            raise CheckError(f"the candidate check {check.name!r} cannot start: {error}") \
                from None
        except subprocess.TimeoutExpired:
            raise CheckError(f"the candidate check {check.name!r} ran longer than "
                             f"{self.timeout:g} s") from None
        finally:
            # Whatever it left in the work tree goes before the next check.
            self._at_revision(check)
        if status == 0:
            return None
        if status == REFUSE_EXIT:
            return CheckFailure(check.name, _cap(output))
        raise CheckError(f"the candidate check {check.name!r} exited with status {status}, "
                         f"neither 0 (pass) nor {REFUSE_EXIT} (refuse)")

    def run_at_revision(self, name: str, argv: list[str], timeout: float,
                        limit: int) -> tuple[int, bytes, bytes]:
        """Run another of the plug-in's commands (the fast path's verifier)
        in the checks' work tree at the plug-in's revision, as a check is
        run; its exit status, standard output and standard error, each at
        most ``limit`` bytes.

        Raises:
            CheckError: the repository could not be prepared.
            OSError: the command could not start.
            subprocess.TimeoutExpired: it ran longer than ``timeout``.
        """
        what = CandidateCheck(name, tuple(argv))
        self._tick()
        self._at_revision(what)
        try:
            return run_capped(argv, self.repository, timeout, limit, separate=True)
        finally:
            self._at_revision(what)

    def _at_revision(self, check: CandidateCheck) -> None:
        """Check out the plug-in's revision in the checks' work tree, clean
        of everything, ignored files included.

        Raises:
            CheckError: the repository cannot be prepared, or is not exactly
                that revision afterwards.
        """
        repo = self.repository
        try:
            # Before every check, not once a round: a check could write
            # into it, and the next must not run what it wrote.
            self._prepare()
            gitcmd.git(repo, "checkout", "--quiet", "--detach", "--force", self.revision)
            gitcmd.git(repo, "clean", "-ffdxq")
            head = gitcmd.git(repo, "rev-parse", "HEAD")
            dirt = gitcmd.git(repo, "status", "--porcelain=v1", "--ignored",
                              "--untracked-files=all")
        except (gitcmd.GitError, OSError) as error:
            raise CheckError(f"cannot check out {self.revision[:12]} for the candidate check "
                             f"{check.name!r}: {error}") from None
        if head != self.revision or dirt:
            raise CheckError(f"the checks' work tree is not clean at {self.revision[:12]} for "
                             f"the candidate check {check.name!r}")

    def _prepare(self) -> None:
        """Make the checks' repository, or check that it is still one: a
        repository at :attr:`repository` whose only alternate is the gate
        checkout's object store, whose configuration is exactly
        :data:`_CONFIG`, and which has no hooks and no attributes of its
        own. Anything else is made afresh, so nothing written into it
        (a ``core.fsmonitor``, a hook) runs in the queue's process.

        Raises:
            gitcmd.GitError: git failed.
            OSError: the file system did.
        """
        objects = Path(gitcmd.git(self.source, "rev-parse", "--path-format=absolute",
                                  "--git-common-dir")) / "objects"
        git_dir = self.repository / ".git"
        alternates = git_dir / "objects" / "info" / "alternates"
        try:
            ours = (alternates.read_text() == f"{objects}\n"
                    and (git_dir / "config").read_text() == _CONFIG
                    and not git_dir.joinpath("hooks").exists()
                    and not git_dir.joinpath("info", "attributes").exists()
                    and not git_dir.is_symlink())
        except OSError:
            ours = False
        if ours:
            return
        if self.repository.exists() or self.repository.is_symlink():
            shutil.rmtree(self.repository)
        self.repository.parent.mkdir(parents=True, exist_ok=True)
        done = gitcmd.run(self.repository.parent, "init", "--quiet", "--", str(self.repository))
        if done.returncode != 0:
            raise gitcmd.GitError(f"cannot make {self.repository}: {gitcmd.text(done.stderr)}")
        alternates.parent.mkdir(parents=True, exist_ok=True)
        alternates.write_text(f"{objects}\n")
        (git_dir / "config").write_text(_CONFIG)
        shutil.rmtree(git_dir / "hooks", ignore_errors=True)


#: The checks' repository's whole configuration; the user's and the
#: system's still apply, as in any repository of the queue's user.
_CONFIG = ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
           "\tlogallrefupdates = false\n")


def _run_capped(argv: list[str], cwd: Path, timeout: float) -> tuple[int, list[str]]:
    """Run ``argv`` in its own process group; its exit status and the first
    :data:`OUTPUT_BYTES` of its output (standard output and standard error,
    interleaved), as lines (:func:`run_capped`)."""
    status, output, _ = run_capped(argv, cwd, timeout, OUTPUT_BYTES)
    return status, gitcmd.text(output).splitlines()


def run_capped(argv: list[str], cwd: Path, timeout: float, limit: int,
               separate: bool = False) -> tuple[int, bytes, bytes]:
    """Run ``argv`` in its own process group; its exit status, and the
    first ``limit`` bytes of its output. With ``separate``, standard output
    and standard error each (the second value, then the third); otherwise
    both interleaved, as the second value.

    The output is read from a pipe as it comes; the first bytes are kept
    and the rest is discarded, so a check that prints without end (a
    candidate's large blob, say) fills neither the queue's memory nor its
    disk. The group is ended when the command finishes, so nothing it
    started outlives it.

    Raises:
        OSError: the command could not be started.
        subprocess.TimeoutExpired: it ran longer than ``timeout``.
    """
    process = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE if separate else subprocess.STDOUT,
                               env=gitcmd.git_env(cwd), start_new_session=True)
    streams = [process.stdout] + ([process.stderr] if separate else [])
    kept = [bytearray() for _ in streams]

    def drain(stream, into: bytearray) -> None:
        try:
            while chunk := stream.read1(65536):
                if len(into) < limit:
                    into.extend(chunk[:limit - len(into)])
        except (OSError, ValueError):
            pass

    readers = [threading.Thread(target=drain, args=(stream, into), daemon=True,
                                name="candidate-check-output")
               for stream, into in zip(streams, kept)]
    for reader in readers:
        reader.start()
    try:
        status = process.wait(timeout=timeout)
    finally:
        _end_group(process)
        # The group is gone, so the pipes are at their end; a process that
        # left the group could still hold one, and is not waited for.
        for reader, stream in zip(readers, streams):
            reader.join(timeout=5.0)
            if not reader.is_alive():
                stream.close()
    return status, bytes(kept[0]), bytes(kept[1]) if separate else b""


def _end_group(process: subprocess.Popen) -> None:
    """End a command's process group: SIGTERM, a short grace, then
    SIGKILL; never waits long."""
    for sig, grace in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(process.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            process.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            continue
        if sig == signal.SIGTERM:
            # The leader is gone; give the rest of the group the same.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            return


def _cap(lines: list[str]) -> tuple[str, ...]:
    """At most :data:`OUTPUT_LINES` lines, a longer line cut, so a refusal
    always carries some evidence."""
    limit = OUTPUT_BYTES // 4
    return tuple(line if len(line) <= limit else line[:limit] + " [cut]"
                 for line in lines[:OUTPUT_LINES])


__all__ = ["CHECK_TIMEOUT", "CandidateCheck", "CandidateChecks", "CheckError", "CheckFailure",
           "NAME_CHARS", "OutOfTime", "PLACEHOLDERS", "REFUSE_EXIT", "is_check_name",
           "substitute"]
