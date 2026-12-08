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
commit is made. The command's arguments may hold these placeholders:

``{base}``
    The commit the candidate is merged onto: the landing tip, or the merge
    of the batch's previous candidate.
``{snapshot}``
    The candidate's snapshot.
``{tree}``
    The tree of that merge, with derived paths completed (Q2).

It runs in the gate checkout, with the work tree checked out clean at the
plug-in's own revision, the landing tip the plug-in was read from. So a
command given as a path inside the repository is the landing tip's, never
a candidate's: the queue reads the plug-in from the landing tip so that a
candidate cannot weaken its own checks, and the same holds for the
programs those checks run. A check reads the candidate through git (its
objects are in the checkout) and runs none of its code, so it runs in the
queue's process, outside the gate's wrap, under :data:`CHECK_TIMEOUT`.
The work tree is checked out clean at that revision again afterwards: the
next gate refuses a checkout with changes the queue did not make.

Exit status 0 passes the candidate. Exit status 1 refuses it, and its
output (standard output, then standard error) goes into the bounce record.
Anything else, a timeout, a command that cannot start, or a work tree that
cannot be made clean, is the queue's error (:class:`CheckError`): nobody
is judged, and the candidate waits.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd

#: How long one check may run, in seconds. Checks are meant to read a few
#: objects; one that takes minutes is broken, and is the queue's error.
CHECK_TIMEOUT = 300.0

#: A check's name, which is also the reason its bounces give: lower-case
#: words joined by single hyphens, at most :data:`NAME_CHARS` characters.
NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
NAME_CHARS = 40

#: The placeholders a check's arguments may hold.
PLACEHOLDERS = ("base", "snapshot", "tree")

#: A placeholder as written in an argument; ``${HOME}`` and other
#: upper-case braces are left alone, for a command that runs a shell.
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")

#: The cap on a refusal's output kept in memory; the bounce record caps
#: it again to its own limits.
OUTPUT_LINES = 400
OUTPUT_BYTES = 64 * 1024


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
    """A check that refused a candidate (it exited 1).

    Attributes:
        name: The check's name: the bounce's reason.
        output: Its standard output, then its standard error, as lines.
    """

    name: str
    output: tuple[str, ...]


class CheckError(Exception):
    """A check gave no answer: it exited with neither 0 nor 1, ran out of
    time or could not start, or the work tree could not be made clean at
    the plug-in's revision. The queue's error, never the candidate's."""


def placeholders_in(argument: str) -> list[str]:
    """The placeholder names an argument holds, known or not."""
    return _PLACEHOLDER.findall(argument)


def is_check_name(name: str) -> bool:
    """Whether ``name`` has the shape of a check's name."""
    return len(name) <= NAME_CHARS and NAME.fullmatch(name) is not None


class CandidateChecks:
    """A plug-in's candidate checks, run in the gate checkout.

    Results are remembered per ``(base, snapshot, tree)``, so a round that
    builds several batches does not run a check twice on the same merge.
    Make one per round: the plug-in, and so its revision, can change
    between rounds.
    """

    def __init__(self, checkout: Path, revision: str, checks: Sequence[CandidateCheck],
                 timeout: float = CHECK_TIMEOUT) -> None:
        """
        Args:
            checkout: The gate checkout. Its work tree is moved; nothing
                else in it is written.
            revision: The commit the plug-in was read from, as a full id;
                the checks' commands are run from its work tree.
            checks: The plug-in's checks, in the file's order.
            timeout: How long each command may run, in seconds.
        """
        self.checkout = checkout
        self.revision = revision
        self.checks = tuple(checks)
        self.timeout = timeout
        self._results: dict[tuple[str, str, str], CheckFailure | None] = {}

    def __bool__(self) -> bool:
        return bool(self.checks)

    def first_failure(self, base: str, snapshot: str, tree: str) -> CheckFailure | None:
        """Run the checks, in order, on ``snapshot`` merged onto ``base``
        as ``tree``; the first refusal, or ``None`` when all pass.

        Raises:
            CheckError: a check gave no answer. Later checks are not run.
        """
        key = (base, snapshot, tree)
        if key in self._results:
            return self._results[key]
        values = {"base": base, "snapshot": snapshot, "tree": tree}
        result = None
        for check in self.checks:
            result = self._run(check, values)
            if result is not None:
                break
        self._results[key] = result
        return result

    def _run(self, check: CandidateCheck, values: dict[str, str]) -> CheckFailure | None:
        argv = [_PLACEHOLDER.sub(lambda m: values.get(m.group(1), m.group(0)), argument)
                for argument in check.command]
        self._at_revision(check)
        try:
            done = gitcmd.run_command(argv, self.checkout, self.timeout)
        except OSError as error:
            raise CheckError(f"the candidate check {check.name!r} cannot start: {error}") \
                from None
        except gitcmd.CommandTimeout:
            raise CheckError(f"the candidate check {check.name!r} ran longer than "
                             f"{self.timeout:g} s") from None
        finally:
            # Whatever it left in the work tree goes, so the next gate finds
            # a clean checkout.
            self._at_revision(check)
        if done.returncode == 0:
            return None
        if done.returncode == 1:
            text = gitcmd.text(done.stdout + (b"\n" if done.stdout and done.stderr else b"")
                               + done.stderr)
            return CheckFailure(check.name, _cap(text.splitlines()))
        raise CheckError(f"the candidate check {check.name!r} exited with status "
                         f"{done.returncode}")

    def _at_revision(self, check: CandidateCheck) -> None:
        """Check out the plug-in's revision, clean.

        Raises:
            CheckError: the work tree is not exactly that revision after.
        """
        try:
            gitcmd.git(self.checkout, "checkout", "--quiet", "--detach", "--force",
                       self.revision)
            gitcmd.git(self.checkout, "clean", "-ffdq")
            head = gitcmd.git(self.checkout, "rev-parse", "HEAD")
            dirt = gitcmd.git(self.checkout, "status", "--porcelain=v1",
                              "--untracked-files=all")
        except gitcmd.GitError as error:
            raise CheckError(f"cannot check out {self.revision[:12]} for the candidate check "
                             f"{check.name!r}: {error}") from None
        if head != self.revision or dirt:
            raise CheckError(f"the gate checkout is not clean at {self.revision[:12]} for the "
                             f"candidate check {check.name!r}")


def _cap(lines: list[str]) -> tuple[str, ...]:
    """The first lines of a refusal's output, within :data:`OUTPUT_LINES`
    lines and :data:`OUTPUT_BYTES` bytes."""
    kept: list[str] = []
    size = 0
    for line in lines[:OUTPUT_LINES]:
        size += len(line.encode("utf-8", "surrogateescape")) + 1
        if size > OUTPUT_BYTES:
            break
        kept.append(line)
    return tuple(kept)


__all__ = ["CHECK_TIMEOUT", "CandidateCheck", "CandidateChecks", "CheckError", "CheckFailure",
           "NAME_CHARS", "PLACEHOLDERS", "is_check_name", "placeholders_in"]
