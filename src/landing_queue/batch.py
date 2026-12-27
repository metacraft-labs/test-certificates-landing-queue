"""A batch: candidates merged one by one onto the landing tip.

The queue gates a batch once, on its tip. This module builds that tip from
the landing branch's tip ``A`` and the round's candidates, in their arrival
order, as the landing-queue policy's "Merge" step describes:

* **``--no-ff``, one merge commit per candidate,** even when the candidate
  could be fast-forwarded. The first parent is the previous merge (or
  ``A``), so the landing branch's first-parent history is the sequence of
  landings. The second parent is the candidate's snapshot itself, so the
  candidate's commits land unchanged: same ids, authors, dates and
  signatures, and the lock records their pushes published stay valid.
  A snapshot the tip already contains gets no merge commit, as
  ``git merge`` would say "Already up to date": either the landing tip
  contains it (``already_landed``), or an earlier merge of this batch
  carried it (``carried``), so it lands only if that merge does.
* **The message names the branch, the snapshot and the session.**
* **A candidate that does not merge cleanly is left out,** with the
  conflicting paths, and the batch goes on without it. The queue never
  resolves a conflict.
* **A candidate's submodule pins must already be published.** Every
  gitlink a candidate's merge changes, or whose url it changes, must point
  at a commit that a branch or tag of that submodule's remote contains, as
  ``.gitmodules`` in the merged tree names it. A pin that is not, or a url
  the queue will not fetch, is left out (``unpublished-submodule``). A
  remote that cannot be read is no verdict, so that candidate is
  **postponed**: not bounced this round. The caller bounds how many rounds
  a snapshot may be postponed.
* **At most ``batch_max`` candidates are merged.** A candidate left out
  takes no place; those beyond the limit wait for the next batch.

The merges are computed in the object store alone, with
``git merge-tree --write-tree`` (the same "ort" merge ``git merge`` runs)
and ``git commit-tree``. No work tree, index, branch or hook of the
checkout is touched, so building a batch cannot disturb a checkout, and
attributes are read from the tip being merged onto
(``git --attr-source``; the module needs git 2.44 or later), never from whatever the
checkout has checked out. A merge driver named in ``.gitattributes`` runs
only if the gate host's own git configuration defines it.

**A candidate's ``.gitmodules`` is untrusted input.** Its urls are fetched
only over ``https``, ``ssh`` and ``git``, enforced with git's own
``protocol.allow`` settings, and only from an allowed host: the landing
repository's own host, or one the project's plug-in lists
(``submodules.hosts``). Nothing a candidate changes widens that list, so a
candidate cannot point the gate host at an arbitrary address, or present
its ssh keys to a host it chose. A url that url parsers could read
differently (holding ``#``, ``?``, ``\\`` or whitespace) and an
option-shaped url are refused outright. Every fetch has
a timeout, and each candidate a time budget for all of its fetches.

See git-merge-tree(1), gitsubmodules(7), and git-config(1),
``protocol.allow``.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import re
import stat
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import unquote, urlsplit

from landing_queue import gitcmd
from landing_queue.checks import CandidateChecks, CheckError, OutOfTime
from landing_queue.collect import Candidate
from landing_queue.derived import DerivedSettings
from landing_queue.signing import Signer, SigningError
from landing_queue.refnames import is_commit_id

#: How long one git step of a merge (merge-tree, commit-tree) may take, and
#: one fetch of a submodule remote (policy "Never Stuck": 2 min each).
STEP_TIMEOUT = 120.0

#: The total time one candidate's submodule fetches may take, so a
#: candidate naming many slow remotes cannot stall the round.
CANDIDATE_FETCH_BUDGET = 240.0

#: The transports a submodule url may use.
_TRANSPORTS = ("https",)

_GITLINK = "160000"
_OBJECT_ID = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
# An scp-like url: "[user@]host:path", where no "/" comes before the ":".
_SCP = re.compile(r"(?:[^@/:]+@)?(?P<host>[^/:@]+):(?!//)")
# A url with a scheme: "scheme://authority...". The authority ends at the
# first "/", and the host follows the last "@" within it.
_SCHEMED = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*)://(?P<authority>[^/]*)")
# Characters that different url parsers split differently ("#" and "?"
# end curl's authority, "\" is a separator to some), and characters no
# address needs. A url holding any of them is refused, so the host the
# queue checks is the host git connects to.
_AMBIGUOUS = re.compile(r"[#?\\\s\x00-\x1f\x7f]")


class BatchError(Exception):
    """The batch cannot be built: a queue error, never a candidate's fault."""


class QueueSigningError(gitcmd.GitError):
    """The queue could not sign or verify a merge it made (the switch on):
    its own failure, never the candidate's, and never an unsigned merge."""


class CommitCheckError(BatchError):
    """A commit the queue made fails its check (:func:`check_merge_commit`):
    a defect in the queue. The commit is never pushed, and no one is
    bounced for it."""


@dataclass(frozen=True)
class CommitCheck:
    """The check of one merge or completion commit the queue made (the
    landing policy's "no write skips a hook"): no hook can run where it is
    made, so its tree is checked against ``git merge-tree`` of its parents, which are the
    previous merge and the snapshot its owner pushed with hooks.

    Attributes:
        commit: ``M``, the commit checked.
        parent: ``P``, its first parent.
        snapshot: ``S``, its second parent.
        merge_tree: The tree ``git merge-tree --write-tree P S`` gives.
        tree: ``M``'s tree.
        completed: Conflicted derived paths ``M`` holds ``P``'s content
            for (a completion commit).
        regenerated: Derived paths ``M`` holds new content for, which only
            the batch tip may have (the regeneration amended in).
    """

    commit: str
    parent: str
    snapshot: str
    merge_tree: str
    tree: str
    completed: tuple[str, ...] = ()
    regenerated: tuple[str, ...] = ()

    def lines(self) -> list[str]:
        """The check as the landing record keeps it, one fact per string."""
        return ([f"parent {self.parent}", f"snapshot {self.snapshot}",
                 f"merge-tree {self.merge_tree}", f"tree {self.tree}"]
                + [f"completed {path}" for path in self.completed]
                + [f"regenerated {path}" for path in self.regenerated])


@dataclass(frozen=True)
class Merged:
    """A candidate merged into the batch, and the merge commit it got."""

    branch: str
    snapshot: str
    merge: str


@dataclass(frozen=True)
class LeftOut:
    """A candidate left out of the batch, to be bounced.

    Attributes:
        reason: ``conflict``, ``unpublished-submodule``, or the name of the
            candidate check that refused it (Q14).
        paths: The conflicting paths, or the submodule paths at fault.
        detail: A sentence for the bounce.
        tip: The tip it was merged onto: the landing tip, or the merge of
            the batch's previous candidate.
        merge_base: For a conflict, the merge base of ``tip`` and the
            snapshot; ``None`` when they share no history.
        hunks: For a conflict, git's ``CONFLICT`` lines and each conflict
            hunk of the merged files, capped at :data:`HUNK_LINES` lines
            and :data:`HUNK_BYTES` bytes (Q5): the session reads them in
            the bounce record, with no access to the gate host.
        with_candidates: For a conflict or a check's refusal only with
            the batch's earlier candidates (onto the landing tip alone it
            merges cleanly and passes the checks), their branches. What
            landed decides whether it is bounced
            (:meth:`landing.LandingResult.settle`): what it conflicted with
            may never reach the landing branch.
        output: For a check's refusal, the check's output.
    """

    branch: str
    snapshot: str
    reason: str
    paths: tuple[str, ...]
    detail: str
    tip: str = ""
    merge_base: str | None = None
    hunks: tuple[str, ...] = ()
    with_candidates: tuple[str, ...] = ()
    output: tuple[str, ...] = ()


@dataclass(frozen=True)
class Postponed:
    """A candidate that could not be judged this round, and is not bounced.

    The caller must bound how many rounds one snapshot may be postponed,
    and bounce it after that, because a remote that never answers (a
    repository that does not exist, say) looks the same as one that is
    down for a while.

    Attributes:
        kind: ``unreadable`` (a submodule remote could not be read) or
            ``git-failure`` (a git step failed or timed out on this
            candidate), or ``queue-config`` (the candidate adds a relative
            submodule url, and the gate's remote cannot be fetched), or
            ``check-error`` (a candidate check gave no answer: the queue's
            error, alerted at once and never bounced), for the wording of
            an eventual bounce or alert.
    """

    branch: str
    snapshot: str
    detail: str
    kind: str = "unreadable"


@dataclass(frozen=True)
class Carried:
    """A candidate whose snapshot an earlier merge of this batch contains.

    It lands exactly when ``merge`` lands, so the caller treats it with the
    candidate of that merge: landed if the batch lands, and still waiting
    if that merge is dropped.
    """

    branch: str
    snapshot: str
    merge: str


@dataclass(frozen=True)
class Batch:
    """A built batch.

    Attributes:
        base: The landing tip it was built on.
        tip: The last merge commit, or ``base`` when nothing was merged.
        merged: The merged candidates, in order; the first-parent chain
            from ``tip`` back to ``base`` is their merge commits.
        left_out: Candidates to bounce, in order.
        postponed: Candidates to try again in a later round.
        already_landed: Candidates whose snapshot the landing tip already
            contains: nothing to merge, nothing to bounce.
        carried: Candidates whose snapshot an earlier merge of this batch
            contains, with that merge.
        rest: Candidates beyond ``batch_max``, or left when the deadline
            passed, untouched.
    """

    base: str
    tip: str
    merged: tuple[Merged, ...]
    left_out: tuple[LeftOut, ...]
    postponed: tuple[Postponed, ...]
    already_landed: tuple[Candidate, ...]
    carried: tuple[Carried, ...]
    rest: tuple[Candidate, ...]


def build_batch(
    checkout: Path,
    base: str,
    candidates: Iterable[Candidate],
    sessions: Mapping[str, str],
    landing_branch: str,
    batch_max: int,
    cache_dir: Path,
    remote: str = "origin",
    submodule_hosts: Iterable[str] = (),
    allow_file_urls: bool = False,
    gate_identity: tuple[int, tuple[int, ...]] | None = None,
    deadline: float | None = None,
    derived: DerivedSettings | None = None,
    checks: CandidateChecks | None = None,
    signer: Signer | None = None,
) -> Batch:
    """Merge ``candidates`` onto ``base``, in order.

    Args:
        checkout: The gate checkout. It must hold ``base`` and every
            snapshot (``collect`` fetches them); only its object store is
            written.
        base: The landing tip ``A``, as a full commit id.
        candidates: The round's candidates, oldest arrival first.
        sessions: The registered session of each branch, for the merge
            message.
        landing_branch: The landing branch's short name, for the message.
        batch_max: The most candidates to merge; at least 1.
        cache_dir: Where bare caches of submodule remotes are kept between
            batches, so a publication check fetches only what is new.
        remote: The checkout's remote for the landing repository. A
            relative submodule url is resolved against its url, and its
            host is an allowed submodule host.
        submodule_hosts: Further hosts submodule urls may name (the
            plug-in's ``submodules.hosts``).
        allow_file_urls: Let submodule urls use the file transport and
            local paths. Only for tests: a candidate's ``.gitmodules`` is
            untrusted.
        deadline: A :func:`time.monotonic` time after which no further
            candidate is started; those left go to ``rest``. It bounds the
            merge phase of a round as a whole, since each candidate's
            submodule fetches have only their own budget. No candidate check
            starts after it either (one already running gets its whole
            timeout), and a candidate whose checks it cut short goes to
            ``rest``; but it never cuts the checks of the build's first
            candidate to be judged, so each build judges one.
        derived: The plug-in's derived paths: a candidate whose conflicts
            are all in them is merged, with the tip's content for them
            (:mod:`landing_queue.derived`).
        checks: The plug-in's candidate checks (Q14), run on each
            candidate that merges cleanly, before its merge commit is made.
            A refusal leaves it out with the check's name as the reason,
            or, when it passes onto the landing tip alone, marks it as
            refused only with the batch's earlier candidates. A check that
            gives no answer postpones it (``check-error``). They run in a
            repository of their own (:mod:`landing_queue.checks`).

    Raises:
        BatchError: ``batch_max`` is not positive, ``base`` or a snapshot is
            not a commit the checkout holds, or the checkout has no
            ``remote``. Nothing a candidate contains raises: a candidate is
            merged, left out, postponed, found landed or carried, or left
            for later.
    """
    if batch_max < 1:
        raise BatchError(f"batch_max must be at least 1, not {batch_max}")
    _require_commit(checkout, base, "the landing tip")
    publication = _Publication(checkout, remote, base, cache_dir, submodule_hosts, allow_file_urls,
                               gate_identity)
    # A misconfigured gate remote is reported up front when the landing tip
    # already relies on it; a candidate adding the first relative url
    # still meets the same check while it is judged.
    publication.require_usable_remote_for(f"{base}^{{tree}}")
    tip = base
    merged: list[Merged] = []
    left_out: list[LeftOut] = []
    postponed: list[Postponed] = []
    already_landed: list[Candidate] = []
    carried: list[Carried] = []
    rest: list[Candidate] = []
    for candidate in candidates:
        out_of_time = deadline is not None and time.monotonic() >= deadline
        if len(merged) == batch_max or out_of_time:
            rest.append(candidate)
            continue
        _require_commit(checkout, candidate.snapshot, f"the snapshot of {candidate.branch}")
        # The deadline never cuts the checks of a build's first candidate
        # to be judged: a candidate whose checks together outlast the
        # merge phase would otherwise be cut, and everyone after it left,
        # every round, and nothing would ever land (an external review).
        # Each round therefore judges at least one candidate.
        judged = merged or left_out or postponed or already_landed or carried
        check_deadline = deadline if judged else None
        try:
            outcome = _merge_one(checkout, tip, candidate, sessions, landing_branch, publication,
                                 derived, checks, check_deadline, signer)
            if outcome is None:
                outcome = _classify_contained(checkout, base, merged, candidate)
            elif isinstance(outcome, LeftOut) \
                    and outcome.reason not in ("unpublished-submodule", "submodule-url") \
                    and tip != base:
                outcome = _conflict_with(checkout, base, outcome, merged, derived, checks,
                                         check_deadline)
        except OutOfTime:
            # Its checks could not answer within the merge phase: left for
            # a later round, as a candidate the deadline never reached.
            rest.append(candidate)
            continue
        except QueueSigningError as error:
            # The queue cannot sign its own merge: its configuration's
            # failure, which alerts, not a git failure of the candidate's.
            outcome = Postponed(candidate.branch, candidate.snapshot, str(error), "queue-config")
        except gitcmd.GitError as error:
            # A timeout or a git failure is no verdict on the candidate.
            outcome = Postponed(candidate.branch, candidate.snapshot, str(error), "git-failure")
        except CheckError as error:
            # Neither is a check that gives no answer: the queue's error.
            outcome = Postponed(candidate.branch, candidate.snapshot, str(error), "check-error")
        if isinstance(outcome, Merged):
            merged.append(outcome)
            tip = outcome.merge
        elif isinstance(outcome, LeftOut):
            left_out.append(outcome)
        elif isinstance(outcome, Postponed):
            postponed.append(outcome)
        elif isinstance(outcome, Carried):
            carried.append(outcome)
        else:
            already_landed.append(candidate)
    return Batch(
        base, tip, tuple(merged), tuple(left_out), tuple(postponed), tuple(already_landed),
        tuple(carried), tuple(rest),
    )


def _conflict_with(
    checkout: Path, base: str, conflict: LeftOut, merged: Sequence[Merged],
    derived: DerivedSettings | None = None, checks: CandidateChecks | None = None,
    deadline: float | None = None,
) -> LeftOut:
    """Whom a candidate that conflicted with the batch's earlier merges, or
    that a check refused on them, conflicts with.

    When it is left out onto the landing tip alone too, that is what its
    author must resolve, reported against the landing tip. When it merges
    cleanly onto the landing tip and passes the checks there, it conflicts
    only with candidates that have not landed: it is marked with them, and
    the round's end judges it against what landed
    (:meth:`landing.LandingResult.settle`).

    Raises:
        gitcmd.GitError: a git step failed or timed out.
        CheckError: a check gave no answer.
        OutOfTime: the checks ran past ``deadline``.
    """
    against_tip = judge_against(checkout, base, conflict.branch, conflict.snapshot, derived,
                                checks, deadline)
    if against_tip is not None:
        return against_tip
    return replace(conflict, with_candidates=tuple(m.branch for m in merged))


def judge_against(checkout: Path, tip: str, branch: str, snapshot: str,
                  derived: DerivedSettings | None = None,
                  checks: CandidateChecks | None = None,
                  deadline: float | None = None) -> LeftOut | None:
    """Why ``snapshot`` merged onto ``tip`` alone is left out: its conflict
    (:func:`conflict_against`), else the first check that refuses the
    merge; ``None`` when it merges cleanly and passes them all.

    Raises:
        gitcmd.GitError: a git step failed or timed out.
        CheckError: a check gave no answer.
        OutOfTime: the checks ran past ``deadline`` (a
            :func:`time.monotonic` time).
    """
    conflict = conflict_against(checkout, tip, branch, snapshot, derived)
    if conflict is not None or not checks or _is_ancestor(checkout, snapshot, tip):
        return conflict
    merged = _merge_tree(checkout, tip, snapshot)
    completed = _derived_merge(checkout, tip, snapshot, merged, derived)
    tree = (completed or merged).tree
    return _refused(checkout, tip, branch, snapshot, tree, checks, deadline)


def _refused(checkout: Path, tip: str, branch: str, snapshot: str, tree: str,
             checks: CandidateChecks, deadline: float | None = None) -> LeftOut | None:
    """The left-out candidate for the first check that refuses ``snapshot``
    merged onto ``tip`` as ``tree``, or ``None``.

    Raises:
        gitcmd.GitError: a git step failed or timed out.
        CheckError: a check gave no answer.
        OutOfTime: the checks ran past ``deadline``.
    """
    failure = checks.first_failure(tip, snapshot, tree, deadline)
    if failure is None:
        return None
    first = next((line.strip() for line in failure.output if line.strip()), "")
    return LeftOut(
        branch, snapshot, failure.name, (),
        f"the candidate check {failure.name!r} refused {branch} at {snapshot[:12]} merged "
        f"onto {tip[:12]}" + (f": {first}" if first else ""),
        tip=tip, merge_base=_merge_base(checkout, tip, snapshot), output=failure.output,
    )


def conflict_against(checkout: Path, tip: str, branch: str, snapshot: str,
                     derived: DerivedSettings | None = None) -> LeftOut | None:
    """The conflict of ``snapshot`` merged onto ``tip``, as a left-out
    candidate with its paths, merge base and hunks, or ``None`` when it
    merges cleanly, or conflicts only in ``derived`` paths.

    Raises:
        gitcmd.GitError: a git step failed or timed out.
    """
    merged = _merge_tree(checkout, tip, snapshot)
    if not merged.conflicts or _derived_merge(checkout, tip, snapshot, merged,
                                              derived) is not None:
        return None
    return LeftOut(
        branch, snapshot, "conflict", merged.conflicts,
        f"{branch} at {snapshot[:12]} does not merge cleanly onto {tip[:12]}: "
        f"{', '.join(merged.conflicts)}",
        tip=tip, merge_base=_merge_base(checkout, tip, snapshot),
        hunks=_conflict_report(checkout, merged),
    )


def _classify_contained(
    checkout: Path, base: str, merged: list[Merged], candidate: Candidate
) -> Carried | None:
    """For a snapshot the tip contains: ``None`` if the landing tip already
    did, else the first merge of this batch whose history holds it.

    Raises:
        gitcmd.GitError: a git step failed or timed out.
    """
    if _is_ancestor(checkout, candidate.snapshot, base):
        return None
    for merge in merged:
        if _is_ancestor(checkout, candidate.snapshot, merge.merge):
            return Carried(candidate.branch, candidate.snapshot, merge.merge)
    raise gitcmd.GitError(f"{candidate.snapshot[:12]} is in the tip but in no merge of the batch")


def _merge_one(
    checkout: Path,
    tip: str,
    candidate: Candidate,
    sessions: Mapping[str, str],
    landing_branch: str,
    publication: _Publication,
    derived: DerivedSettings | None = None,
    checks: CandidateChecks | None = None,
    deadline: float | None = None,
    signer: Signer | None = None,
) -> Merged | LeftOut | Postponed | None:
    """Merge one candidate onto ``tip``; ``None`` when ``tip`` contains it.

    Raises:
        gitcmd.GitError: a git step failed or timed out.
        CheckError: a candidate check gave no answer.
        OutOfTime: the candidate checks ran past ``deadline``.
    """
    branch, snapshot = candidate.branch, candidate.snapshot
    if _is_ancestor(checkout, snapshot, tip):
        return None
    base = _merge_base(checkout, tip, snapshot)
    if base is None:
        return LeftOut(
            branch, snapshot, "conflict", (),
            f"{branch} at {snapshot[:12]} shares no history with {tip[:12]}", tip=tip,
        )
    merged = _merge_tree(checkout, tip, snapshot)
    completed = _derived_merge(checkout, tip, snapshot, merged, derived)
    if completed is not None:
        merged = completed
    if merged.conflicts:
        return LeftOut(
            branch, snapshot, "conflict", merged.conflicts,
            f"{branch} at {snapshot[:12]} does not merge cleanly onto {tip[:12]}: "
            f"{', '.join(merged.conflicts)}",
            tip=tip, merge_base=base, hunks=_conflict_report(checkout, merged),
        )
    tree = merged.tree
    verdict = publication.check(tip, tree)
    if verdict is not None:
        kind, paths, detail = verdict
        if kind == "unpublished":
            return LeftOut(branch, snapshot, "unpublished-submodule", paths, detail, tip=tip,
                           merge_base=base)
        if kind == "submodule-url":
            return LeftOut(branch, snapshot, "submodule-url", paths, detail, tip=tip,
                           merge_base=base)
        return Postponed(branch, snapshot, detail, kind)
    if checks:
        refused = _refused(checkout, tip, branch, snapshot, tree, checks, deadline)
        if refused is not None:
            return refused
    return Merged(branch, snapshot,
                  merge_commit(checkout, tip, snapshot, tree, branch, landing_branch,
                               sessions.get(branch), derived, signer))


def merge_commit(checkout: Path, tip: str, snapshot: str, tree: str, branch: str,
                 landing_branch: str, session: str | None,
                 derived: DerivedSettings | None = None, signer: Signer | None = None) -> str:
    """Make the merge commit of ``snapshot`` onto ``tip`` with ``tree``, in
    the object store, and check it (:func:`check_merge_commit`); its id.

    ``commit-tree`` runs no hook, and there is no work tree for one to
    check; nothing is skipped (no ``--no-verify``). So every merge commit
    is checked as soon as it is made, before anything can push it.

    Raises:
        gitcmd.GitError: git failed.
        CommitCheckError: the commit fails its check.
    """
    message = (
        f"Merge branch '{branch}' into {landing_branch}\n\n"
        f"Snapshot: {snapshot}\n"
        f"Session: {session or 'unknown'}\n"
    )
    if signer is not None:
        # The switch on: signed with the queue's key and verified against
        # the pinned key at once; a failure is a queue error, never an
        # unsigned merge.
        try:
            merge = signer.commit_tree(checkout, tree, ["-p", tip, "-p", snapshot, "-m", message],
                                       extra_env=gitcmd.queue_commit_env(checkout))
            signer.verify(checkout, merge)
        except SigningError as error:
            raise QueueSigningError(f"the merge commit could not be signed with the queue's "
                                    f"key: {error}") from error
    else:
        done = gitcmd.run(
            checkout, "commit-tree", "--no-gpg-sign", "-p", tip, "-p", snapshot, "-m", message,
            "--end-of-options", tree,
            timeout=STEP_TIMEOUT, extra_env=gitcmd.queue_commit_env(checkout),
        )
        merge = gitcmd.text(done.stdout)
        if done.returncode != 0 or not _OBJECT_ID.fullmatch(merge):
            raise gitcmd.GitError(f"git commit-tree failed: {gitcmd.text(done.stderr)}")
    check = check_merge_commit(checkout, merge, derived)
    if (check.parent, check.snapshot) != (tip, snapshot):
        raise CommitCheckError(f"{merge[:12]}'s parents are not {tip[:12]} and {snapshot[:12]}")
    return merge


def check_merge_commit(checkout: Path, merge: str, derived: DerivedSettings | None,
                       tip: bool = False) -> CommitCheck:
    """Check a merge or completion commit the queue made (the landing
    policy's "no write skips a hook").

    ``M`` must have two parents, ``P`` and ``S``, and its tree must be
    ``git merge-tree --write-tree P S``'s, except in paths that merge
    conflicted, that the plug-in declares derived, and that hold ``P``'s
    content (or are absent, as in ``P``): a completion commit. With
    ``tip``, ``M`` is the batch tip, and a derived path may also hold new
    content: the regeneration amended into it (the gate checks that
    commit against the tip it amended, :func:`check_regeneration`).

    Raises:
        CommitCheckError: the commit fails the check.
        gitcmd.GitError: git failed.
    """
    parents = gitcmd.git(checkout, "rev-parse", f"{merge}^@").split()
    if len(parents) != 2:
        raise CommitCheckError(f"{merge[:12]} has {len(parents)} parents, not a merge's two")
    parent, snapshot = parents
    merged = _merge_tree(checkout, parent, snapshot)
    tree = gitcmd.git(checkout, "rev-parse", f"{merge}^{{tree}}")
    completed: list[str] = []
    regenerated: list[str] = []
    for path in _tree_changes(checkout, merged.tree, tree):
        if derived is None or not derived.covers(path):
            raise CommitCheckError(
                f"{merge[:12]}'s tree differs from git merge-tree {parent[:12]} "
                f"{snapshot[:12]} in {path}, which is not a derived path")
        if path in merged.names and _entry_at(checkout, merge, path) == _entry_at(
                checkout, parent, path):
            completed.append(path)
        elif tip:
            regenerated.append(path)
        else:
            raise CommitCheckError(
                f"{merge[:12]} holds {path} other than as git merge-tree {parent[:12]} "
                f"{snapshot[:12]} merged it or as {parent[:12]} has it")
    return CommitCheck(merge, parent, snapshot, merged.tree, tree, tuple(completed),
                       tuple(regenerated))


def check_regeneration(checkout: Path, tip: str, amended: str,
                       derived: DerivedSettings) -> tuple[str, ...]:
    """Check the commit that amends regenerated derived paths into the
    batch tip (the landing policy's "no write skips a hook"); return the paths it changed.

    ``amended`` must have ``tip``'s parents and message, and its tree may
    differ from ``tip``'s only in derived paths.

    Raises:
        CommitCheckError: it does not.
        gitcmd.GitError: git failed.
    """
    if gitcmd.git(checkout, "rev-parse", f"{amended}^@").split() != \
            gitcmd.git(checkout, "rev-parse", f"{tip}^@").split():
        raise CommitCheckError(f"the regeneration {amended[:12]} does not keep {tip[:12]}'s "
                               "parents")
    message = gitcmd.run(checkout, "cat-file", "commit", amended, timeout=STEP_TIMEOUT)
    original = gitcmd.run(checkout, "cat-file", "commit", tip, timeout=STEP_TIMEOUT)
    if message.returncode or original.returncode or \
            message.stdout.partition(b"\n\n")[2] != original.stdout.partition(b"\n\n")[2]:
        raise CommitCheckError(f"the regeneration {amended[:12]} does not keep {tip[:12]}'s "
                               "message")
    changed = _tree_changes(checkout, f"{tip}^{{tree}}", f"{amended}^{{tree}}")
    stray = [path for path in changed if not derived.covers(path)]
    if stray:
        raise CommitCheckError(f"the regeneration {amended[:12]} changed paths that are not "
                               f"derived: {', '.join(stray[:10])}")
    return tuple(changed)


def _tree_changes(checkout: Path, one: str, other: str) -> list[str]:
    """The paths whose entries differ between two trees, renames not
    followed (a rename is a deletion and an addition)."""
    done = gitcmd.run(checkout, "diff-tree", "-r", "-z", "--no-renames", "--name-only",
                      "--end-of-options", one, other, timeout=STEP_TIMEOUT)
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot compare {one[:12]} with {other[:12]}: "
                              f"{gitcmd.text(done.stderr)}")
    return [os.fsdecode(name) for name in done.stdout.split(b"\0") if name]


def _require_commit(checkout: Path, commit: str, what: str) -> None:
    try:
        ok = is_commit_id(commit) and gitcmd.run(
            checkout, "cat-file", "-e", f"{commit}^{{commit}}", timeout=STEP_TIMEOUT
        ).returncode == 0
    except gitcmd.GitError as error:
        raise BatchError(f"cannot read {what}: {error}") from error
    if not ok:
        raise BatchError(f"{what}, {commit!r}, is not a commit in {checkout}")


def _is_ancestor(checkout: Path, ancestor: str, descendant: str) -> bool:
    done = gitcmd.run(
        checkout, "merge-base", "--is-ancestor", ancestor, descendant, timeout=STEP_TIMEOUT
    )
    if done.returncode not in (0, 1):
        raise gitcmd.GitError(f"git merge-base --is-ancestor failed: {gitcmd.text(done.stderr)}")
    return done.returncode == 0


def _merge_base(checkout: Path, one: str, other: str) -> str | None:
    """The best common ancestor of two commits (one of them, when there
    are several), or ``None`` when they share no history."""
    # merge-base exits 1, with no output, when the two share no commit.
    done = gitcmd.run(checkout, "merge-base", one, other, timeout=STEP_TIMEOUT)
    if done.returncode not in (0, 1):
        raise gitcmd.GitError(f"git merge-base failed: {gitcmd.text(done.stderr)}")
    base = gitcmd.text(done.stdout)
    if done.returncode == 1 or not base:
        return None
    if not _OBJECT_ID.fullmatch(base):
        raise gitcmd.GitError(f"git merge-base printed {base!r}")
    return base


def _display(raw: bytes) -> str:
    """A path from git's output, as text that always encodes again."""
    return raw.decode("utf-8", errors="backslashreplace")


@dataclass(frozen=True)
class _MergeTree:
    """What ``git merge-tree --write-tree`` said about one merge.

    Attributes:
        tree: The merged tree; for a conflicted merge, the tree with
            conflict markers in the files git could merge line by line.
        conflicts: The conflicted paths, for display; empty for a clean
            merge.
        names: The same paths as the file system names them
            (:func:`os.fsdecode`), so a name that is not UTF-8 is still
            found in the tree.
        messages: git's ``CONFLICT`` messages, one line each.
    """

    tree: str
    conflicts: tuple[str, ...] = ()
    messages: tuple[str, ...] = ()
    names: tuple[str, ...] = ()


def _merge_tree(checkout: Path, ours: str, theirs: str) -> _MergeTree:
    """Merge ``theirs`` onto ``ours`` in the object store.

    ``git merge-tree --write-tree`` exits 0 for a clean merge and 1 for a
    conflicted one. With ``-z --name-only`` its output is NUL-separated:
    the tree id; each conflicted path; an empty field; then each message
    as ``<count>``, that many paths, a stable type, and the text. See
    git-merge-tree(1), "OUTPUT". Only the types git prints for conflicts
    (``CONFLICT (...)``) are kept: they are stable, untranslated tags.

    Raises:
        gitcmd.GitError: merge-tree failed, timed out, or printed no tree.
    """
    done = gitcmd.run(
        checkout, f"--attr-source={ours}", "merge-tree", "--write-tree", "-z", "--name-only",
        "--end-of-options", ours, theirs,
        timeout=STEP_TIMEOUT,
    )
    fields = done.stdout.split(b"\0")
    if done.returncode not in (0, 1) or not _OBJECT_ID.fullmatch(fields[0].decode("ascii", "replace")):
        raise gitcmd.GitError(
            f"git merge-tree {ours[:12]} {theirs[:12]} failed: {gitcmd.text(done.stderr)}"
        )
    tree = fields[0].decode("ascii")
    if done.returncode == 0:
        return _MergeTree(tree)
    # A path is never empty, so the first empty field ends the paths.
    rest = fields[1:]
    end = rest.index(b"") if b"" in rest else len(rest)
    raw = tuple(dict.fromkeys(rest[:end]))
    paths = tuple(_display(field) for field in raw)
    messages = []
    index = end + 1
    while index < len(rest) and rest[index].isdigit():
        kind_at = index + 1 + int(rest[index])
        if kind_at + 1 >= len(rest):
            break  # cut short: keep what was read
        kind, text = _display(rest[kind_at]), _display(rest[kind_at + 1])
        if kind.startswith("CONFLICT"):
            messages.append(" ".join(text.split()))
        index = kind_at + 2
    if not paths:
        return _MergeTree(tree, ("(no path named)",), tuple(dict.fromkeys(messages)))
    return _MergeTree(tree, paths, tuple(dict.fromkeys(messages)),
                      tuple(os.fsdecode(name) for name in raw))


def _derived_merge(checkout: Path, tip: str, snapshot: str, merged: _MergeTree,
                   derived: DerivedSettings | None) -> _MergeTree | None:
    """The merge completed with the tip's content for its conflicted
    derived paths, or ``None`` when some conflict is not in them.

    The merge is git's own, renames included, so a candidate that renamed a
    file elsewhere merges as git merges it. One case is refused: a
    conflicted derived path that a rename brought there from a path that
    is not derived (``x.nim`` moved to ``gen/y.nim`` on one side, edited on
    the other). Completing that conflict would replace the edited file
    with the tip's derived content and drop the edit. The merge itself says
    which conflicts came from a rename: one whose common-ancestor (stage 1)
    entry is not the merge base's own entry at that path. Asking it, rather
    than a separate rename detection with its own limits, sees exactly the
    renames the merge saw.

    Raises:
        gitcmd.GitError: a git step failed.
    """
    if derived is None or not merged.conflicts or not derived.covers_all(merged.conflicts):
        return None
    base = _merge_base(checkout, tip, snapshot)
    if base is None:
        return None
    for path, oid in _ancestor_entries(checkout, tip, snapshot).items():
        if _blob_at(checkout, base, path) != oid:
            return None  # the ancestor's content was elsewhere: a rename
    tree = _complete_derived(checkout, tip, merged)
    return None if tree is None else _MergeTree(tree)


def _ancestor_entries(checkout: Path, ours: str, theirs: str) -> dict[str, str]:
    """The common-ancestor (stage 1) entry of each conflicted path of the
    merge, as git-merge-tree(1) lists it without ``--name-only``: ``<mode>
    <object> <stage> TAB <path>``, NUL-terminated, after the tree id and
    before an empty field.

    Raises:
        gitcmd.GitError: merge-tree failed.
    """
    done = gitcmd.run(
        checkout, f"--attr-source={ours}", "merge-tree", "--write-tree", "-z", "--no-messages",
        "--end-of-options", ours, theirs, timeout=STEP_TIMEOUT,
    )
    if done.returncode not in (0, 1):
        raise gitcmd.GitError(f"git merge-tree failed: {gitcmd.text(done.stderr)}")
    entries: dict[str, str] = {}
    for record in done.stdout.split(b"\0")[1:]:
        if not record:
            break
        info, _, name = record.partition(b"\t")
        fields = info.split()
        if len(fields) == 3 and fields[2] == b"1":
            entries[os.fsdecode(name)] = fields[1].decode("ascii")
    return entries


def _blob_at(checkout: Path, commit: str, path: str) -> str | None:
    """The object at ``path`` in ``commit``'s tree, or ``None``."""
    done = gitcmd.run(checkout, "ls-tree", "-z", "--full-tree", commit, "--", path,
                      timeout=STEP_TIMEOUT)
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot read {path} at {commit[:12]}")
    for record in done.stdout.split(b"\0"):
        info, _, name = record.partition(b"\t")
        if record and os.fsdecode(name) == path:
            return info.split()[2].decode("ascii")
    return None


def _entry_at(checkout: Path, commit: str, path: str) -> tuple[str, str] | None:
    """The mode and object at ``path`` in ``commit``'s tree, or ``None``."""
    done = gitcmd.run(checkout, "ls-tree", "-z", "--full-tree", commit, "--", path,
                      timeout=STEP_TIMEOUT)
    if done.returncode != 0:
        raise gitcmd.GitError(f"cannot read {path} at {commit[:12]}")
    for record in done.stdout.split(b"\0"):
        info, _, name = record.partition(b"\t")
        if record and os.fsdecode(name) == path:
            mode, _, oid = info.decode("ascii").split()
            return mode, oid
    return None


def _complete_derived(checkout: Path, tip: str, merged: _MergeTree) -> str | None:
    """The merged tree with each conflicted (derived) path set to ``tip``'s
    content, or removed where ``tip`` has none: stale but coherent, until
    the batch tip is regenerated. ``None`` when ``tip`` has something other
    than a file there. Built in a private index; no work tree, no hook.

    Raises:
        gitcmd.GitError: a git step failed.
    """
    with tempfile.TemporaryDirectory(prefix="landing-queue-derived-") as directory:
        env = {"GIT_INDEX_FILE": str(Path(directory) / "index")}
        gitcmd.git(checkout, "read-tree", merged.tree, extra_env=env)
        for name in merged.names:
            listing = gitcmd.run(checkout, "ls-tree", "-z", "--full-tree", tip, "--", name,
                                 timeout=STEP_TIMEOUT)
            if listing.returncode != 0:
                raise gitcmd.GitError(f"cannot read {name} at {tip[:12]}")
            entry = next((record for record in listing.stdout.split(b"\0")
                          if record and os.fsdecode(record.split(b"\t", 1)[1]) == name), None)
            if entry is None:
                done = gitcmd.run(checkout, "update-index", "--force-remove", "--", name,
                                  extra_env=env, timeout=STEP_TIMEOUT)
            else:
                mode, kind, blob = entry.split(b"\t", 1)[0].decode("ascii").split()
                if kind != "blob":
                    return None  # a directory or a gitlink at a derived path: a conflict
                done = gitcmd.run(checkout, "update-index", "--add", "--cacheinfo",
                                  f"{mode},{blob},{name}", extra_env=env, timeout=STEP_TIMEOUT)
            if done.returncode != 0:
                raise gitcmd.GitError(f"cannot complete {name}: {gitcmd.text(done.stderr)}")
        return gitcmd.git(checkout, "write-tree", extra_env=env)


#: The cap on a conflict report (Q5), in lines and in bytes (UTF-8).
HUNK_LINES = 200
HUNK_BYTES = 16 * 1024

#: A conflicted file larger than this is named, not read for hunks.
_HUNK_FILE_LIMIT = 1024 * 1024

# Conflict markers: seven or more of the character (gitattributes(5),
# conflict-marker-size), then a space and a label, or the end of line.
_MARKER_START = re.compile(r"<{7,}(?: |$)")
_MARKER_END = re.compile(r">{7,}(?: |$)")


def _conflict_report(checkout: Path, merged: _MergeTree) -> tuple[str, ...]:
    """git's conflict messages, then each conflict hunk in the merged tree.

    A file git could merge line by line holds its conflicts between
    markers in the conflicted tree; each such region becomes a hunk, under
    a heading with the file and line. A binary file, a modify/delete or a
    rename conflict has no markers, and its message says what happened.
    The report is capped (:data:`HUNK_LINES`, :data:`HUNK_BYTES`), with a
    last line saying how much was left out.
    """
    lines: list[str] = list(merged.messages)
    size = sum(len(line.encode("utf-8")) + 1 for line in lines)
    for index, (path, name) in enumerate(zip(merged.conflicts, merged.names)):
        if len(lines) > HUNK_LINES or size > HUNK_BYTES:
            # Past the cap already: the files left are named in the
            # messages and the paths, and reading them would show nothing.
            lines.append(f"--- {len(merged.conflicts) - index} more conflicted files not read")
            break
        hunks = _file_hunks(checkout, merged.tree, path, name)
        lines += hunks
        size += sum(len(line.encode("utf-8")) + 1 for line in hunks)
    return cap_lines(lines, HUNK_LINES, HUNK_BYTES)


def _file_hunks(checkout: Path, tree: str, path: str, name: str) -> list[str]:
    """The conflict hunks of one file of the conflicted ``tree``: ``name``
    to find it, ``path`` (its display form) for the headings."""
    spec = f"{tree}:{name}"
    path = path.replace("\n", "\\n").replace("\r", "\\r")
    try:
        kind = gitcmd.run(checkout, "cat-file", "-t", spec,
                          timeout=STEP_TIMEOUT)
        if kind.returncode != 0 or gitcmd.text(kind.stdout) != "blob":
            return []
        size = gitcmd.run(checkout, "cat-file", "-s", spec,
                          timeout=STEP_TIMEOUT)
        if size.returncode != 0:
            return []
        if int(gitcmd.text(size.stdout) or "0") > _HUNK_FILE_LIMIT:
            return [f"--- {path}: too large to show its hunks"]
        blob = gitcmd.run(checkout, "cat-file", "blob", spec,
                          timeout=STEP_TIMEOUT)
    except (gitcmd.GitError, ValueError):
        return []
    if blob.returncode != 0 or b"\0" in blob.stdout:
        return []
    out: list[str] = []
    hunk: list[str] | None = None
    for number, line in enumerate(blob.stdout.decode("utf-8", errors="backslashreplace")
                                  .splitlines(), start=1):
        if hunk is None and _MARKER_START.match(line):
            hunk = [f"--- {path}, line {number}", line]
        elif hunk is not None:
            hunk.append(line)
            if _MARKER_END.match(line):
                out += hunk
                hunk = None
    if hunk is not None:
        out += hunk  # an unterminated region: show what there is
    return out


def cap_lines(lines: Sequence[str], max_lines: int, max_bytes: int) -> tuple[str, ...]:
    """``lines``, or when they exceed ``max_lines`` lines or ``max_bytes``
    bytes (UTF-8, a newline after each), as many as fit with one last
    line saying how many were left out.

    The result always fits both limits, so capping it again changes
    nothing. A single line longer than the byte budget is cut to it, so
    even a minified file's first line cannot take a record over its cap.
    """
    sizes = [len(line.encode("utf-8")) + 1 for line in lines]
    if len(lines) <= max_lines and sum(sizes) <= max_bytes:
        return tuple(lines)
    # Room for the closing line.
    max_lines, max_bytes = max_lines - 1, max_bytes - _CAP_NOTE_BYTES
    kept: list[str] = []
    used = 0
    for line, size in zip(lines, sizes):
        if len(kept) >= max_lines:
            break
        if used + size > max_bytes:
            if not kept and max_bytes > 1:
                kept.append(line.encode("utf-8")[: max_bytes - 1].decode("utf-8", "ignore"))
            break
        kept.append(line)
        used += size
    left = len(lines) - len(kept)
    kept.append(f"... {left} more line{'s' if left != 1 else ''} not shown")
    return tuple(kept)


# The most the closing line of a capped text takes, newline included.
_CAP_NOTE_BYTES = 48


def _redact(url: str) -> str:
    """``url`` with any user information replaced by ``***``."""
    scheme, sep, rest = url.partition("://")
    if sep and "@" in rest.split("/", 1)[0]:
        host_part, slash, tail = rest.partition("/")
        return f"{scheme}://***@{host_part.rsplit('@', 1)[1]}{slash}{tail}"
    return url


def writable_by(info: os.stat_result, uid: int, gids: tuple[int, ...]) -> bool:
    """Whether a file with ``info`` is writable by ``uid`` in ``gids``."""
    if uid == 0:
        return True
    if info.st_uid == uid:
        return bool(info.st_mode & stat.S_IWUSR)
    if info.st_gid in gids:
        return bool(info.st_mode & stat.S_IWGRP)
    return bool(info.st_mode & stat.S_IWOTH)


def submodule_url_problem(url: str, allow_file: bool,
                          gate_identity: tuple[int, tuple[int, ...]]) -> str | None:
    """Why ``url`` (already resolved) breaks the submodule-url rule, or ``None``.

    ``https://`` without user information passes. ``file://`` passes only
    when allowed and when the gate user can write neither the path nor any
    directory above it, judged on the path with every link resolved; a
    sticky directory the gate user can write is safe for an entry the gate
    user does not own, since it cannot be renamed or removed there.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower() if "://" in url else ""
    if scheme == "https":
        if parts.username is not None or "@" in parts.netloc:
            return "carries user information"
        return None
    if scheme != "file" or not allow_file:
        return "is not an https:// url" + (" or a file:// url" if allow_file else "")
    if parts.netloc not in ("", "localhost"):
        return "names a host"
    return gate_writable_problem(Path(os.path.realpath(unquote(parts.path))), gate_identity)


def gate_writable_problem(path: Path, gate_identity: tuple[int, tuple[int, ...]],
                          follow_links: bool = True) -> str | None:
    """Why the gate user could change what is at ``path`` (J18-P4), or ``None``.

    Neither the path nor any directory above it may be writable by the gate
    user (``(uid, group ids)``). A sticky directory it can write is safe
    for an entry it does not own, which it cannot rename or remove there.
    A missing path is judged by the directories above it, which must stop
    the gate user from creating it. With ``follow_links`` false, a symbolic
    link anywhere on the path refuses; otherwise ``path`` should already be
    resolved.
    """
    uid, gids = gate_identity
    path = Path(os.path.abspath(path))
    child_owner = None
    for current in (path, *path.parents):
        try:
            info = os.lstat(current) if not follow_links else os.stat(current)
        except FileNotFoundError:
            child_owner = None
            continue
        except OSError as error:
            return f"cannot be checked: {error}"
        if stat.S_ISLNK(info.st_mode):
            return f"goes through a symbolic link at {current}"
        if writable_by(info, uid, gids):
            sticky = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
            if current == path or not sticky or child_owner == uid:
                return f"is writable by the gate user at {current}"
        child_owner = info.st_uid
    return None


def resolve_submodule_url(superproject_url: str, url: str) -> str:
    """A submodule url as git resolves it.

    A url starting with ``./`` or ``../`` is relative to the superproject's
    remote url; any other is used as it is. Each ``../`` removes the last
    component of the remote url: the part after its last ``/``, or, when
    no ``/`` is left, after the ``:`` of an scp-like url (``host:path``),
    in which case the result joins with ``:`` again. Behaviour as specified
    in gitsubmodules(7) and git-submodule(1), "add".

    Raises:
        ValueError: the url climbs above the root of the remote url.
    """
    if not url.startswith(("./", "../")):
        return url
    base = superproject_url.rstrip("/")
    joiner = "/"
    while True:
        if url.startswith("./"):
            url = url[2:]
        elif url.startswith("../"):
            url = url[3:]
            slash = base.rfind("/")
            if slash >= 0:
                base = base[:slash]
            else:
                colon = base.rfind(":")
                if colon < 0:
                    raise ValueError(f"{url!r} climbs above the root of {superproject_url!r}")
                base = base[:colon]
                joiner = ":"
        else:
            break
    return f"{base}{joiner}{url}"


def _transport_and_host(url: str) -> tuple[str, str | None]:
    """The transport a url uses and its host (``None`` for local ones).

    The transport is ``https``, ``ssh``, ``git``, ``file``, or another
    scheme's name, which the queue does not fetch from. A url that url
    parsers could read differently is ``ambiguous``.
    """
    if _AMBIGUOUS.search(url):
        return "ambiguous", None
    schemed = _SCHEMED.match(url)
    if schemed:
        scheme = schemed.group("scheme")
        if scheme == "file":
            return "file", None
        if scheme in ("ssh", "git+ssh", "ssh+git"):
            scheme = "ssh"
        host = schemed.group("authority").rpartition("@")[2]
        if host.startswith("["):
            host = host[: host.find("]") + 1]
        else:
            host = host.partition(":")[0]
        return scheme, host.lower()
    if "::" in url:
        # "<transport>::<address>", a remote helper (ext::, fd::, ...).
        return url.split("::", 1)[0], None
    scp = _SCP.match(url)
    if scp:
        return "ssh", scp.group("host").lower()
    return "file", None


class _Publication:
    """Checks that the gitlinks a merge changes point at published commits.

    Each submodule remote is fetched at most once per batch into a bare
    cache, with ``--prune``, so a commit that is only in the cache (fetched
    when a branch that has since been deleted still held it) does not count.
    A cache is locked while it is fetched and read, so two queues sharing a
    cache directory never interleave.
    """

    def __init__(
        self,
        checkout: Path,
        remote: str,
        base: str,
        cache_dir: Path,
        extra_hosts: Iterable[str],
        allow_file: bool,
        gate_identity: tuple[int, tuple[int, ...]] | None = None,
    ) -> None:
        self.checkout = checkout
        # Who must not be able to write a file:// submodule's path: the gate
        # user (uid, group ids); by default the queue's own process.
        self.gate_identity = gate_identity or (os.geteuid(), tuple(os.getgroups()))
        self.remote = remote
        self.base = base
        self.cache_dir = cache_dir
        self.allow_file = allow_file
        self._extra_hosts = {host.lower() for host in extra_hosts}
        self._hosts: set[str] | None = None
        self._fetched: dict[str, str | None] = {}
        self._superproject_url: str | None = None

    def check(self, before: str, tree: str) -> tuple[str, tuple[str, ...], str] | None:
        """``None`` if every changed pin is published; otherwise
        ``(kind, paths, detail)`` with kind ``unpublished``, ``unreadable``
        or ``queue-config``."""
        changed = dict(self._changed_gitlinks(before, tree))
        urls, broken = self._submodule_urls(tree)
        if broken is not None and self._gitmodules(tree) != self._gitmodules(f"{before}^{{tree}}"):
            # A .gitmodules the merge breaks hides every url from the
            # checks below, so it is refused whatever gitlinks it touches.
            return "unpublished", (".gitmodules",), f".gitmodules does not parse: {broken}"
        # The submodule-url rule, on every entry the gate would init from,
        # before any of them reaches git's configuration.
        verdict = self._url_rule_verdict(before, tree)
        if verdict is not None:
            return verdict
        # A pin published at the old url need not exist at a new one, so a
        # gitlink whose url the merge changes is checked too.
        old_urls, _ = self._submodule_urls(f"{before}^{{tree}}")
        for path, url in urls.items():
            if path not in changed and old_urls.get(path) != url:
                commit = self._gitlink(tree, path)
                if commit is not None:
                    changed[path] = commit
        if not changed:
            return None
        problems: dict[str, list[tuple[str, str]]] = {
            "unpublished": [], "queue-config": [], "unreadable": []
        }
        deadline = time.monotonic() + CANDIDATE_FETCH_BUDGET
        for path, commit in sorted(changed.items()):
            problem = self._check_one(path, commit, urls.get(path), broken, deadline)
            if problem is None:
                continue
            kind, detail = problem
            problems[kind].append((path, detail))
        # A verdict on the candidate outweighs a failure that is not one.
        for kind, found in problems.items():
            if found:
                return kind, tuple(p for p, _ in found), "; ".join(d for _, d in found)
        return None

    def _check_one(
        self, path: str, commit: str, url: str | None, broken: str | None, deadline: float
    ) -> tuple[str, str] | None:
        if url is None:
            if broken is not None:
                return "unpublished", f"{path} pins {commit[:12]}, but .gitmodules does not parse: {broken}"
            return "unpublished", f"{path} pins {commit[:12]}, but .gitmodules names no url for it"
        if not url or url.startswith("-"):
            return "unpublished", f"{path} has a submodule url git would refuse: {url!r}"
        try:
            resolved = resolve_submodule_url(self._superproject(), url)
        except ValueError as error:
            return "unpublished", f"{path}: {error}"
        if resolved != url:
            unusable = self._remote_refusal()
            if unusable is not None:
                # Not the candidate's fault, and it must not stop the round
                # either: postponed, so the queue alerts and moves on.
                return "queue-config", unusable
        refusal = self._refusal(resolved)
        if refusal is not None:
            return "unpublished", f"{path}: {refusal}"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "unreadable", f"no time left this round to read {resolved} for {path}"
        error = self._fetch(resolved, deadline)
        if error is not None:
            return "unreadable", f"cannot read {resolved} for {path}: {error}"
        published = self._published(resolved, commit, deadline)
        if isinstance(published, str):
            return "unreadable", f"cannot read the cache of {resolved} for {path}: {published}"
        if not published:
            return "unpublished", f"{path} pins {commit}, which no branch or tag of {resolved} contains"
        return None

    def _entries(self, tree: str) -> dict[str, dict[str, tuple[str, ...]]]:
        """Every ``submodule.<name>.*`` key of ``tree``'s ``.gitmodules``, by
        submodule name: ``{name: {key: values}}``. No file gives none."""
        if gitcmd.run(self.checkout, "cat-file", "-e", f"{tree}:.gitmodules",
                      timeout=STEP_TIMEOUT).returncode != 0:
            return {}
        done = gitcmd.run(self.checkout, "config", "-z", "--blob", f"{tree}:.gitmodules",
                          "--get-regexp", r"^submodule\.", timeout=STEP_TIMEOUT)
        entries: dict[str, dict[str, tuple[str, ...]]] = {}
        for record in done.stdout.split(b"\0"):
            key, _, value = _display(record).partition("\n")
            name, dot, field = key[len("submodule."):].rpartition(".")
            if dot:
                fields = entries.setdefault(name, {})
                fields[field] = fields.get(field, ()) + (value,)
        return entries

    def _entry_breaks(self, name: str, fields: dict[str, tuple[str, ...]]) -> list[tuple[str, str]]:
        """``(path, detail)`` for each way one ``.gitmodules`` entry breaks
        the submodule-url rule: its url, resolved against the
        superproject's remote when relative, is not ``https://`` or a
        ``file://`` path the gate user cannot write, or carries user
        information; or its ``update`` is not ``checkout``."""
        entry = {key: values[-1] for key, values in fields.items()}
        breaks: list[tuple[str, str]] = []
        path = entry.get("path", name)
        update = entry.get("update")
        if update is not None and update != "checkout":
            breaks.append((path, f"submodule {path}: update = {update!r}, not 'checkout'"))
        url = entry.get("url")
        if url is None:
            return breaks
        if url.startswith(("./", "../")):
            # A relative url inherits the superproject remote's scheme
            # and host, so a break of the scheme rule there is the
            # queue's own remote, never the candidate's: the start check
            # refuses such a remote, and one changed under a running
            # queue is postponed as queue-config by the publication
            # check. The candidate chose only the path, which matters
            # for a file:// remote: it must not land somewhere the gate
            # user can write.
            base = urlsplit(self._superproject())
            if base.scheme.lower() != "file" or not self.allow_file:
                return breaks
        try:
            resolved = resolve_submodule_url(self._superproject(), url)
        except (ValueError, BatchError) as error:
            breaks.append((path, f"submodule {path}: {_redact(url)}: {error}"))
            return breaks
        problem = submodule_url_problem(resolved, self.allow_file, self.gate_identity)
        if problem is not None:
            breaks.append((path, f"submodule {path}: {_redact(resolved)} {problem}"))
        return breaks

    def _url_rule_verdict(self, before: str, tree: str):
        """The submodule-url rule on ``tree`` against the landing tip
        ``before``, per submodule name, or ``None`` when nothing breaks it.

        An entry the candidate adds, renames, or changes in any key is its
        choice: a break there bounces it (``submodule-url``). An entry the
        tip already has, unchanged, is the queue's own state: a break there
        postpones the candidate (``queue-config``), so that only a
        candidate that removes or corrects the entry gets through. A
        removed entry is never judged.
        """
        tip = self._entries(f"{before}^{{tree}}")
        bounce: list[tuple[str, str]] = []
        standing: list[tuple[str, str]] = []
        for name, fields in sorted(self._entries(tree).items()):
            breaks = self._entry_breaks(name, fields)
            (standing if tip.get(name) == fields else bounce).extend(breaks)
        if bounce:
            return "submodule-url", tuple(p for p, _ in bounce), "; ".join(d for _, d in bounce)
        if standing:
            return ("queue-config", tuple(p for p, _ in standing),
                    "the landing tip's .gitmodules breaks the submodule-url rule, so the "
                    "queue waits for a candidate that removes or corrects the entry: "
                    + "; ".join(d for _, d in standing))
        return None

    def require_usable_remote_for(self, tree: str) -> None:
        """Raise :class:`BatchError` if ``tree``'s ``.gitmodules`` has a
        relative url and the gate's remote cannot be fetched."""
        urls, _ = self._submodule_urls(tree)
        if any(url.startswith(("./", "../")) for url in urls.values()):
            self._require_usable_remote()

    def _remote_refusal(self) -> str | None:
        """Why relative urls cannot be checked, or ``None``.

        A relative url inherits the gate's own remote; if that cannot be
        fetched, the queue is misconfigured, not the candidate.
        """
        refusal = self._refusal(self._superproject(), relative=True)
        if refusal is None:
            return None
        if urlsplit(self._superproject()).scheme.lower() in ("file", "") and not self.allow_file:
            return (
                f"the gate's remote {self._superproject()} is a local (file://) url and "
                "submodule file urls are off, so a relative submodule url cannot be fetched"
            )
        return (
            f"the gate's remote {self._superproject()} cannot be fetched, so relative "
            f"submodule urls cannot be checked: {refusal}"
        )

    def _require_usable_remote(self) -> None:
        refusal = self._remote_refusal()
        if refusal is not None:
            raise BatchError(refusal)

    def _refusal(self, url: str, relative: bool = False) -> str | None:
        """Why the queue will not fetch ``url``, or ``None``.

        Plain ``http`` is refused like any transport outside
        :data:`_TRANSPORTS`: a project whose submodules use it moves them
        to ``https``.
        """
        transport, host = _transport_and_host(url)
        if transport == "ambiguous":
            return f"{url!r} holds characters url parsers disagree on (# ? \\ or whitespace)"
        if transport == "file":
            return None if self.allow_file else f"{url} is a local url, which the queue does not fetch"
        if transport not in _TRANSPORTS:
            return f"{url} uses {transport}, which the queue does not fetch (only {', '.join(_TRANSPORTS)})"
        if not relative and host not in self._allowed_hosts():
            return (
                f"{url} names host {host}; the queue fetches submodules only from the landing "
                "repository's own host and the plug-in's submodules.hosts"
            )
        return None

    def _allowed_hosts(self) -> set[str]:
        """The landing repository's own host and the plug-in's list.

        Nothing a candidate can change widens it: a host merely named in a
        landed ``.gitmodules`` is not allowed, because an entry with no
        gitlink is never checked and could have landed unseen.
        """
        if self._hosts is None:
            hosts = set(self._extra_hosts)
            transport, host = _transport_and_host(self._superproject())
            if transport in _TRANSPORTS and host:
                hosts.add(host)
            self._hosts = hosts
        return self._hosts

    def _changed_gitlinks(self, before: str, tree: str) -> list[tuple[str, str]]:
        done = gitcmd.run(
            self.checkout, "diff-tree", "-r", "-z", "--no-renames", "--end-of-options",
            f"{before}^{{tree}}", tree, timeout=STEP_TIMEOUT,
        )
        if done.returncode != 0:
            raise gitcmd.GitError(f"git diff-tree failed: {gitcmd.text(done.stderr)}")
        fields = done.stdout.split(b"\0")
        changed = []
        # Records are ":<old mode> <new mode> <old id> <new id> <status>" then the path.
        for header, path in zip(fields[0::2], fields[1::2]):
            parts = header.decode("ascii", "replace").lstrip(":").split()
            if len(parts) == 5 and parts[1] == _GITLINK:
                changed.append((_display(path), parts[3]))
        return changed

    def _gitlink(self, tree: str, path: str) -> str | None:
        """The commit the gitlink at ``path`` pins, or ``None`` if there is none."""
        done = gitcmd.run(
            self.checkout, "ls-tree", "-z", "--full-tree", tree, "--", path, timeout=STEP_TIMEOUT
        )
        if done.returncode != 0:
            raise gitcmd.GitError(f"git ls-tree {tree[:12]} failed: {gitcmd.text(done.stderr)}")
        for record in done.stdout.split(b"\0"):
            header, _, name = record.partition(b"\t")
            parts = header.decode("ascii", "replace").split()
            if _display(name) == path and len(parts) == 3 and parts[0] == _GITLINK:
                return parts[2]
        return None

    def _gitmodules(self, tree: str) -> str | None:
        """The object id of the tree's ``.gitmodules``, if it has one."""
        done = gitcmd.run(
            self.checkout, "rev-parse", "--verify", "--quiet", f"{tree}:.gitmodules",
            timeout=STEP_TIMEOUT,
        )
        return gitcmd.text(done.stdout) if done.returncode == 0 else None

    def _submodule_urls(self, tree: str) -> tuple[dict[str, str], str | None]:
        """``path -> url`` from the tree's ``.gitmodules``, and why it does not
        parse, if it does not. No ``.gitmodules`` gives no urls."""
        exists = gitcmd.run(self.checkout, "cat-file", "-e", f"{tree}:.gitmodules", timeout=STEP_TIMEOUT)
        if exists.returncode != 0:
            return {}, None
        done = gitcmd.run(
            self.checkout, "config", "-z", "--blob", f"{tree}:.gitmodules",
            "--get-regexp", r"^submodule\..*\.(path|url)$", timeout=STEP_TIMEOUT,
        )
        # git config exits 1 both when nothing matches and when the blob does
        # not parse; only the latter says anything on standard error.
        problem = gitcmd.text(done.stderr)
        if done.returncode != 0 and (problem or done.returncode != 1):
            return {}, problem or f"git config exited {done.returncode}"
        paths: dict[str, str] = {}
        urls: dict[str, str] = {}
        for record in done.stdout.split(b"\0"):
            key, _, value = _display(record).partition("\n")
            if key.endswith(".path"):
                paths[key[len("submodule."):-len(".path")]] = value
            elif key.endswith(".url"):
                urls[key[len("submodule."):-len(".url")]] = value
        if len(set(paths.values())) != len(paths):
            # Two entries for one path: whichever url git used, the other
            # would go unchecked.
            return {}, "two submodules share one path"
        return {path: urls[name] for name, path in paths.items() if name in urls}, None

    def _superproject(self) -> str:
        if self._superproject_url is None:
            url = gitcmd.try_git(
                self.checkout, "remote", "get-url", "--end-of-options", self.remote
            )
            if not url:
                raise BatchError(
                    f"the checkout has no remote {self.remote!r} to resolve submodule urls against"
                )
            self._superproject_url = url
        return self._superproject_url

    def _cache(self, url: str) -> Path:
        return self.cache_dir / (hashlib.sha256(url.encode()).hexdigest()[:32] + ".git")

    def _git(self, cache: Path, *args: str, timeout: float = STEP_TIMEOUT, **kwargs):
        # --git-dir names the bare cache explicitly, so a host that sets
        # safe.bareRepository=explicit still lets the queue use it.
        return gitcmd.run(self.cache_dir, f"--git-dir={cache}", *args, timeout=timeout, **kwargs)

    def _protocols(self) -> list[str]:
        """git options allowing only the transports the queue fetches over.

        ``protocol.allow=never`` then a per-transport ``always`` overrides
        any host or user setting that would allow more (git-config(1)).
        """
        allowed = [*_TRANSPORTS, *(("file",) if self.allow_file else ())]
        options = ["-c", "protocol.allow=never"]
        for transport in allowed:
            options += ["-c", f"protocol.{transport}.allow=always"]
        return options

    def _fetch(self, url: str, deadline: float) -> str | None:
        """Fetch ``url``'s branches and tags into its cache; the error, if any.

        The cache is a partial clone of that one url (``tree:0``), so the
        fetch transfers commits only and even a large submodule's first
        fetch fits a step's timeout. A result is remembered for the rest of
        the batch, except a failure of a fetch that had less than a full
        step's time, which a later candidate with more time may retry.
        """
        if url in self._fetched:
            return self._fetched[url]
        cache = self._cache(url)
        error = None
        timeout = 0.0
        remember = True
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            with self._locked(cache, fcntl.LOCK_EX, deadline):
                if not (cache / "HEAD").exists():
                    gitcmd.git(self.cache_dir, "init", "--quiet", "--bare", str(cache))
                # One remote, the url itself, configured as the promisor of
                # a partial clone: git accepts --filter only for that remote
                # (git-config(1), extensions.partialClone).
                for key, value in (
                    ("core.repositoryformatversion", "1"),
                    ("remote.origin.url", url),
                    ("remote.origin.promisor", "true"),
                    ("remote.origin.partialclonefilter", "tree:0"),
                    ("extensions.partialClone", "origin"),
                ):
                    done = self._git(cache, "config", key, value)
                    if done.returncode != 0:
                        raise gitcmd.GitError(f"cannot configure {cache}: {gitcmd.text(done.stderr)}")
                # The budget is what is left after waiting for the lock.
                timeout = min(STEP_TIMEOUT, deadline - time.monotonic())
                if timeout <= 0:
                    raise TimeoutError(f"no time left this round to fetch {url}")
                done = self._git(
                    cache, *self._protocols(), "fetch", "--quiet", "--prune", "--no-tags", "--refmap=",
                    "--filter=tree:0", "--end-of-options", "origin",
                    "+refs/heads/*:refs/published/heads/*", "+refs/tags/*:refs/published/tags/*",
                    timeout=timeout,
                )
            if done.returncode != 0:
                error = gitcmd.text(done.stderr) or f"git fetch exited {done.returncode}"
        except TimeoutError as caught:
            # Lock contention or a spent budget says nothing about the
            # remote; a later candidate may try again.
            error, remember = str(caught), False
        except (gitcmd.GitError, OSError) as caught:
            error = str(caught) or type(caught).__name__
        if error is None or (remember and timeout >= STEP_TIMEOUT):
            self._fetched[url] = error
        return error

    def _published(self, url: str, commit: str, deadline: float) -> bool | str:
        """Whether a branch or tag of ``url`` contains ``commit``, or why
        the cache could not be read."""
        cache = self._cache(url)
        # A partial clone fetches a missing object on demand; a commit
        # missing here must read as "not published", never start a fetch
        # (GIT_NO_LAZY_FETCH, git 2.44; the protocol options bound it anyway).
        no_lazy = {"GIT_NO_LAZY_FETCH": "1"}
        try:
            with self._locked(cache, fcntl.LOCK_SH, deadline):
                exists = self._git(
                    cache, *self._protocols(), "cat-file", "-e", f"{commit}^{{commit}}",
                    extra_env=no_lazy,
                )
                if exists.returncode != 0:
                    return False
                done = self._git(
                    cache, *self._protocols(), "for-each-ref", "--count=1", "--format=%(refname)", "--contains",
                    commit, "refs/published/", extra_env=no_lazy,
                )
        except (gitcmd.GitError, OSError, TimeoutError) as error:
            return str(error) or type(error).__name__
        if done.returncode != 0:
            return gitcmd.text(done.stderr) or f"git for-each-ref exited {done.returncode}"
        return bool(gitcmd.text(done.stdout))

    @contextlib.contextmanager
    def _locked(self, cache: Path, mode: int, deadline: float) -> Iterator[None]:
        """Hold the cache's lock, waiting at most until ``deadline``.

        Raises:
            TimeoutError: another process held it until the deadline.
        """
        with open(self.cache_dir / f"{cache.name}.lock", "w") as lock:
            while True:
                try:
                    fcntl.flock(lock, mode | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"{cache} stayed locked by another process") from None
                    time.sleep(0.1)
            yield
