"""Collecting candidates: which pushed snapshots may join a batch.

Every push of a registered branch is a **landing request** for the pushed
tip, its **snapshot**. Each round, the queue reads the registered branches'
tips from the project's remote (:func:`fetch_tips`) and decides, for each
request, whether it is a candidate (:func:`collect`). Three rules decide
eligibility; they say nothing about whether the merged tree is fit to land,
which only the gate decides:

* **R1, fast-forward only.** A snapshot must contain the branch's previous
  snapshot: the last one the queue landed, bounced or found already on the
  landing branch. No rebase, no force push.
* **R2, merge back after a landing.** Once a snapshot has landed, the
  branch's next snapshot must contain the landing merge, so its author has
  reconciled with the landing branch since.
* **R3, a fresh base for a first landing.** A branch's first snapshot must
  share with the landing tip a merge base no older than ``max_staleness``,
  by the merge base's commit time.

An ineligible snapshot is not the queue's error: it is reported with the
rule it broke, the queue bounces it, and the branch's next push is looked
at afresh.

Candidates are ordered by arrival: the time the queue first saw the
snapshot. The caller keeps that memory between rounds (``arrivals``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.refnames import is_branch_name, is_commit_id
from landing_queue.registry import BranchEntry

# Where the queue keeps the registered branches' tips in its own clone: a
# private namespace, so no branch or remote-tracking ref of the clone moves.
TIPS_NAMESPACE = "refs/landing-queue/tips/"


class CollectError(Exception):
    """The remote could not be read. The queue's own error."""


@dataclass(frozen=True)
class Candidate:
    branch: str
    snapshot: str
    arrived_at: datetime


@dataclass(frozen=True)
class Ineligible:
    branch: str
    snapshot: str
    rule: str
    reason: str


@dataclass
class Collected:
    """One round's result.

    Attributes:
        candidates: Eligible snapshots, oldest arrival first.
        ineligible: Snapshots to bounce, with the rule each broke.
        already_landed: Snapshots the landing branch already contains, by
            branch. They count as handled (R1's "found already").
        arrivals: The arrival memory to keep for the next round: every
            snapshot still requested, with its first-seen time.
    """

    candidates: list[Candidate] = field(default_factory=list)
    ineligible: list[Ineligible] = field(default_factory=list)
    already_landed: dict[str, str] = field(default_factory=dict)
    arrivals: dict[tuple[str, str], datetime] = field(default_factory=dict)


def fetch_tips(checkout: Path, branches: list[str], remote: str = "origin") -> dict[str, str]:
    """Fetch the named branches' tips from the remote; return them by branch.

    A branch the remote does not have is left out. Branches that are not
    named are never fetched.

    Raises:
        CollectError: the remote cannot be read.
    """
    for branch in branches:
        if not is_branch_name(branch):
            raise CollectError(f"{branch!r} is not a branch name")
    if not branches:
        return {}
    listed = gitcmd.run(checkout, "ls-remote", "--heads", remote, *[f"refs/heads/{b}" for b in branches])
    if listed.returncode != 0:
        raise CollectError(f"cannot list the remote's branches: {gitcmd.text(listed.stderr)}")
    present = set()
    for line in gitcmd.text(listed.stdout).splitlines():
        _, ref = line.split("\t", 1)
        present.add(ref.removeprefix("refs/heads/"))
    wanted = [b for b in branches if b in present]
    if wanted:
        refspecs = [f"+refs/heads/{b}:{TIPS_NAMESPACE}{b}" for b in wanted]
        fetched = gitcmd.run(checkout, "fetch", "--quiet", "--no-tags", remote, *refspecs)
        if fetched.returncode != 0:
            raise CollectError(f"cannot fetch the registered branches: {gitcmd.text(fetched.stderr)}")
    return {b: gitcmd.git(checkout, "rev-parse", f"{TIPS_NAMESPACE}{b}") for b in wanted}


def collect(
    checkout: Path,
    entries: list[BranchEntry],
    tips: dict[str, str],
    landing_tip: str,
    previous: dict[str, str],
    arrivals: dict[tuple[str, str], datetime],
    now: datetime,
    max_staleness: timedelta,
) -> Collected:
    """Decide this round's candidates.

    Args:
        checkout: A clone holding the landing tip and every snapshot.
        entries: The registered branches (active and closed).
        tips: Each branch's tip on the remote (:func:`fetch_tips`).
        landing_tip: The landing branch's tip, as fetched.
        previous: Each branch's previous snapshot, the last one the queue
            landed, bounced or found already landed. A branch with none
            falls back to its entry's ``last_landed`` snapshot.
        arrivals: When each (branch, snapshot) was first seen.
        now: The time of this round.
        max_staleness: R3's limit.
    """
    result = Collected()
    for item in entries:
        snapshot = _request(item, tips)
        if snapshot is None:
            continue
        before = previous.get(item.branch) or (item.last_landed[0] if item.last_landed else None)
        if snapshot == before:
            continue
        if _contains(checkout, landing_tip, snapshot):
            result.already_landed[item.branch] = snapshot
            continue
        arrived = arrivals.get((item.branch, snapshot), now)
        result.arrivals[(item.branch, snapshot)] = arrived
        broken = _broken_rule(checkout, item, snapshot, before, landing_tip, now, max_staleness)
        if broken is None:
            result.candidates.append(Candidate(item.branch, snapshot, arrived))
        else:
            result.ineligible.append(Ineligible(item.branch, snapshot, *broken))
    result.candidates.sort(key=lambda c: (c.arrived_at, c.branch))
    return result


def _request(item: BranchEntry, tips: dict[str, str]) -> str | None:
    """The snapshot this branch asks the queue to land, if any."""
    if item.state == "closed":
        return item.closed_tip
    return tips.get(item.branch)


def _broken_rule(
    checkout: Path,
    item: BranchEntry,
    snapshot: str,
    before: str | None,
    landing_tip: str,
    now: datetime,
    max_staleness: timedelta,
) -> tuple[str, str] | None:
    if before is not None and not _contains(checkout, snapshot, before):
        return ("R1", f"{snapshot[:12]} does not contain the branch's previous snapshot "
                      f"{before[:12]}: merge, do not rebase or force-push a registered branch")
    if item.last_landed is not None:
        merge = item.last_landed[1]
        if not _contains(checkout, snapshot, merge):
            return ("R2", f"{snapshot[:12]} does not contain the landing merge {merge[:12]}: "
                          f"merge {item.target} into your branch first")
        return None
    base = gitcmd.try_git(checkout, "merge-base", snapshot, landing_tip)
    if base is None:
        return ("R3", f"{snapshot[:12]} shares no history with {item.target}")
    when = datetime.fromtimestamp(int(gitcmd.git(checkout, "show", "-s", "--format=%ct", base)), timezone.utc)
    if now - when > max_staleness:
        return ("R3", f"{snapshot[:12]} branches from {item.target} at {base[:12]}, "
                      f"{_hours(now - when)} old, more than {_hours(max_staleness)}: "
                      f"merge {item.target} into your branch first")
    return None


def _contains(checkout: Path, descendant: str, ancestor: str) -> bool:
    """Whether ``descendant`` contains ``ancestor`` (both full commit ids)."""
    if not (is_commit_id(descendant) and is_commit_id(ancestor)):
        raise CollectError("expected full commit ids")
    # Every ancestor of a commit the clone has is in the clone, so an
    # ancestor it lacks (a snapshot a force push replaced, then pruned)
    # cannot be contained.
    if gitcmd.try_git(checkout, "cat-file", "-e", f"{ancestor}^{{commit}}") is None:
        return False
    done = gitcmd.run(checkout, "merge-base", "--is-ancestor", ancestor, descendant)
    if done.returncode not in (0, 1):
        raise CollectError(f"cannot compare {ancestor[:12]} and {descendant[:12]}: {gitcmd.text(done.stderr)}")
    return done.returncode == 0


def _hours(delta: timedelta) -> str:
    return f"{delta.total_seconds() / 3600:.0f} h"
