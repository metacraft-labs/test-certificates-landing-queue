"""One landing attempt: build a batch, gate it, and retry what may be retried.

This module ties :mod:`landing_queue.batch` and :mod:`landing_queue.gate`
together for one round:

* **A lost race is retried.** When the landing branch moved during the
  gate, the same candidates are merged onto the new tip and gated again
  (policy "Land"): the batch is not lost, and no tree lands that a gate
  did not pass. After :data:`MAX_LOST_RACES` the round ends, and the next
  round collects again.
* **A gate with no verdict shrinks the batch.** A gate killed by a signal
  (memory pressure, most often) is retried with half the candidates, and
  another kind of no-verdict outcome with one candidate at a time; a
  single candidate's no-verdict gate goes to :class:`gate.Strikes`, which
  alerts first and bounces only on a second one with a landing in
  between. A candidate with such a strike is never batched with others
  again; it is gated alone first once another landing has happened since
  its strike, and waits behind the others until then. One by one, after
  a candidate gets no verdict the next takes its turn (at most
  ``batch_max`` in a round), so one candidate cannot keep the others from
  landing.
* **Two timeouts of one snapshot gated alone bounce it** as
  ``gate-timeout``.
* **A queue error alerts and bounces no one.**
* **A red batch is attributed, or lands in order** (policy "Red";
  :mod:`landing_queue.attribution`). When the failure's diagnostics name
  files exactly one candidate changed, that candidate is bounced and the
  others are gated again, once, without it. Otherwise, and when that
  re-gate is red too, or the batch timed out, the batch lands one
  candidate at a time in arrival order: merged on the tip, gated, pushed;
  a red one is bounced and the rest go on. That costs at most as many
  gates as the batch has candidates, with no subset search.

A red gate of one candidate bounces that candidate.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.attribution import diagnostic_paths, find_culprit, read_log
from landing_queue.batch import Batch, LeftOut, Merged, Postponed, build_batch
from landing_queue.collect import Candidate
from landing_queue.gate import (
    LANDED, LOST_RACE, NO_VERDICT, QUEUE_ERROR, RED, TIMEOUT, GateOutcome, Strikes,
)

#: Lost races retried within one round.
MAX_LOST_RACES = 3

#: How long fetching the landing branch may take (policy "Never Stuck").
FETCH_TIMEOUT = 120.0


class LandingError(Exception):
    """The landing tip could not be read: the queue's own error."""


@dataclass(frozen=True)
class Bounce:
    """A candidate to bounce, and why.

    Attributes:
        reason: ``red`` or ``gate-timeout``.
        outcome: The gate outcome behind it, for the bounce record.
        paths: For a candidate blamed by its diagnostics, the failing
            paths that only it changed.
    """

    candidate: Merged
    reason: str
    outcome: GateOutcome
    paths: tuple[str, ...] = ()


@dataclass
class LandingResult:
    """How the round's landing attempt ended.

    A round may build and gate several batches (a re-gate, or a batch
    landed in order), so what they produced is gathered here.

    Attributes:
        batch: The last batch built; ``None`` before any was built.
        gated: The batch the last gate ran on, which ``outcome`` belongs
            to; ``None`` when nothing was gated.
        outcome: The last gate's outcome, or ``None`` when nothing was
            gated.
        landed: The branches and snapshots that landed, in order: the
            merged and carried candidates of each landed batch.
        already_landed: Candidates whose snapshot was already on the
            landing branch.
        left_out: Candidates a batch left out (conflicts, unpublished
            submodules), to bounce; once each.
        postponed: Candidates a batch could not judge; once each.
        bounces: Candidates to bounce for their gate.
        alerts: Lines for the owner.
        lost_races: Lost races in this attempt.
        gates: Gates run.
    """

    batch: Batch | None = None
    gated: Batch | None = None
    outcome: GateOutcome | None = None
    landed: list[tuple[str, str]] = field(default_factory=list)
    already_landed: list[Candidate] = field(default_factory=list)
    left_out: list[LeftOut] = field(default_factory=list)
    postponed: list[Postponed] = field(default_factory=list)
    bounces: list[Bounce] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    lost_races: int = 0
    gates: int = 0

    def take(self, batch: Batch) -> None:
        """Gather what a newly built batch says about its candidates."""
        self.batch = batch
        seen = {item.snapshot for item in self.left_out}
        self.left_out += [item for item in batch.left_out if item.snapshot not in seen]
        seen = {item.snapshot for item in self.postponed} | seen
        self.postponed += [item for item in batch.postponed if item.snapshot not in seen]
        seen = {item.snapshot for item in self.already_landed}
        self.already_landed += [c for c in batch.already_landed if c.snapshot not in seen]


def fetch_landing_tip(checkout: Path, remote: str, branch: str) -> str:
    """Fetch the landing branch and return its commit.

    Raises:
        LandingError: the fetch failed or the branch does not exist.
    """
    tracking = f"refs/remotes/{remote}/{branch}"
    try:
        done = gitcmd.run(checkout, "fetch", "--quiet", "--no-tags", remote,
                          f"+refs/heads/{branch}:{tracking}", timeout=FETCH_TIMEOUT)
    except gitcmd.GitError as error:
        raise LandingError(str(error)) from error
    if done.returncode != 0:
        raise LandingError(f"cannot fetch {branch} from {remote}: {gitcmd.text(done.stderr)}")
    tip = gitcmd.try_git(checkout, "rev-parse", "--verify", "--quiet", f"{tracking}^{{commit}}")
    if not tip:
        raise LandingError(f"{remote} has no branch {branch}")
    return tip


def land(
    checkout: Path,
    gate: Callable[[str, str], GateOutcome],
    candidates: Iterable[Candidate],
    sessions: Mapping[str, str],
    landing_branch: str,
    batch_max: int,
    cache_dir: Path,
    strikes: Strikes,
    remote: str = "origin",
    submodule_hosts: Iterable[str] = (),
    allow_file_urls: bool = False,
    deadline: float | None = None,
    diagnostics: Sequence[str] = (),
) -> LandingResult:
    """Build a batch of ``candidates`` on the landing tip, gate it, land it.

    Args:
        gate: Runs one gate: ``gate(tip, base)``, normally
            :meth:`gate.GateRunner.run`.
        strikes: The queue's strike record, updated here.
        diagnostics: The plug-in's diagnostic patterns, each with a
            ``path`` group, for attributing a red batch.
        Others: as :func:`batch.build_batch`.

    Raises:
        LandingError: the landing tip cannot be fetched.
        batch.BatchError: the batch cannot be built (a queue error).
    """
    candidates = list(candidates)
    limit = batch_max
    result = LandingResult()
    # A candidate that got no verdict alone is never batched with others
    # again: it would cost them a gate each round. Once another landing
    # has happened since its strike, it is gated alone first, so it either
    # lands or is bounced; until then it waits behind the others.
    def struck(c: Candidate) -> bool:
        return c.snapshot in strikes.no_verdict

    due = [c for c in candidates if struck(c) and strikes.no_verdict[c.snapshot] < strikes.landings]
    clean = [c for c in candidates if not struck(c)]
    waiting = [c for c in candidates if struck(c) and c not in due]
    singles_cap = batch_max
    if due:
        candidates, limit = due + clean + waiting, 1
    elif clean:
        candidates = clean
    else:
        # Only candidates that got no verdict, with no landing since: the
        # oldest is tried again alone, in case the host has recovered, and
        # only that one, since nothing has happened to change the others.
        candidates, limit, singles_cap = waiting, 1, 1
    # One by one, a candidate that got no verdict this round, or before,
    # goes behind the others.
    tried: set[str] = set()

    def singles_order() -> list[Candidate]:
        def key(c: Candidate) -> tuple[bool, bool]:
            return (c.snapshot in tried, c.snapshot in strikes.no_verdict)
        return sorted((c for c in candidates), key=key)

    by_snapshot = {(c.branch, c.snapshot): c for c in candidates}
    # Set while a red batch lands one candidate at a time: those still to go.
    in_order: list[Candidate] | None = None
    regated = False

    def candidates_of(merged: Sequence[Merged]) -> list[Candidate]:
        return [by_snapshot[(m.branch, m.snapshot)] for m in merged]

    while True:
        if in_order is not None:
            if not in_order:
                return result
            candidates, limit = in_order[:1], 1
        base = fetch_landing_tip(checkout, remote, landing_branch)
        batch = build_batch(
            checkout, base, candidates, sessions, landing_branch, limit, cache_dir,
            remote=remote, submodule_hosts=submodule_hosts, allow_file_urls=allow_file_urls,
            deadline=deadline,
        )
        result.take(batch)
        if in_order is not None and not batch.merged:
            # Left out, already landed or postponed now; reported with the
            # batch. The next one goes.
            in_order.pop(0)
            continue
        if not batch.merged or (in_order is None and batch.merged[0].snapshot in tried):
            # Nothing to merge, or every candidate still mergeable has had
            # its turn this round.
            return result
        outcome = gate(batch.tip, base)
        result.gated = batch
        result.outcome = outcome
        result.gates += 1
        merged = batch.merged

        if outcome.kind == LANDED:
            snapshots = [m.snapshot for m in merged] + [c.snapshot for c in batch.carried]
            strikes.landed(snapshots)
            result.landed += [(m.branch, m.snapshot) for m in merged] + [
                (c.branch, c.snapshot) for c in batch.carried
            ]
            if in_order is None:
                return result
            in_order.pop(0)
            continue
        if outcome.kind == LOST_RACE:
            result.lost_races += 1
            if result.lost_races <= MAX_LOST_RACES:
                continue
            return result
        if outcome.kind == NO_VERDICT and len(merged) > 1:
            # Memory pressure grows with the batch, so a kill halves it;
            # anything else may be one candidate's doing, so go one by one.
            limit = max(1, len(merged) // 2) if outcome.detail == "killed" else 1
            if limit == 1:
                candidates = singles_order()
            continue
        if outcome.kind == NO_VERDICT:
            single = merged[0]
            if strikes.strike(single.snapshot):
                result.bounces.append(Bounce(single, RED, outcome))
                if in_order is None:
                    return result
            else:
                result.alerts.append(
                    f"no verdict for {single.branch} at {single.snapshot[:12]} "
                    f"({outcome.detail}): {outcome.message}; it waits, and is bounced if "
                    "this happens again after another landing"
                )
            if in_order is not None:
                in_order.pop(0)
                continue
            tried.add(single.snapshot)
            if len(tried) >= singles_cap:
                # A round gates at most batch_max candidates alone: as many
                # gates as landing a batch in order costs.
                return result
            # Give the others their turn, one by one.
            limit = 1
            candidates = singles_order()
            continue
        if outcome.kind in (RED, TIMEOUT) and len(merged) == 1:
            single = merged[0]
            if outcome.kind == RED:
                result.bounces.append(Bounce(single, RED, outcome))
            elif strikes.timed_out(single.snapshot):
                # Only a gate of one candidate says the candidate is slow.
                result.bounces.append(Bounce(single, "gate-timeout", outcome))
            if in_order is None:
                return result
            in_order.pop(0)
            continue
        if outcome.kind in (RED, TIMEOUT):
            # A batch of several: blame one candidate by the diagnostics,
            # once, else land the batch in order.
            if outcome.kind == RED and not regated and diagnostics:
                found = diagnostic_paths(read_log(outcome.log, outcome.lines), diagnostics,
                                         checkout)
                culprit = find_culprit(found, merged, checkout)
                if culprit is not None:
                    result.bounces.append(Bounce(culprit, RED, outcome,
                                                 paths=tuple(sorted(found.paths))))
                    candidates = [c for c in candidates_of(merged)
                                  if c.snapshot != culprit.snapshot]
                    limit = len(candidates)
                    regated = True
                    continue
            in_order = candidates_of(merged)
            continue
        # A queue error, or anything unknown: alert, bounce no one.
        result.alerts.append(f"gate {outcome.kind} ({outcome.detail}): {outcome.message}")
        return result


__all__ = ["Bounce", "LandingError", "LandingResult", "MAX_LOST_RACES", "QUEUE_ERROR",
           "fetch_landing_tip", "land"]
