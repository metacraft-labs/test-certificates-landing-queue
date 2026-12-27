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
  files exactly one candidate changed, the others are gated again, once,
  without it, and it is bounced only if that re-gate lands: then it is
  red against what landed. A blame the round does not confirm bounces no
  one. Otherwise, and when that re-gate fails too, or the batch timed
  out, the batch lands one
  candidate at a time in arrival order: merged on the tip, gated, pushed;
  a red one is bounced and the rest go on. A red batch therefore costs
  at most the batch's gate, one re-gate and one gate per candidate, plus
  the round's lost races, with no subset search. A candidate carried by
  another's merge goes with it, and one whose snapshot contains the
  blamed candidate's is not re-gated: it waits for the next round.
* **One verdict per candidate.** A round may build several batches, and
  what a later batch says about a candidate replaces what an earlier one
  said. When the round ends, a candidate the landing branch now contains
  counts as landed, whatever an earlier batch or gate said about it: a
  bounced or left-out candidate whose commits landed inside another's.

A red gate of one candidate bounces that candidate, while the landing tip
is known green: every tree on it passed a gate. A certificate fast-path
landing puts a tree on it no gate checked, so a red or timed-out gate on a
landing tip that holds one the queue has not confirmed first checks the
landing tip alone (``red_base``). When that is red too, nobody is bounced
red on it: the batch lands in order, and a candidate that is green there
(one that fixes the tip) lands, while the red ones wait. When it times out
alone, nobody is judged on it and the round ends. Either way the
candidates gated on that tip are reported (``waiting``), so the caller
need not gate them again on the same tip. A landing confirms the tip.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from landing_queue import gitcmd
from landing_queue.attribution import diagnostic_paths, find_culprit, read_log
from landing_queue.batch import Batch, LeftOut, Merged, Postponed, build_batch, judge_against
from landing_queue.signing import Signer
from landing_queue.checks import CandidateChecks, CheckError
from landing_queue.collect import Candidate
from landing_queue.derived import DerivedSettings
from landing_queue.gate import (
    CHECKED, LANDED, LOST_RACE, NO_VERDICT, QUEUE_ERROR, RED, REGEN_FAILED, REGENERATED, REPAIRED,
    TIMEOUT, GateOutcome, Strikes,
)

if TYPE_CHECKING:  # the plug-in module imports the gate, as this one does
    from landing_queue.plugin import RepairRule

#: The bounce reason of a snapshot struck out after two no-verdict gates.
NO_VERDICT_REASON = "no-verdict"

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
        reason: ``red``, ``gate-timeout``, ``no-verdict`` (struck out
            after two gates gave no verdict), or ``regeneration-failed``.
        outcome: The gate outcome behind it, for the bounce record.
        paths: For a candidate blamed by its diagnostics, the failing
            paths that only it changed.
        tip: The batch tip the gate ran on, whose log is the evidence
            (for a blamed candidate, the red batch's).
        base: The landing tip that batch was built on.
    """

    candidate: Merged
    reason: str
    outcome: GateOutcome
    paths: tuple[str, ...] = ()
    tip: str = ""
    base: str = ""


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
        landed: The branches and snapshots that landed: the merged and
            carried candidates of each landed batch, in landing order,
            then those the round's end found the landing branch contains
            (:meth:`settle`).
        already_landed: Candidates whose snapshot was already on the
            landing branch.
        left_out: Candidates a batch left out (conflicts, unpublished
            submodules), to bounce; once each.
        deferred: Candidates left out for a conflict only with other
            candidates whose merge did not land: not bounced, since what
            they conflicted with never reached the landing branch; the next
            round collects them again (:meth:`settle`).
        postponed: Candidates a batch could not judge; once each.
        bounces: Candidates to bounce for their gate.
        alerts: Lines for the owner.
        lost_races: Lost races in this attempt.
        gates: Gates run.
        landed_tip: The tip of the last batch that landed, or ``None``.
        repairs: The repairs run (Q12), each its rule's pattern and how it
            ended (:data:`gate.REPAIRED`, :data:`gate.REPAIR_FAILED`, ...).
        waiting: Candidates gated on a landing tip found red, or timing
            out, alone (``red_base``), with that tip: no verdict on them,
            and gating them again on the same tip would tell nothing new.
    """

    batch: Batch | None = None
    gated: Batch | None = None
    outcome: GateOutcome | None = None
    landed: list[tuple[str, str]] = field(default_factory=list)
    already_landed: list[Candidate] = field(default_factory=list)
    left_out: list[LeftOut] = field(default_factory=list)
    deferred: list[LeftOut] = field(default_factory=list)
    postponed: list[Postponed] = field(default_factory=list)
    bounces: list[Bounce] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    lost_races: int = 0
    gates: int = 0
    landed_tip: str | None = None
    repairs: list[tuple[str, str]] = field(default_factory=list)
    waiting: list[tuple[str, str, str]] = field(default_factory=list)

    def take(self, batch: Batch) -> None:
        """Gather what a newly built batch says about its candidates.

        Its verdict on a candidate replaces any earlier batch's: a
        candidate left out on one tip may merge on the next.
        """
        self.batch = batch
        considered = {(item.branch, item.snapshot) for item in (
            *batch.merged, *batch.carried, *batch.left_out, *batch.postponed,
            *batch.already_landed)}

        def kept(items):
            return [item for item in items if (item.branch, item.snapshot) not in considered]

        self.left_out = kept(self.left_out) + list(batch.left_out)
        self.deferred = kept(self.deferred)
        self.postponed = kept(self.postponed) + list(batch.postponed)
        self.already_landed = kept(self.already_landed) + list(batch.already_landed)

    def settle(self, checkout: Path, strikes: Strikes, candidates: Iterable[Candidate],
               derived: DerivedSettings | None = None,
               checks: CandidateChecks | None = None) -> None:
        """At the end of the round: a candidate the last landed tip
        contains has landed, whatever was said about it before, and also
        when no batch said anything (one carried by a merge that landed
        alone). One already on the landing branch before is not counted
        again.

        A candidate left out for a conflict, or a check's refusal, only with
        other candidates is judged against what landed: merged onto the last
        landed tip, a conflict bounces it, with that tip and the hunks
        against it, which is what its author merges, and so does a check
        that refuses that merge (Q14); a clean merge that passes the
        checks, a git failure, a check that gives no answer, or no landing
        at all defers it, not bounced. Deciding by whether the
        batch's own merge commit landed would depend on whether git rebuilt
        it identically (only within the same second, an external reviewer's
        review)."""

        def contained(snapshot: str) -> bool:
            if self.landed_tip is None:
                return False
            try:
                return gitcmd.run(checkout, "merge-base", "--is-ancestor", snapshot,
                                  self.landed_tip, timeout=60).returncode == 0
            except gitcmd.GitError:
                return False

        judged: list[LeftOut] = []
        for item in self.left_out:
            if not item.with_candidates:
                judged.append(item)
                continue
            conflict = None
            if self.landed_tip is not None:
                try:
                    conflict = judge_against(checkout, self.landed_tip, item.branch,
                                             item.snapshot, derived, checks)
                except (gitcmd.GitError, CheckError):
                    conflict = None
            if conflict is None:
                self.deferred.append(item)
            else:
                judged.append(conflict)
        self.left_out = judged
        if self.landed_tip is None:
            return

        landed = set(self.landed)
        before = {(c.branch, c.snapshot) for c in self.already_landed}
        for item in [*(b.candidate for b in self.bounces), *self.left_out, *self.deferred,
                     *self.postponed,
                     *candidates]:
            if (item.branch, item.snapshot) in before:
                continue
            key = (item.branch, item.snapshot)
            if key not in landed and contained(item.snapshot):
                self.landed.append(key)
                landed.add(key)
                strikes.forget(item.snapshot)
        self.bounces = [b for b in self.bounces
                        if (b.candidate.branch, b.candidate.snapshot) not in landed]
        self.left_out = [i for i in self.left_out if (i.branch, i.snapshot) not in landed]
        self.deferred = [i for i in self.deferred if (i.branch, i.snapshot) not in landed]
        self.postponed = [i for i in self.postponed if (i.branch, i.snapshot) not in landed]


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
    gate_identity: tuple[int, tuple[int, ...]] | None = None,
    signer: "Signer | None" = None,
    deadline: float | None = None,
    diagnostics: Sequence[str] = (),
    merge_budget: float | None = None,
    tick: Callable[[], None] | None = None,
    derived: DerivedSettings | None = None,
    regenerate_base: Callable[[str], GateOutcome] | None = None,
    repairs: Sequence[RepairRule] = (),
    repair: Callable[[str, int], GateOutcome] | None = None,
    repairs_tried: dict[str, str] | None = None,
    checks: CandidateChecks | None = None,
    red_base: Callable[[str], GateOutcome | None] | None = None,
) -> LandingResult:
    """Build a batch of ``candidates`` on the landing tip, gate it, land it.

    Args:
        gate: Runs one gate: ``gate(tip, base)``, normally
            :meth:`gate.GateRunner.run`.
        strikes: The queue's strike record, updated here.
        diagnostics: The plug-in's diagnostic patterns, each with a
            ``path`` group, for attributing a red batch.
        deadline: One :func:`time.monotonic` deadline for every merge
            phase of the round (see :func:`batch.build_batch`).
        merge_budget: Seconds each merge phase may take, counted from its
            own start, so a long gate never eats the next phase's time (a
            re-gate after a 30-minute gate must still merge). Used instead
            of ``deadline`` when given.
        tick: Called before each merge phase and after each gate, for the
            caller's watchdog and lease.
        derived: The plug-in's derived paths (Q2): a candidate whose
            conflicts are all in them is merged (:func:`batch.build_batch`).
        regenerate_base: Regenerates the derived paths on a commit alone,
            normally :meth:`gate.GateRunner.regenerate`. When a gate fails
            to regenerate a batch, the landing tip is regenerated alone
            with it: a failure there is the queue's error, an alert that
            bounces no one; otherwise the batch lands in order, and the
            candidate whose own regeneration fails is bounced as
            ``regeneration-failed``.
        repairs: The plug-in's repair rules (Q12).
        repair: Runs a repair rule on the landing tip:
            ``repair(base, index)``, normally :meth:`gate.GateRunner.repair`.
            A push refused by a hook or the remote (``outcome.refusal``,
            never a check's failure), whose output the first matching
            rule's pattern matches, runs that rule's repair once per
            landing tip, and the same candidates are gated again when it
            succeeds. Such a refusal is never ``red``. When the repair itself
            does not work, the round ends with an alert and nobody is judged.
            When it already ran on this tip and the push is still refused, a
            candidate may be the cause: the refusal is no verdict, handled
            as any (the batch split, a strike bouncing only after another
            landing), so no candidate can hold the others back for good.
        repairs_tried: Each rule's pattern and the landing tip its repair
            last ran on; the caller keeps it across rounds, so a repair that
            does not help runs again only once the landing tip has moved.
        checks: The plug-in's candidate checks (Q14), run on each merge
            (:func:`batch.build_batch`) and on the round's end judgement of
            what a candidate's batch-mates did.
        red_base: Checks a landing tip alone after a red or timed-out gate
            on it: ``red_base(base)`` is ``None`` when the tip is known
            green (it holds no fast-path landing the queue has not
            confirmed), and otherwise the check's outcome on the tip
            (normally the fast path's audit). Asked at most once per tip a
            round, and never after a landing in the round: that tip passed
            its gate. A red tip bounces nobody red; a tip that times out,
            or gives no answer, ends the round, bouncing no one.
        Others: as :func:`batch.build_batch`.

    Raises:
        LandingError: the landing tip cannot be fetched.
        batch.BatchError: the batch cannot be built (a queue error).
    """
    result = LandingResult()
    candidates = list(candidates)
    try:
        _land(result, checkout, gate, list(candidates), sessions, landing_branch, batch_max,
              cache_dir, strikes, remote, submodule_hosts, allow_file_urls, gate_identity,
              signer, deadline,
              diagnostics, merge_budget, tick or (lambda: None), derived, regenerate_base,
              tuple(repairs), repair, {} if repairs_tried is None else repairs_tried, checks,
              red_base)
    finally:
        result.settle(checkout, strikes, candidates, derived, checks)
    return result


def _land(
    result: LandingResult,
    checkout: Path,
    gate: Callable[[str, str], GateOutcome],
    candidates: list[Candidate],
    sessions: Mapping[str, str],
    landing_branch: str,
    batch_max: int,
    cache_dir: Path,
    strikes: Strikes,
    remote: str,
    submodule_hosts: Iterable[str],
    allow_file_urls: bool,
    gate_identity: tuple[int, tuple[int, ...]] | None,
    signer: "Signer | None",
    deadline: float | None,
    diagnostics: Sequence[str],
    merge_budget: float | None,
    tick: Callable[[], None],
    derived: DerivedSettings | None,
    regenerate_base: Callable[[str], GateOutcome] | None,
    repairs: tuple[RepairRule, ...],
    repair: Callable[[str, int], GateOutcome] | None,
    repairs_tried: dict[str, str],
    checks: CandidateChecks | None,
    red_base: Callable[[str], GateOutcome | None] | None = None,
) -> None:
    limit = batch_max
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
    # Set while a red batch lands one candidate at a time: those still to
    # go, each with the candidates its merge carried.
    in_order: list[list[Candidate]] | None = None
    regated = False
    # The blamed candidate's bounce, held until the re-gate without it
    # lands, and the red batch it was blamed in.
    provisional: Bounce | None = None
    blamed_in: Batch | None = None

    def groups_of(batch: Batch) -> list[list[Candidate]]:
        """Each merged candidate with the candidates its merge carried."""
        return [
            [by_snapshot[(m.branch, m.snapshot)]]
            + [by_snapshot[(c.branch, c.snapshot)] for c in batch.carried if c.merge == m.merge]
            for m in batch.merged
        ]

    def contains(snapshot: str, ancestor: str) -> bool:
        try:
            return gitcmd.run(checkout, "merge-base", "--is-ancestor", ancestor, snapshot,
                              timeout=60).returncode == 0
        except gitcmd.GitError:
            return True  # unknown: keep it out of the re-gate, for the next round

    base_checked: dict[str, GateOutcome] = {}
    # Each landing tip a red gate found red alone (red_base), and whether a
    # gate landed in the round: the tip it left passed that gate.
    red_tips: dict[str, GateOutcome | None] = {}
    tip_green = False

    def tip_is_red(base: str) -> GateOutcome | None:
        """After a red or timed-out gate on ``base``: ``None`` when
        ``base`` is known green, or is green alone; the outcome on it alone
        otherwise."""
        if red_base is None or tip_green:
            return None
        if base not in red_tips:
            tick()
            alone = red_base(base)
            tick()
            red_tips[base] = None if alone is None or alone.kind == CHECKED else alone
        return red_tips[base]
    def matching_rule(outcome: GateOutcome) -> int | None:
        """The first rule matching a push refusal's output (never a check's:
        a candidate's failing test may print the same words)."""
        if not outcome.refusal:
            return None
        text = "\n".join((*outcome.lines, *outcome.remote_lines, outcome.message))
        for index, rule in enumerate(repairs):
            if re.search(rule.pattern, text, re.MULTILINE):
                return index
        return None

    def base_check(base: str) -> GateOutcome | None:
        """How regenerating ``base`` alone went (once per base and round),
        or ``None`` when the caller gave no way to tell, and a failure
        counts as the candidates'. Only a definite answer is kept."""
        if regenerate_base is None:
            return None
        if base not in base_checked:
            tick()
            alone = regenerate_base(base)
            tick()
            if alone.kind not in (REGENERATED, REGEN_FAILED):
                return alone
            base_checked[base] = alone
        return base_checked[base]

    while True:
        if in_order is not None:
            if not in_order:
                return
            candidates, limit = in_order[0], 1
        tick()
        base = fetch_landing_tip(checkout, remote, landing_branch)
        batch = build_batch(
            checkout, base, candidates, sessions, landing_branch, limit, cache_dir,
            remote=remote, submodule_hosts=submodule_hosts, allow_file_urls=allow_file_urls,
            gate_identity=gate_identity, signer=signer, deadline=(time.monotonic() + merge_budget) if merge_budget is not None else deadline,
            derived=derived, checks=checks,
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
            return
        outcome = gate(batch.tip, base)
        tick()
        rule = (matching_rule(outcome)
                if outcome.kind not in (LANDED, LOST_RACE, QUEUE_ERROR) else None)
        if rule is not None:
            pattern = repairs[rule].pattern
            # The refusal is the infrastructure's: never red, and no
            # candidate is judged on it. A rule runs once per landing tip
            # (``repairs_tried`` carries that across rounds); a repair that
            # works is followed by one more gate of the same candidates.
            unjudged = GateOutcome(NO_VERDICT, "repair", outcome.message, lines=outcome.lines,
                                   remote_lines=outcome.remote_lines, hook=outcome.hook,
                                   log=outcome.log, tree=outcome.tree)
            if repair is not None and repairs_tried.get(pattern) != base:
                repairs_tried[pattern] = base
                fixed = repair(base, rule)
                tick()
                result.repairs.append((pattern, fixed.kind))
                if fixed.kind == REPAIRED:
                    result.gates += 1
                    continue  # the same candidates, gated once more
                # The repair itself cannot run: the infrastructure is broken,
                # and nobody is judged on it this round.
                result.gates += 1
                result.outcome = unjudged
                result.alerts.append(
                    f"the repair for {pattern!r} did not work ({fixed.kind} {fixed.detail}: "
                    f"{fixed.message}); nobody is judged on it, and the round ends")
                return
            if repair is None:
                result.gates += 1
                result.outcome = unjudged
                result.alerts.append(f"the push was refused with {pattern!r}, and no repair "
                                     "can run; nobody is judged on it, and the round ends")
                return
            # The repair has had its chance on this landing tip, and the push
            # is still refused: a candidate may be the cause. No verdict, as
            # any infrastructure failure: the batch is split, and a strike
            # bounces only after another landing, so a broken host still
            # bounces no one while a candidate's own refusal cannot hold
            # the others back. Counted below, as any gate.
            outcome = unjudged
        result.gated = batch
        result.outcome = outcome
        result.gates += 1
        merged = batch.merged

        if provisional is not None and outcome.kind not in (LANDED, LOST_RACE, QUEUE_ERROR):
            # The re-gate without the blamed candidate failed too, so the
            # diagnostics did not show who broke the batch (a compiler that
            # stops at its first error names the first importer it meets).
            # Nobody is bounced on that blame; the whole batch lands in
            # order, the blamed candidate in its arrival place.
            provisional = None
            in_order = groups_of(blamed_in)
            continue
        if outcome.kind == LANDED and provisional is not None:
            # The others are green together and landed: the blamed
            # candidate is red against what landed.
            result.bounces.append(provisional)
            provisional = None
        if outcome.kind == LANDED:
            tip_green = True
            snapshots = [m.snapshot for m in merged] + [c.snapshot for c in batch.carried]
            strikes.landed(snapshots)
            # The tip that landed: the batch tip, or the batch tip with its
            # derived paths regenerated (Q2).
            result.landed_tip = outcome.landed_tip or batch.tip
            result.landed += [(m.branch, m.snapshot) for m in merged] + [
                (c.branch, c.snapshot) for c in batch.carried
            ]
            if in_order is None:
                return
            in_order.pop(0)
            continue
        if outcome.kind == LOST_RACE:
            result.lost_races += 1
            if result.lost_races <= MAX_LOST_RACES:
                continue
            return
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
                # Its own reason, not red: no check failed (the owner's
                # decision of 2026-12-08, a deviation from policy §4).
                result.bounces.append(Bounce(single, NO_VERDICT_REASON, outcome, tip=batch.tip,
                                             base=base))
                if in_order is None:
                    return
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
                return
            # Give the others their turn, one by one.
            limit = 1
            candidates = singles_order()
            continue
        if outcome.kind == REGEN_FAILED:
            # The generator is in the merged tree, so a candidate may have
            # broken it; or it fails on the landing tip already.
            alone = base_check(base)
            if alone is not None and alone.kind == REGEN_FAILED:
                result.outcome = GateOutcome(
                    QUEUE_ERROR, "regenerate",
                    f"the derived paths cannot be regenerated on {landing_branch} "
                    f"({base[:12]}) itself", lines=alone.lines)
                result.alerts.append(
                    f"the derived paths cannot be regenerated on {landing_branch} at "
                    f"{base[:12]}, with no candidate merged: {alone.message}; nobody is "
                    "bounced")
                return
            if alone is not None and alone.kind != REGENERATED:
                # No answer (killed, timed out, no admission): nobody is
                # judged on it; the next round tries again.
                result.outcome = alone
                result.alerts.append(
                    f"a regeneration failed on the batch, and regenerating {landing_branch} "
                    f"at {base[:12]} alone gave no answer ({alone.kind} {alone.detail}: "
                    f"{alone.message}); nobody is bounced")
                return
            if len(merged) == 1:
                result.bounces.append(Bounce(merged[0], REGEN_FAILED, outcome, tip=batch.tip,
                                             base=base))
                if in_order is None:
                    return
                in_order.pop(0)
                continue
            in_order = groups_of(batch)
            continue
        alone = tip_is_red(base) if outcome.kind in (RED, TIMEOUT) else None

        def wait_on_tip() -> None:
            for group in groups_of(batch):
                result.waiting += [(c.branch, c.snapshot, base) for c in group]

        if alone is not None and alone.kind == TIMEOUT:
            # The landing tip times out alone: every gate on it would. No
            # verdict, and no strike, on anyone; the round ends.
            wait_on_tip()
            return
        if alone is not None and alone.kind != RED:
            # Whether the landing tip is red alone is unknown: nobody is
            # judged on it this round.
            result.alerts.append(
                f"a gate was {outcome.kind} on {landing_branch} at {base[:12]}, which holds a "
                f"fast-path landing no gate has passed, and checking it alone gave no answer "
                f"({alone.kind} {alone.detail}: {alone.message}); nobody is bounced")
            return
        if alone is not None:
            # The landing tip is red alone: red is no verdict on a
            # candidate. A batch lands in order, so one that fixes the tip
            # lands; the others wait.
            if len(merged) > 1:
                in_order = groups_of(batch)
                continue
            wait_on_tip()
            if in_order is None:
                return
            in_order.pop(0)
            continue
        if outcome.kind in (RED, TIMEOUT) and len(merged) == 1:
            single = merged[0]
            if outcome.kind == RED:
                result.bounces.append(Bounce(single, RED, outcome, tip=batch.tip, base=base))
            elif strikes.timed_out(single.snapshot):
                # Only a gate of one candidate says the candidate is slow.
                result.bounces.append(Bounce(single, "gate-timeout", outcome, tip=batch.tip,
                                                  base=base))
            if in_order is None:
                return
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
                    provisional = Bounce(culprit, RED, outcome, paths=tuple(sorted(found.paths)),
                                         tip=batch.tip, base=base)
                    blamed_in = batch
                    # The others, with what they carried; not one that
                    # contains the culprit's commits, which would bring
                    # them back. Those wait for the next round.
                    candidates = [c for group in groups_of(batch) for c in group
                                  if c.snapshot != culprit.snapshot
                                  and not contains(c.snapshot, culprit.snapshot)]
                    if not candidates:
                        # Nothing to re-gate it against: everyone else
                        # contains its commits. The batch lands in order.
                        provisional = None
                        in_order = groups_of(batch)
                        continue
                    # Room for each, since one the culprit carried merges on
                    # its own now and needs a slot; but never more than
                    # batch_max, which sizes the gate's memory. One left
                    # over waits for the next round.
                    limit = min(len(candidates), batch_max)
                    regated = True
                    continue
            in_order = groups_of(batch)
            continue
        # A queue error, or anything unknown: alert, bounce no one.
        result.alerts.append(f"gate {outcome.kind} ({outcome.detail}): {outcome.message}")
        return


__all__ = ["Bounce", "LandingError", "LandingResult", "MAX_LOST_RACES", "QUEUE_ERROR",
           "fetch_landing_tip", "land"]
