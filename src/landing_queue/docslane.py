"""The docs lane: landing a docs-only candidate without a batch.

A candidate that changes only documentation need not wait for a batch and
its check, when its owner certified the documentation it would land. The
plug-in's ``[docs_lane]`` table names the docs paths, the scope of a docs
certificate (the paths its ``docs`` check set reads) and that certificate's
target. The lane is on only when the plug-in also declares the inputs of
its derived paths, none of them a docs path (the plug-in's load check), and
sets a verifier (``gate.verify``): a docs-only change then provably leaves
the derived paths as they are, and the verifier can judge its certificate.

How one round tries it (:func:`try_docs_lane`), after the fast path and
before the batch:

* **Only on a tip the queue made.** The landing tip must be the last one
  the queue pushed: a batch, a fast-path landing or a docs landing. A tip
  a direct push made is not known to have passed anything, so the lane
  waits for a batch to land on top of it.
* Each waiting candidate is looked at in arrival order, and passed over,
  unbounced, unless:

  - its changes since its merge base with the landing tip are all in the
    docs paths, and none is a file the plug-in is or runs;
  - it merges cleanly onto the landing tip;
  - the scoped tree of that merge, for the docs scope (Content-Id §4.1),
    has a note holding a record that claims it, says the docs target
    passed, and whose signature the queue verifies with an active key
    not held, as the fast path does (:func:`fastpath.signed_claims`).
    A certificate is keyed by the scoped tree it names (Transport §3), so
    one issued before the merge still covers the merge only when the merge
    leaves the docs content as the owner certified it: a candidate whose
    docs changed in the merge (another landing touched the same docs)
    finds none, and waits for a batch.

* For the first that remains, a step under the wrap checks the merge out
  (:meth:`gate.GateRunner.prepare`); the queue publishes the records on
  the scoped tree, and runs the verifier from the plug-in's own revision,
  as the fast path does. It must find the docs target covered.
* The queue lands the merge in one step under the wrap and the hold
  (:meth:`gate.GateRunner.land_verified`): the derived paths regenerate to
  nothing new, and the push runs the managed pre-push gate.

At most one candidate lands this way a round. Each docs certificate covers
the docs scope as a whole, so a second, independent docs candidate's
certificate does not cover the tip the first one leaves: it is tried on
that tip in the next round, where its owner's certificate must cover the
docs content as it then is.

The tip a docs landing leaves is not a tip a gate passed, so the run loop
treats it as it treats a fast-path landing's (:mod:`landing_queue.fastpath`):
its keys are held while it awaits an audit, and a red gate on it checks the
tip alone before bouncing anyone.

See the test-certificates standard,
https://github.com/metacraft-labs/test-certificates-spec (Standard.md
§3.2.1, Content-Id.md §4.1, Transport.md §3).
"""

from __future__ import annotations

import random
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from landing_queue import certnotes, gitcmd, keystore, signatures
from landing_queue.batch import _merge_tree, merge_commit
from landing_queue.certificates import scoped_tree
from landing_queue.checks import CandidateChecks
from landing_queue.collect import Candidate
from landing_queue.fastpath import (
    FastLanding, FastResult, _platform, _verify, signed_claims,
)
from landing_queue.gate import LANDED, GateOutcome
from landing_queue.landing import LandingError
from landing_queue.plugin import Plugin


def try_docs_lane(
    checkout: Path,
    remote: str,
    landing_branch: str,
    landing_tip: Callable[[], str],
    queue_tip: str | None,
    candidates: Sequence[Candidate],
    sessions: Mapping[str, str],
    plugin: Plugin,
    keys_path: Path,
    checks: CandidateChecks,
    prepare: Callable[[str, str], GateOutcome],
    land: Callable[[str, str, Mapping[str, str]], GateOutcome],
    sample: Callable[[], float] = random.random,
    protected: frozenset[str] = frozenset(),
    held: frozenset[str] = frozenset(),
) -> FastResult:
    """Land at most one docs-only candidate; see the module notes.

    Args:
        queue_tip: The last landing tip the queue pushed, or ``None`` when
            it has pushed none it knows of.
        plugin: The plug-in: its ``docs_lane``, ``derived`` and ``gate``.
        Others: as :func:`fastpath.try_fast_path`.
    """
    result = FastResult()
    lane = plugin.docs_lane
    if not plugin.docs_lane_on or not candidates:
        return result
    try:
        active = {key.key_id: key for key in keystore.load_keys(keys_path)
                  if key.status == "active"}
    except keystore.KeyStoreError as error:
        result.alerts.append(f"the docs lane is off: {error}")
        return result
    if not active:
        return result
    try:
        base = landing_tip()
    except LandingError as error:
        result.alerts.append(f"the docs lane cannot read the remote: {error}")
        return result
    if base != queue_tip:
        why = (f"the landing tip {base[:12]} is not one the queue pushed; the docs lane "
               "waits for a batch to land on it")
        result.passed_over += [(candidate.branch, why) for candidate in candidates]
        return result
    try:
        certnotes.fetch(checkout, remote)
    except gitcmd.GitError as error:
        result.alerts.append(f"the docs lane cannot read the remote: {error}")
        return result
    public = {key_id: key.public_key for key_id, key in active.items() if key_id not in held}
    waiting = {key_id: key.public_key for key_id, key in active.items() if key_id in held}
    for candidate in candidates:
        try:
            why = _ineligible(checkout, base, candidate, plugin, public, waiting, protected)
        except signatures.SignatureError as error:
            result.alerts.append(f"the docs lane is off: {error}")
            return result
        if isinstance(why, str):
            result.passed_over.append((candidate.branch, why))
            continue
        tree, scoped, signed = why
        try:
            merge = merge_commit(checkout, base, candidate.snapshot, tree, candidate.branch,
                                 landing_branch, sessions.get(candidate.branch))
        except gitcmd.GitError as error:
            result.alerts.append(f"the docs lane cannot merge {candidate.branch}: {error}")
            return result
        records = tuple(record for record, _ in signed)
        verdict = _verify(checkout, base, candidate, scoped, records, plugin.gate, keys_path,
                          checks, prepare, result, commit=merge, target=lane.certificate)
        if verdict is None:
            return result  # the queue's error; alerted, nobody else tried
        if isinstance(verdict, str):
            result.passed_over.append((candidate.branch, verdict))
            continue
        keys = tuple(dict.fromkeys(key for _, key in signed))
        if isinstance(verdict, frozenset):
            # As on the fast path: only claims for a platform the verifier
            # judged stand behind the landing.
            keys = tuple(dict.fromkeys(key for record, key in signed
                                       if _platform(record) in verdict))
            if not keys:
                result.passed_over.append(
                    (candidate.branch, "no verified docs claim is for a platform the "
                                       f"verifier judged ({', '.join(sorted(verdict))})"))
                continue
        key_class = "session" if any(active[k].key_class == "session" for k in keys) \
            else "protected"
        sampled = sample() < plugin.gate.audit_rate
        facts = {"fast_branch": candidate.branch, "fast_snapshot": candidate.snapshot,
                 "fast_key_class": key_class, "fast_key_ids": ",".join(keys),
                 "fast_sampled": "1" if sampled else "0", "fast_lane": "docs"}
        result.steps += 1
        outcome = land(merge, base, facts)
        if outcome.kind != LANDED:
            result.passed_over.append(
                (candidate.branch, f"its docs-lane landing ended {outcome.kind} "
                                   f"{outcome.detail}: {outcome.message}"))
            return result  # one try a round: the tip, or the host, changed
        result.landed = FastLanding(candidate.branch, candidate.snapshot,
                                    outcome.landed_tip or merge, keys, key_class, sampled,
                                    lane="docs")
        return result
    return result


def _ineligible(checkout: Path, base: str, candidate: Candidate, plugin: Plugin,
                public: Mapping[str, str], waiting: Mapping[str, str],
                protected: frozenset[str]
                ) -> str | tuple[str, str, tuple[tuple[str, str], ...]]:
    """Why the candidate cannot take the docs lane, cheaply, before any
    step runs; or the tree of its merge onto ``base``, that tree's scoped
    tree, and each docs record on it whose signature verifies, with its
    key.

    Raises:
        signatures.SignatureError: signatures cannot be checked here.
    """
    lane = plugin.docs_lane
    snapshot = candidate.snapshot
    try:
        merge_base = gitcmd.run(checkout, "merge-base", base, snapshot)
        if merge_base.returncode != 0:
            return f"it shares no history with the landing tip {base[:12]}"
        changed = set(gitcmd.git(checkout, "diff", "--name-only", "--no-renames", "-z",
                                 gitcmd.text(merge_base.stdout), snapshot).split("\0")) - {""}
    except gitcmd.GitError as error:
        return f"git failed on it: {error}"
    if not changed:
        return "it changes nothing the landing tip lacks"
    outside = sorted(path for path in changed if not lane.covers(path))
    if outside:
        return (f"it changes {', '.join(outside[:3])}"
                + (f" and {len(outside) - 3} more" if len(outside) > 3 else "")
                + ", outside the docs paths")
    touched = sorted(changed & protected)
    if touched:
        return (f"it changes {', '.join(touched)}, which the plug-in is or runs: only a "
                "batch's check may land that")
    try:
        merged = _merge_tree(checkout, base, snapshot)
        if merged.conflicts:
            return f"it does not merge cleanly onto the landing tip {base[:12]}"
        scoped = scoped_tree(checkout, merged.tree, lane.scope)
        found = certnotes.scoped_records(checkout, scoped, lane.scope)
    except gitcmd.GitError as error:
        return f"git failed on it: {error}"
    signed = signed_claims(found.records, lane.certificate, public, waiting, "scoped docs")
    if isinstance(signed, str):
        return signed
    return merged.tree, scoped, signed


__all__ = ["try_docs_lane"]
