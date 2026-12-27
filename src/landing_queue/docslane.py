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

* **Only on a tip the queue made, and known green.** The landing tip must
  be the last one the queue pushed, and no landing that a gate has not
  passed (a fast-path or docs landing) may be on it unconfirmed. A tip a
  direct push made is not known to have passed anything. And a docs
  certificate vouches only for the docs: on a tip not known green, a
  failure the tip already had would later be held against the docs
  author's key (the separate review). The lane waits for a gate, or the
  tip's audit, to confirm the tip.
* Each waiting candidate is looked at in arrival order, and passed over,
  unbounced, unless:

  - its changes since its merge base with the landing tip are all in the
    docs paths;
  - it merges cleanly onto the landing tip, and **what the merge changes
    on the tip** is all in the docs paths and within the docs scope, none
    of it a file the plug-in is or runs, a symbolic link or a submodule.
    The merge, not the candidate's own diff, is what lands: git's merge
    follows renames, so an edit of a docs file the tip has since moved
    into the code would otherwise land as a code change (the separate
    review). A change outside the scope is one no docs certificate
    covers: it would land on whoever certified the docs as they were;
  - it did not already fail to land on the lane (its landing refused, say,
    by the pre-push gate): it goes to a batch instead, and its owner is
    told why;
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
from landing_queue.batch import BatchError, _merge_tree, merge_commit
from landing_queue.signing import Signer
from landing_queue.certificates import scoped_tree
from landing_queue.checks import CandidateChecks
from landing_queue.collect import Candidate
from landing_queue.fastpath import (
    FastLanding, FastResult, _platform, _verify, signed_claims,
)
from landing_queue.gate import LANDED, NOT_FAST, RED, REGEN_FAILED, GateOutcome
from landing_queue.landing import LandingError
from landing_queue.plugin import Plugin


#: How a docs-lane landing ends that its tree caused: refused by the
#: managed pre-push gate (red), or its derived paths regenerating to
#: something new, or failing to. The candidate then goes to a batch.
TREE_REFUSALS = frozenset({RED, NOT_FAST, REGEN_FAILED})


def try_docs_lane(
    checkout: Path,
    remote: str,
    landing_branch: str,
    landing_tip: Callable[[], str],
    queue_tip: str | None,
    tip_confirmed: bool,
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
    refused: frozenset[tuple[str, str]] = frozenset(),
    signer: Signer | None = None,
) -> FastResult:
    """Land at most one docs-only candidate; see the module notes.

    Args:
        queue_tip: The last landing tip the queue pushed, or ``None`` when
            it has pushed none it knows of.
        tip_confirmed: Whether that tip is known green: no fast-path or
            docs landing on it awaits a gate's confirmation, and it was not
            found red or timing out.
        refused: Candidates whose docs-lane landing failed before, as
            ``(branch, snapshot)``: they go to a batch.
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
    if base != queue_tip or not tip_confirmed:
        why = (f"the landing tip {base[:12]} is not one the queue pushed; the docs lane "
               "waits for a batch to land on it" if base != queue_tip else
               f"the landing tip {base[:12]} holds a landing no gate has passed yet; the "
               "docs lane waits until one does, or its audit passes")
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
        if (candidate.branch, candidate.snapshot) in refused:
            result.passed_over.append((candidate.branch, "its docs-lane landing failed "
                                                         "before; it waits for a batch"))
            continue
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
            # Signed and verified with the switch on, like every merge the
            # queue makes: the landing branch never moves to a commit the
            # queue did not make and sign.
            merge = merge_commit(checkout, base, candidate.snapshot, tree, candidate.branch,
                                 landing_branch, sessions.get(candidate.branch),
                                 signer=signer)
        except (gitcmd.GitError, BatchError) as error:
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
            why = (f"its docs-lane landing ended {outcome.kind} {outcome.detail}: "
                   f"{outcome.message}")
            result.passed_over.append((candidate.branch, why))
            if outcome.kind in TREE_REFUSALS:
                # Its own tree's doing: it goes to a batch from now on. A
                # lost race or the host's failure is tried again.
                result.refused.append((candidate.branch, candidate.snapshot, why))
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
        return _listed("it changes", outside, "outside the docs paths")
    try:
        merged = _merge_tree(checkout, base, snapshot)
        if merged.conflicts:
            return f"it does not merge cleanly onto the landing tip {base[:12]}"
        # What lands is the merge: judge its change to the tip, not the
        # candidate's own diff (a rename on the tip can carry a docs edit
        # into the code).
        landed = _changes(checkout, base, merged.tree)
    except gitcmd.GitError as error:
        return f"git failed on it: {error}"
    if not landed:
        return "its merge changes nothing on the landing tip"
    outside = sorted(path for path in landed if not lane.covers(path))
    if outside:
        return _listed("its merge onto the landing tip changes", outside,
                       "outside the docs paths")
    unscoped = sorted(path for path in landed if not lane.in_scope(path))
    if unscoped:
        return _listed("it changes", unscoped,
                       "outside the docs certificates' scope, which no certificate covers")
    special = sorted(path for path, modes in landed.items() if modes & {"120000", "160000"})
    if special:
        return _listed("it changes", special, "a symbolic link or a submodule")
    touched = sorted((changed | set(landed)) & protected)
    if touched:
        return (f"it changes {', '.join(touched)}, which the plug-in is or runs: only a "
                "batch's check may land that")
    try:
        scoped = scoped_tree(checkout, merged.tree, lane.scope)
        found = certnotes.scoped_records(checkout, scoped, lane.scope)
    except gitcmd.GitError as error:
        return f"git failed on it: {error}"
    signed = signed_claims(found.records, lane.certificate, public, waiting, "scoped docs")
    if isinstance(signed, str):
        return signed
    return merged.tree, scoped, signed


def _changes(checkout: Path, base: str, tree: str) -> dict[str, set[str]]:
    """Each path that differs between ``base`` and ``tree``, with its old
    and new modes (``git diff --raw``; a path absent on one side has mode
    ``000000`` there). No rename detection: a rename is a deletion and an
    addition, each path judged on its own.

    Raises:
        gitcmd.GitError: git failed.
    """
    done = gitcmd.run(checkout, "diff", "--raw", "-z", "--no-renames", "--no-abbrev",
                      base, tree)
    if done.returncode != 0:
        raise gitcmd.GitError(f"git diff {base[:12]} {tree[:12]} failed: "
                              f"{gitcmd.text(done.stderr)}")
    fields = done.stdout.split(b"\0")
    changes: dict[str, set[str]] = {}
    # Each entry is ":<old mode> <new mode> <old id> <new id> <status>",
    # then its path, as separate NUL-terminated fields.
    for index in range(0, len(fields) - 1, 2):
        meta = fields[index].decode("ascii", "replace")
        if not meta.startswith(":"):
            break
        old_mode, new_mode = meta[1:].split(" ")[:2]
        path = fields[index + 1].decode("utf-8", "surrogateescape")
        changes[path] = {old_mode, new_mode}
    return changes


def _listed(before: str, paths: list[str], after: str) -> str:
    more = f" and {len(paths) - 3} more" if len(paths) > 3 else ""
    return f"{before} {', '.join(paths[:3])}{more}, {after}"


__all__ = ["TREE_REFUSALS", "try_docs_lane"]
