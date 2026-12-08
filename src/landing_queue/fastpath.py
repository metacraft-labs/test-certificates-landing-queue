"""The certificate fast path: landing a candidate its owner certified,
without running its checks.

A test certificate binds content, not a commit: one issued for a tree
covers every commit that records that tree. So the queue can skip the
check for a candidate ``B`` exactly when the tree it would land is a tree
the owner already certified. That holds when:

1. **``B`` contains the landing tip ``A``.** The queue's ``--no-ff`` merge of
   ``B`` onto ``A`` then records exactly ``B``'s tree. The owner gets there
   by merging the landing branch into theirs, running the checks locally,
   and pushing the certificate with the branch.
2. **A valid certificate covers ``B``'s tree**, for the plug-in's
   ``gate.certificate`` target. The plug-in's verifier decides
   (``gate.verify``), against the queue's own registered-key store.

How one round tries it (:func:`try_fast_path`), before it builds a batch:

* The certificate notes are fetched from the remote: notes are not fetched
  by default, and a fetch missed would read as "no certificate".
* Each waiting candidate is looked at in arrival order. One that does not
  contain the landing tip, or whose tree's note holds no whole-tree
  record signed by a key active in the queue's store, is passed over:
  nothing else is spent on it.
* For the first that remains, a step under the wrap checks ``B`` out with
  its siblings at its pins (:meth:`gate.GateRunner.prepare`). The queue
  then makes the gate checkout's notes ref hold only the whole-tree
  records on ``B``'s tree (:mod:`landing_queue.certnotes`), and runs the
  verifier itself, from the plug-in's own revision, in the candidate
  checks' repository (:mod:`landing_queue.checks`). The verifier is
  therefore the landing tip's, never the candidate's.
* The verifier prints JSON. The certificate target must be in its
  ``skip`` list: either a top-level ``skip``, or the ``skip`` of every
  entry of a ``platforms`` list (``reprobuild.ci-plan.v2`` has the latter).
  Its exit status is not read: a plan is printed for any verdict.
* When covered, the queue lands the merge in one step under the wrap and
  the hold (:meth:`gate.GateRunner.land_verified`): the derived paths must
  regenerate to nothing new, and the push runs the managed pre-push gate.

At most one candidate lands this way a round: landing moves the tip, so no
other candidate contains it any more. Nothing here bounces anyone: a
candidate that is not eligible, or loses eligibility, waits for a batch.

Who may sign is the operator's decision of 2026-12-04 (option (c)):
session keys, enrolled at registration (:mod:`landing_queue.keystore`),
checked afterwards by a sampled audit (:func:`audit_one`) that runs the
check on a fast-path landing and revokes the keys behind one that fails.
"""

from __future__ import annotations

import json
import random
import subprocess
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from landing_queue import certnotes, gitcmd, keystore
from landing_queue.batch import merge_commit
from landing_queue.checks import CandidateChecks, CheckError
from landing_queue.collect import Candidate
from landing_queue.gate import CHECKED, LANDED, PREPARED, RED, GateOutcome, GateSettings
from landing_queue.landing import LandingError

#: How long the verifier may run, in seconds, and how much of its output
#: is read.
VERIFY_TIMEOUT = 600.0
VERIFY_OUTPUT = 4 * 1024 * 1024

#: The verifier's placeholders.
PLACEHOLDERS = ("base", "keys", "checkout")


@dataclass(frozen=True)
class FastLanding:
    """A candidate the fast path landed.

    Attributes:
        branch, snapshot: The candidate.
        merge: The merge commit that landed it.
        key_ids: The active keys that signed its tree's whole-tree records.
        key_class: ``session`` when any of them is a session key, else
            ``protected``: the weakest assurance the landing rests on.
        sampled: Whether the audit re-checks it.
    """

    branch: str
    snapshot: str
    merge: str
    key_ids: tuple[str, ...]
    key_class: str
    sampled: bool


@dataclass
class FastResult:
    """What one round's try did.

    Attributes:
        landed: The landing, or ``None``.
        passed_over: Candidates looked at and left for a batch, each with
            why, for the log.
        alerts: The queue's own errors: notes that cannot be fetched, a key
            store that cannot be read, a verifier that gives no answer.
        steps: The gate steps run (prepare and landing), for the metrics.
    """

    landed: FastLanding | None = None
    passed_over: list[tuple[str, str]] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    steps: int = 0


def covered(output: bytes, target: str) -> tuple[bool, str]:
    """Whether a verifier's JSON output lists ``target`` as covered.

    Returns the answer and, when it is no, why.
    """
    try:
        plan = json.loads(output.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return False, f"the verifier printed no JSON: {error}"
    if not isinstance(plan, dict):
        return False, "the verifier's JSON is not an object"
    if "skip" in plan:
        skip = plan["skip"]
        if not isinstance(skip, list):
            return False, "the verifier's skip is not a list"
        return (target in skip), f"{target!r} is not in the verifier's skip set"
    platforms = plan.get("platforms")
    if not isinstance(platforms, list) or not platforms:
        return False, "the verifier's JSON has neither a skip set nor platforms"
    for entry in platforms:
        skip = entry.get("skip") if isinstance(entry, dict) else None
        if not isinstance(skip, list) or target not in skip:
            name = entry.get("platform") if isinstance(entry, dict) else None
            return False, f"{target!r} is not in the skip set for platform {name!r}"
    return True, ""


def signing_keys(records: Sequence[str]) -> tuple[str, ...]:
    """The ``key_id`` each record names, in order, once each."""
    keys: list[str] = []
    for record in records:
        try:
            key_id = tomllib.loads(record).get("certificate", {}).get("key_id")
        except tomllib.TOMLDecodeError:
            continue
        if isinstance(key_id, str) and key_id not in keys:
            keys.append(key_id)
    return tuple(keys)


def try_fast_path(
    checkout: Path,
    remote: str,
    landing_branch: str,
    landing_tip: Callable[[], str],
    candidates: Sequence[Candidate],
    sessions: Mapping[str, str],
    settings: GateSettings,
    keys_path: Path,
    checks: CandidateChecks,
    prepare: Callable[[str, str], GateOutcome],
    land: Callable[[str, str], GateOutcome],
    sample: Callable[[], float] = random.random,
) -> FastResult:
    """Land at most one candidate on the fast path; see the module notes.

    Args:
        checkout: The gate checkout.
        remote: Its remote for the landing repository.
        landing_tip: Fetches the landing tip ``A``.
        candidates: The round's candidates, in arrival order.
        sessions: Each branch's registered session, for the merge message.
        settings: The plug-in's gate settings: ``verify``, ``certificate``
            and ``audit_rate``.
        keys_path: The queue's registered-key store.
        checks: The round's candidate checks' repository, at the plug-in's
            revision, where the verifier runs.
        prepare: Runs a prepare step, normally :meth:`gate.GateRunner.prepare`.
        land: Runs a verified landing, normally
            :meth:`gate.GateRunner.land_verified` (wrapped by the caller,
            which keeps the batch in flight).
        sample: Draws a number in [0, 1) for the audit's sampling.
    """
    result = FastResult()
    if settings.verify is None or settings.certificate is None or not candidates:
        return result
    try:
        active = {key.key_id: key for key in keystore.load_keys(keys_path)
                  if key.status == "active"}
    except keystore.KeyStoreError as error:
        result.alerts.append(f"the fast path is off: {error}")
        return result
    if not active:
        return result
    try:
        base = landing_tip()
        certnotes.fetch(checkout, remote)
    except (gitcmd.GitError, LandingError) as error:
        result.alerts.append(f"the fast path cannot read the remote: {error}")
        return result
    for candidate in candidates:
        why = _ineligible(checkout, base, candidate, active)
        if isinstance(why, str):
            result.passed_over.append((candidate.branch, why))
            continue
        tree, records, keys = why
        verdict = _verify(checkout, base, candidate, tree, records, settings, keys_path, checks,
                          prepare, result)
        if verdict is None:
            return result  # the queue's error; alerted, nobody else tried
        if verdict is not True:
            result.passed_over.append((candidate.branch, verdict))
            continue
        try:
            merge = merge_commit(checkout, base, candidate.snapshot, tree, candidate.branch,
                                 landing_branch, sessions.get(candidate.branch))
        except gitcmd.GitError as error:
            result.alerts.append(f"the fast path cannot merge {candidate.branch}: {error}")
            return result
        result.steps += 1
        outcome = land(merge, base)
        if outcome.kind != LANDED:
            result.passed_over.append(
                (candidate.branch, f"its fast-path landing ended {outcome.kind} "
                                   f"{outcome.detail}: {outcome.message}"))
            return result  # one try a round: the tip, or the host, changed
        key_class = "session" if any(active[k].key_class == "session" for k in keys) \
            else "protected"
        result.landed = FastLanding(candidate.branch, candidate.snapshot,
                                    outcome.landed_tip or merge, keys, key_class,
                                    sample() < settings.audit_rate)
        return result
    return result


def _ineligible(checkout: Path, base: str, candidate: Candidate,
                active: Mapping[str, keystore.RegisteredKey]
                ) -> str | tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Why the candidate cannot take the fast path, cheaply, before any
    step runs; or its tree, its whole-tree records and the active keys
    that signed them."""
    snapshot = candidate.snapshot
    try:
        if snapshot == base or gitcmd.run(checkout, "merge-base", "--is-ancestor", base,
                                          snapshot).returncode != 0:
            return f"it does not contain the landing tip {base[:12]}"
        tree = gitcmd.git(checkout, "rev-parse", f"{snapshot}^{{tree}}")
        found = certnotes.whole_tree_records(checkout, tree)
    except gitcmd.GitError as error:
        return f"git failed on it: {error}"
    if not found.records:
        return "no whole-tree certificate is attached to its tree"
    keys = tuple(key for key in signing_keys(found.records) if key in active)
    if not keys:
        return "no certificate on its tree is signed by a key active in the queue's store"
    return tree, found.records, keys


def _verify(checkout: Path, base: str, candidate: Candidate, tree: str,
            records: tuple[str, ...], settings: GateSettings, keys_path: Path,
            checks: CandidateChecks, prepare: Callable[[str, str], GateOutcome],
            result: FastResult) -> bool | str | None:
    """True when the verifier finds the candidate's tree covered; why not,
    when it does not; ``None`` when the verifier, or the queue, failed."""
    result.steps += 1
    prepared = prepare(candidate.snapshot, base)
    if prepared.kind != PREPARED:
        return (f"it could not be checked out with its siblings ({prepared.kind} "
                f"{prepared.detail}: {prepared.message})")
    values = {"base": base, "keys": str(keys_path), "checkout": str(checkout)}
    argv = [_substitute(argument, values) for argument in settings.verify or ()]
    try:
        certnotes.publish(checkout, tree, records)
        try:
            _status, output, errors = checks.run_at_revision("verify", argv, VERIFY_TIMEOUT,
                                                             VERIFY_OUTPUT)
        finally:
            certnotes.publish(checkout, tree, ())
    except (gitcmd.GitError, CheckError, OSError) as error:
        result.alerts.append(f"the fast path's verifier cannot run: {error}")
        return None
    except subprocess.TimeoutExpired:
        result.alerts.append(f"the fast path's verifier ran longer than {VERIFY_TIMEOUT:g} s")
        return None
    answer, why = covered(output, settings.certificate or "")
    if answer:
        return True
    if why.startswith("the verifier printed no JSON") or "neither a skip set" in why:
        tail = gitcmd.text(errors).strip().splitlines()[-3:]
        result.alerts.append(f"the fast path's verifier gave no plan: {why}"
                             + (f" ({' / '.join(tail)})" if tail else ""))
        return None
    return why


def _substitute(argument: str, values: Mapping[str, str]) -> str:
    for name in PLACEHOLDERS:
        argument = argument.replace("{" + name + "}", values[name])
    return argument


@dataclass(frozen=True)
class AuditResult:
    """What one audit did.

    Attributes:
        merge: The fast-path landing audited.
        outcome: The check's outcome: :data:`gate.CHECKED`, ``red``, or no
            answer (the landing stays to be audited).
        revoked: The keys revoked for it.
    """

    merge: str
    outcome: GateOutcome
    revoked: tuple[str, ...] = ()


def audit_one(pending: list[dict], audit: Callable[[str], GateOutcome], keys_path: Path,
              now: datetime) -> AuditResult | None:
    """Audit the oldest sampled fast-path landing in ``pending`` (each a
    dict with ``merge`` and ``key_ids``), and drop it when the check gave
    an answer.

    A red check revokes every key behind the landing in the queue's store:
    the landing rested on their claim, and that claim was false. A key so
    revoked stops every later fast-path landing that relies on it.

    Raises:
        keystore.KeyStoreError: a key could not be revoked (the landing
            stays pending, so the audit is tried again).
    """
    if not pending:
        return None
    item = pending[0]
    outcome = audit(item["merge"])
    if outcome.kind == CHECKED:
        pending.pop(0)
        return AuditResult(item["merge"], outcome)
    if outcome.kind != RED:
        return AuditResult(item["merge"], outcome)
    revoked = []
    for key_id in item.get("key_ids", []):
        if keystore.revoke(keys_path, key_id,
                           f"the audit of the fast-path landing {item['merge']} failed its "
                           "check", now) is not None:
            revoked.append(key_id)
    pending.pop(0)
    return AuditResult(item["merge"], outcome, tuple(revoked))


__all__ = ["AuditResult", "FastLanding", "FastResult", "PLACEHOLDERS", "audit_one", "covered",
           "signing_keys", "try_fast_path"]
