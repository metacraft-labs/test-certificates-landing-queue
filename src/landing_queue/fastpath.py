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
  checks' repository (:mod:`landing_queue.checks`). The verifier program
  is therefore the landing tip's, never the candidate's. What it reads is
  the candidate's checkout (``{checkout}``), so the contract a verifier
  keeps is: treat the checkout as data, never run anything from it, and
  take the policy that decides coverage from ``{base}``, the landing tip,
  never from the candidate's tree.
* Only records whose signatures verify against a key active in the
  queue's store count (:mod:`landing_queue.signatures`): they are the
  only ones the verifier is shown, and their keys are the landing's, the
  ones a failed audit revokes. A record's ``key_id`` alone is a claim.
* A candidate that changes the plug-in file, or a file in the repository
  a plug-in command names, goes to a batch: a self-certified tree must not
  change what judges the landings after it. A key behind a landing that
  awaits its audit lands nothing more until it is audited.
* The verifier prints JSON. The certificate target must be in its
  ``skip`` list: either a top-level ``skip``, or the ``skip`` of every
  entry of a ``platforms`` list.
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
The audit runs the check of the plug-in the landing carries, so a later
plug-in cannot turn an honest key's tree into a failure; the wrap that
confines it is the current plug-in's. A landing the audit gave
up on with the host failing (parked) keeps its keys held until the
operator's ``landing-queue fast-release`` (:func:`request_release`).

A fast-path landing is also the one tree on the landing tip no gate
passed, so the run loop does not take the tip as green while it holds one:
a red or timed-out gate on it first checks the tip alone
(:func:`landing.land`'s ``red_base``). A red tip bounces nobody and revokes
the keys behind it; one that times out judges nobody and holds them.
"""

from __future__ import annotations

import json
import os
import posixpath
import random
import re
import subprocess
import tempfile
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from landing_queue import certnotes, gitcmd, keystore, signatures
from landing_queue.batch import BatchError, merge_commit
from landing_queue.signing import Signer
from landing_queue.checks import CandidateChecks, CheckError
from landing_queue.collect import Candidate
from landing_queue.gate import (
    CHECKED, LANDED, NO_VERDICT, PREPARED, RED, GateOutcome, GateSettings,
)
from landing_queue.landing import LandingError

#: How long the verifier may run, in seconds, and how much of its output
#: is read.
VERIFY_TIMEOUT = 600.0
VERIFY_OUTPUT = 4 * 1024 * 1024

#: The verifier's placeholders.
PLACEHOLDERS = ("base", "keys", "checkout")

#: The plug-in file, which a fast-path candidate may never change.
PLUGIN_FILE = ".landing-queue.toml"

#: How many idle rounds an audit may end with no answer before the landing
#: is given up on: its keys are revoked, with an alert.
AUDIT_TRIES = 3

#: The most records on one tree whose signatures are checked in a round: a
#: note stuffed with records under an enrolled key id must not cost the
#: queue a signature check for each, every round.
MAX_RECORDS = 16

#: How many audits of one landing may end in the host's failure before it
#: is no longer audited: its keys stay held, for the operator.
HOST_TRIES = 10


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
        lane: ``fast`` (the certificate fast path) or ``docs`` (the docs
            lane, :mod:`landing_queue.docslane`).
    """

    branch: str
    snapshot: str
    merge: str
    key_ids: tuple[str, ...]
    key_class: str
    sampled: bool
    lane: str = "fast"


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
        refused: Candidates whose landing step failed, with why, as
            ``(branch, snapshot, why)`` (the docs lane: they go to a batch
            from then on, and their owners are told).
    """

    landed: FastLanding | None = None
    passed_over: list[tuple[str, str]] = field(default_factory=list)
    refused: list[tuple[str, str, str]] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    steps: int = 0


def judged_platforms(output: bytes) -> frozenset[str] | None:
    """The platforms a verifier's plan judged (its ``platforms`` entries),
    or ``None`` when it names none (a top-level ``skip``)."""
    try:
        plan = json.loads(output.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    platforms = plan.get("platforms") if isinstance(plan, dict) and "skip" not in plan \
        else None
    if not isinstance(platforms, list):
        return None
    return frozenset(entry["platform"] for entry in platforms
                     if isinstance(entry, dict) and isinstance(entry.get("platform"), str))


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
    land: Callable[[str, str, Mapping[str, str]], GateOutcome],
    sample: Callable[[], float] = random.random,
    protected: frozenset[str] = frozenset({PLUGIN_FILE}),
    held: frozenset[str] = frozenset(),
    signer: Signer | None = None,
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
        land: Runs a verified landing, ``land(merge, base, facts)``,
            normally :meth:`gate.GateRunner.land_verified` wrapped by the
            caller, which keeps the landing in flight with ``facts`` (its
            branch, snapshot, keys, key class and whether it is sampled),
            so a settle after a crash still records and audits it.
        sample: Draws a number in [0, 1) for the audit's sampling.
        protected: Paths a fast-path candidate may not change: the plug-in
            file, and the files in the repository its commands run
            (:func:`plugin_paths`). A candidate changing one goes to a
            batch, where the check runs: a self-certified tree must not
            change the verifier, the audit or the check that judge the
            landings after it.
        held: Keys behind a fast-path landing that awaits its audit. They
            land nothing more on the fast path until it is audited, so a
            key whose claims are false cannot keep landing while the queue
            is too busy to audit (an external review).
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
    public = {key_id: key.public_key for key_id, key in active.items() if key_id not in held}
    waiting = {key_id: key.public_key for key_id, key in active.items() if key_id in held}
    for candidate in candidates:
        try:
            why = _ineligible(checkout, base, candidate, public, protected, waiting,
                              settings.certificate)
        except signatures.SignatureError as error:
            result.alerts.append(f"the fast path is off: {error}")
            return result
        if isinstance(why, str):
            result.passed_over.append((candidate.branch, why))
            continue
        tree, signed = why
        records = tuple(record for record, _ in signed)
        keys = tuple(dict.fromkeys(key for _, key in signed))
        verdict = _verify(checkout, base, candidate, tree, records, settings, keys_path, checks,
                          prepare, result)
        if verdict is None:
            return result  # the queue's error; alerted, nobody else tried
        if isinstance(verdict, str):
            result.passed_over.append((candidate.branch, verdict))
            continue
        if isinstance(verdict, frozenset):
            # Only claims for a platform the verifier judged stand behind
            # the landing: a key's honest claim for another platform is no
            # claim about the gate host's check (the separate review).
            # The pairs are the signatures _ineligible verified: no record
            # is checked twice.
            keys = tuple(dict.fromkeys(key for record, key in signed
                                       if _platform(record) in verdict))
            if not keys:
                result.passed_over.append(
                    (candidate.branch, "no verified claim is for a platform the verifier "
                                       f"judged ({', '.join(sorted(verdict))})"))
                continue
        try:
            # Signed and verified with the switch on, like every merge the
            # queue makes: the landing branch never moves to a commit the
            # queue did not make and sign.
            merge = merge_commit(checkout, base, candidate.snapshot, tree, candidate.branch,
                                 landing_branch, sessions.get(candidate.branch),
                                 signer=signer)
        except (gitcmd.GitError, BatchError) as error:
            result.alerts.append(f"the fast path cannot merge {candidate.branch}: {error}")
            return result
        key_class = "session" if any(active[k].key_class == "session" for k in keys) \
            else "protected"
        sampled = sample() < settings.audit_rate
        facts = {"fast_branch": candidate.branch, "fast_snapshot": candidate.snapshot,
                 "fast_key_class": key_class, "fast_key_ids": ",".join(keys),
                 "fast_sampled": "1" if sampled else "0"}
        result.steps += 1
        outcome = land(merge, base, facts)
        if outcome.kind != LANDED:
            result.passed_over.append(
                (candidate.branch, f"its fast-path landing ended {outcome.kind} "
                                   f"{outcome.detail}: {outcome.message}"))
            return result  # one try a round: the tip, or the host, changed
        result.landed = FastLanding(candidate.branch, candidate.snapshot,
                                    outcome.landed_tip or merge, keys, key_class, sampled)
        return result
    return result


def _ineligible(checkout: Path, base: str, candidate: Candidate, public: Mapping[str, str],
                protected: frozenset[str], waiting: Mapping[str, str] | None = None,
                target: str | None = None
                ) -> str | tuple[str, tuple[tuple[str, str], ...]]:
    """Why the candidate cannot take the fast path, cheaply, before any
    step runs; or its tree, and each whole-tree record on it whose
    signature verifies against the queue's active keys, with that key.

    Only verified records count: a record's ``key_id`` is a claim, and the
    keys behind a landing are the ones the audit revokes.

    Raises:
        signatures.SignatureError: signatures cannot be checked here.
    """
    snapshot = candidate.snapshot
    try:
        if snapshot == base or gitcmd.run(checkout, "merge-base", "--is-ancestor", base,
                                          snapshot).returncode != 0:
            return f"it does not contain the landing tip {base[:12]}"
        changed = set(gitcmd.git(checkout, "diff", "--name-only", "--no-renames", "-z",
                                 base, snapshot).split("\0")) - {""}
        tree = gitcmd.git(checkout, "rev-parse", f"{snapshot}^{{tree}}")
        found = certnotes.whole_tree_records(checkout, tree)
    except gitcmd.GitError as error:
        return f"git failed on it: {error}"
    touched = sorted(changed & protected)
    if touched:
        return (f"it changes {', '.join(touched)}, which the plug-in is or runs: only a "
                "batch's check may land that")
    signed = signed_claims(found.records, target, public, waiting or {}, "whole-tree")
    if isinstance(signed, str):
        return signed
    return tree, tuple(signed)


def signed_claims(records: Sequence[str], target: str | None, public: Mapping[str, str],
                  waiting: Mapping[str, str], kind: str) -> str | tuple[tuple[str, str], ...]:
    """Each of ``records`` (already tied to the content the landing would
    have) that says ``target`` passed and whose signature verifies with an
    active key not held, with that key; or why there is none.

    Only records that could cover the landing count: they name the target
    and say passed. Another target's record, or a failed one, is not a
    claim the landing rests on, and its signer must not answer for the
    landing in the audit (the separate review). The signature budget
    (:data:`MAX_RECORDS`) is spent only on records naming a key the store
    holds as active: anyone who can push the notes ref could otherwise bury
    a session's record behind made-up ones. ``kind`` names the records in
    the reason (``whole-tree``, ``scoped docs``).

    Raises:
        signatures.SignatureError: signatures cannot be checked here.
    """
    enrolled = {*public, *waiting}
    claims = [record for record in records
              if _claims(record, target) and _key_id(record) in enrolled]
    if not claims:
        return (f"no {kind} certificate on its tree claims the check passed under a key "
                "active in the queue's store")
    claims = claims[:MAX_RECORDS]
    signed: list[tuple[str, str]] = []
    for record in claims:
        key_id = signatures.verified_key(record, public)
        if key_id is not None:
            signed.append((record, key_id))
    if not signed:
        if waiting and any(signatures.verified_key(record, waiting) for record in claims):
            return ("its key is held: an earlier fast-path landing of it awaits its audit, "
                    "which runs in an idle round, was parked, or left the landing tip red "
                    "or timing out")
        return ("no certificate on its tree carries a signature that verifies with a key "
                "active in the queue's store")
    return tuple(signed)


def _field(record: str, name: str) -> str | None:
    """A record's ``[certificate]`` string field, or ``None``."""
    try:
        cert = tomllib.loads(record).get("certificate")
    except tomllib.TOMLDecodeError:
        return None
    value = cert.get(name) if isinstance(cert, dict) else None
    return value if isinstance(value, str) else None


def _platform(record: str) -> str | None:
    return _field(record, "platform")


def _key_id(record: str) -> str | None:
    return _field(record, "key_id")


def _claims(record: str, target: str | None) -> bool:
    """Whether a record says ``target`` passed."""
    try:
        cert = tomllib.loads(record).get("certificate")
    except tomllib.TOMLDecodeError:
        return False
    return (isinstance(cert, dict) and cert.get("result") == "passed"
            and isinstance(cert.get("targets"), list) and target in cert["targets"])


def plugin_paths(checkout: Path, revision: str, commands: Sequence[Sequence[str]]
                 ) -> frozenset[str]:
    """The plug-in file, and every argument of the plug-in's commands that
    names a file in the repository at ``revision``: what a fast-path
    candidate may not change.

    A command may run other files in the repository (a script that sources
    another); those are not seen here. A project keeps its plug-in's
    commands self-contained, or host-installed, for the fast path's sake.

    Raises:
        gitcmd.GitError: git failed.
    """
    found = {PLUGIN_FILE}
    for command in commands:
        for argument in command:
            path = argument.strip()
            if (not path or path.startswith("-") or "{" in path or "\0" in path
                    or posixpath.isabs(path)):
                continue
            path = posixpath.normpath(path)
            if path.startswith("..") or path == ".":
                continue
            if gitcmd.run(checkout, "cat-file", "-e", f"{revision}:{path}").returncode == 0:
                found.add(path)
    return frozenset(found)


def _verify(checkout: Path, base: str, candidate: Candidate, tree: str,
            records: tuple[str, ...], settings: GateSettings, keys_path: Path,
            checks: CandidateChecks, prepare: Callable[[str, str], GateOutcome],
            result: FastResult, commit: str | None = None, target: str | None = None
            ) -> frozenset[str] | None | str | bool:
    """The platforms the verifier judged (``None`` in that set's place when
    it names none: wrapped as ``True``) when it finds ``target`` (the
    certificate target by default) covered on ``commit`` (the candidate's
    snapshot by default), checked out in the gate checkout with the
    ``records`` published on ``tree``; why not, when it does not; ``None``
    when the verifier, or the queue, failed."""
    result.steps += 1
    prepared = prepare(commit or candidate.snapshot, base)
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
    answer, why = covered(output, target or settings.certificate or "")
    if answer:
        judged = judged_platforms(output)
        # None: the plan names no platforms at all (a top-level skip). An
        # empty set (entries without names) restricts to nothing.
        return True if judged is None else judged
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
            answer (the landing is tried again later, after the others).
        revoked: The keys revoked for it.
        given_up: The check gave no answer :data:`AUDIT_TRIES` times; the
            landing is no longer audited, its keys are revoked (``revoked``),
            and the caller alerts.
        host_failed: The audit ended in the host's or the queue's failure,
            which is never held against a key; the caller alerts.
        parked: It did so :data:`HOST_TRIES` times: the landing is no
            longer audited, and the caller keeps its keys held until the
            operator decides (``fast_held`` in the state file).
        held_docs: A docs-lane landing whose whole check was red, or gave no
            answer :data:`AUDIT_TRIES` times: its keys are held (``parked``),
            never revoked, since a docs certificate claims only the docs
            check set.
    """

    merge: str
    outcome: GateOutcome
    revoked: tuple[str, ...] = ()
    given_up: bool = False
    host_failed: bool = False
    parked: bool = False
    key_ids: tuple[str, ...] = ()
    branch: str = ""
    held_docs: bool = False


def audit_one(pending: list[dict], audit: Callable[[str], GateOutcome], keys_path: Path,
              now: datetime) -> AuditResult | None:
    """Audit the oldest sampled fast-path landing in ``pending`` (each a
    dict with ``merge`` and ``key_ids``), and drop it when the check gave
    an answer.

    A red check revokes every key behind the landing in the queue's store:
    the landing rested on their claim, and that claim was false. A key so
    revoked stops every later fast-path landing that relies on it.

    A check that says it has no answer (an exit status the plug-in does
    not call a verdict) leaves the landing pending behind the others, so
    one such landing never stops the audit of the rest. After
    :data:`AUDIT_TRIES` of them it is given up on, and its keys are revoked
    as for a red check: a tree whose check never gives a verdict is not one
    a key may get away with (the separate review). Any other failure (a
    timeout, a kill, the host's or the queue's error) is never held against
    a key: the landing waits behind the others, its keys still held, and
    the caller alerts.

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
        pending.pop(0)
        if not _tree_caused(outcome):
            # The host's or the queue's failure: never held against a key.
            # The landing waits behind the others, its keys still held; a
            # check that always times out or is killed (its own doing, or
            # the host's: the queue cannot tell) is no longer audited after
            # HOST_TRIES, and its keys stay held for the operator.
            item["host_tries"] = int(item.get("host_tries", 0)) + 1
            if item["host_tries"] >= HOST_TRIES:
                return AuditResult(item["merge"], outcome, host_failed=True, parked=True,
                                   key_ids=tuple(item.get("key_ids", [])),
                                   branch=str(item.get("branch", "")))
            pending.append(item)
            return AuditResult(item["merge"], outcome, host_failed=True)
        item["tries"] = int(item.get("tries", 0)) + 1
        if item["tries"] < AUDIT_TRIES:
            pending.append(item)
            return AuditResult(item["merge"], outcome)
        if item.get("lane") == "docs":
            # Held, not revoked, as for a red docs audit below.
            return AuditResult(item["merge"], outcome, given_up=True, parked=True,
                               key_ids=tuple(item.get("key_ids", [])),
                               branch=str(item.get("branch", "")), held_docs=True)
        try:
            revoked = _revoke(item, keys_path, now,
                              f"the audit of the fast-path landing {item['merge']} gave no "
                              f"answer {AUDIT_TRIES} times")
        except keystore.KeyStoreError:
            pending.insert(0, item)
            raise
        return AuditResult(item["merge"], outcome, revoked, given_up=True)
    if item.get("lane") == "docs":
        # A docs certificate claims only the docs check set, on a parent a
        # gate had passed; the whole check failing may be a check outside
        # that set that also reads the docs. The keys are held for the
        # operator, never revoked on that alone (an external review).
        pending.pop(0)
        return AuditResult(item["merge"], outcome, parked=True,
                           key_ids=tuple(item.get("key_ids", [])),
                           branch=str(item.get("branch", "")), held_docs=True)
    revoked = _revoke(item, keys_path, now,
                      f"the audit of the fast-path landing {item['merge']} failed its check")
    pending.pop(0)
    return AuditResult(item["merge"], outcome, revoked)


def _tree_caused(outcome: GateOutcome) -> bool:
    """Whether a check with no verdict said so itself: it exited with a
    status the plug-in does not call a verdict. Timeouts, kills (memory
    pressure on the host is their usual cause), sibling checkouts that
    cannot be moved and the queue's own errors are not the tree's."""
    return outcome.kind == NO_VERDICT and outcome.detail == "check-status"


def _revoke(item: Mapping, keys_path: Path, now: datetime, because: str) -> tuple[str, ...]:
    revoked = []
    for key_id in item.get("key_ids", []):
        if keystore.revoke(keys_path, key_id, because, now) is not None:
            revoked.append(key_id)
    return tuple(revoked)


#: A commit id, or an unambiguous prefix of one, as an operator gives it.
_COMMIT_PREFIX = re.compile(r"[0-9a-f]{7,64}")


@dataclass(frozen=True)
class Release:
    """One ``landing-queue fast-release`` request.

    Attributes:
        merge: The parked landing's merge commit, or a prefix of it.
        audit: Audit it again, its keys held meanwhile, instead of freeing
            its keys.
        path: The request file, removed by :meth:`done`.
    """

    merge: str
    audit: bool
    path: Path

    def done(self) -> None:
        """Remove the request: it was applied, or refused with a log line."""
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


def request_release(directory: Path, merge: str, audit: bool) -> Path:
    """Leave a request for the queue to release a parked fast-path landing
    (one in the state's ``fast_held``); the running queue applies it in its
    next round, and a stopped one when it starts. The file is written
    whole, then renamed into place, so the queue never reads part of one.

    Raises:
        ValueError: ``merge`` is not a commit id or a prefix of one.
        OSError: the request cannot be written.
    """
    merge = merge.strip().lower()
    if not _COMMIT_PREFIX.fullmatch(merge):
        raise ValueError(f"{merge!r} is not a commit id (7 to 64 hex digits)")
    directory.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".request-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump({"merge": merge, "audit": bool(audit)}, out)
        final = directory / f"{merge}-{os.path.basename(temporary)[len('.request-'):]}.json"
        os.replace(temporary, final)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return final


def read_releases(directory: Path, log: Callable[[str], None]) -> list[Release]:
    """The requests waiting in ``directory``, oldest first. One that cannot
    be read is logged and removed: it would otherwise be refused again
    every round."""
    try:
        paths = sorted((path for path in directory.glob("*.json")),
                       key=lambda path: path.stat().st_mtime)
    except OSError:
        return []
    releases = []
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            merge = data["merge"]
            if not isinstance(merge, str) or not _COMMIT_PREFIX.fullmatch(merge):
                raise ValueError(f"{merge!r} is not a commit id")
            releases.append(Release(merge, bool(data.get("audit", False)), path))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, KeyError, TypeError) as error:
            log(f"fast-release: the request {path.name} cannot be read, and is dropped: "
                f"{error}")
            Release("", False, path).done()
    return releases


__all__ = ["AUDIT_TRIES", "AuditResult", "FastLanding", "FastResult", "PLACEHOLDERS",
           "PLUGIN_FILE", "HOST_TRIES", "Release", "audit_one", "covered", "plugin_paths",
           "read_releases", "request_release", "try_fast_path"]
