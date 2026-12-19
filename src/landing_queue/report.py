"""Reporting a round: record each outcome, then tell its session.

After a round (:func:`landing.land`, with :func:`collect.collect` before
it), the queue records what happened and sends the notices
(policy "Record and repeat", "Bounces Go to the Author"):

* **each landed snapshot** gets its registry ``last_landed``: the snapshot
  and the landing branch's merge that brought it in, the oldest commit on
  the landing tip's first-parent history that contains it. For a
  candidate carried by another's merge, that is the carrier's merge, which
  is what R2 asks its next snapshot to contain;
* **each bounce** gets its record (:mod:`landing_queue.bounces`): the
  snapshots that broke R1–R3, those a batch left out, and those their gate
  bounced;
* then each gets a one-line **notice**, through the plug-in's notify
  command when it has one (:mod:`landing_queue.notices`).

Postponed snapshots are not bounced here (the run loop bounds how long one
may wait), nor are those already on the landing branch.

The record always comes first, so a session that missed a notice still
finds the outcome in the store; a crash between the two loses only the
notice. Reporting the same round twice writes nothing new: a landing
recorded twice is the same entry, and a snapshot's first bounce record is
kept; its notices are sent again (at least once), naming that first
record. A failure on one item (a store write, a notice no one took) becomes
an alert line, and the others are still reported.
"""

from __future__ import annotations

import socket
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.batch import CommitCheckError, check_merge_commit
from landing_queue.bounces import (
    BounceError, BounceRecord, from_gate, from_ineligible, from_left_out, record_path,
    write_record,
)
from landing_queue.collect import Ineligible
from landing_queue.derived import DerivedSettings
from landing_queue.landing import LandingResult
from landing_queue.notices import NotifySettings, send
from landing_queue.registry import RegistryError, record_landing
from landing_queue.store import RecordStore, StoreError

# How long one git query of the report may take.
_GIT_TIMEOUT = 60.0

#: Seconds all of a round's notices may take together, by default.
NOTICE_BUDGET = 300.0


def landing_merge(checkout: Path, snapshot: str, tip: str) -> str | None:
    """The landing branch's merge that brought ``snapshot`` in: the oldest
    commit on ``tip``'s first-parent history that contains it, or ``None``
    when ``tip`` does not contain it (or git cannot say).

    Two lists, intersected: the snapshot and the commits that descend from
    it and lead to ``tip`` by any parent (``--ancestry-path``), and
    ``tip``'s first-parent history down to what the snapshot's parents
    hold. One command cannot do both: with ``--first-parent``, a merge
    that reaches the snapshot only through its second parent does not
    count as its descendant. A snapshot that is itself on the first-parent
    history (pushed there directly, as a fast-forward) is its own landing
    commit.
    """
    try:
        descendants = gitcmd.run(checkout, "rev-list", "--ancestry-path", f"^{snapshot}", tip,
                                 timeout=_GIT_TIMEOUT)
        first_parent = gitcmd.run(checkout, "rev-list", "--first-parent", f"^{snapshot}^@",
                                  tip, timeout=_GIT_TIMEOUT)
        contained = gitcmd.run(checkout, "merge-base", "--is-ancestor", snapshot, tip,
                               timeout=_GIT_TIMEOUT)
    except gitcmd.GitError:
        return None
    if descendants.returncode != 0 or first_parent.returncode != 0 or contained.returncode != 0:
        return None
    on_path = set(gitcmd.text(descendants.stdout).split()) | {snapshot}
    merges = [commit for commit in gitcmd.text(first_parent.stdout).split() if commit in on_path]
    return merges[-1] if merges else None


def merge_base(checkout: Path, one: str | None, other: str) -> str | None:
    """A merge base of two commits, or ``None`` when there is none to say."""
    if not one:
        return None
    try:
        done = gitcmd.run(checkout, "merge-base", one, other, timeout=_GIT_TIMEOUT)
    except gitcmd.GitError:
        return None
    base = gitcmd.text(done.stdout)
    return base if done.returncode == 0 and base else None


def _landing_check(checkout: Path, merge: str, derived: DerivedSettings | None,
                   tip: bool) -> list[str]:
    """The check of a landing commit the queue made (the landing policy's
    "no write skips a hook"),
    for its landing record: :meth:`batch.CommitCheck.lines`, or one line
    saying why it is not one or failed. The queue checked the commit
    before it pushed it; this records the same check against what landed.
    """
    try:
        parents = gitcmd.git(checkout, "rev-parse", f"{merge}^@").split()
        if len(parents) != 2:
            return ["not a merge the queue made"]
        return ["ok"] + check_merge_commit(checkout, merge, derived, tip=tip).lines()
    except CommitCheckError as error:
        return [f"FAILED: {error}"]
    except gitcmd.GitError as error:
        return [f"not checked: {error}"]


def report_round(
    store: RecordStore,
    repo: str,
    checkout: Path,
    landing_branch: str,
    sessions: Mapping[str, str],
    landing_tip: str | None,
    ineligible: Sequence[Ineligible],
    result: LandingResult,
    notify: NotifySettings | None,
    diagnostics: Sequence[str],
    now: datetime,
    gate_host: str | None = None,
    notice_budget: float = NOTICE_BUDGET,
    extra_records: Sequence[BounceRecord] = (),
    failed: set[tuple[str, str]] | None = None,
    fast: Mapping[tuple[str, str], tuple[str, str]] | None = None,
    derived: DerivedSettings | None = None,
) -> list[str]:
    """Record the round's landings and bounces, and send their notices.

    Args:
        store: The record store.
        repo: The project's repository name in the store.
        checkout: The gate checkout, where the commits are.
        sessions: Each registered branch's ``session``.
        landing_tip: The landing tip collection checked R1–R3 against.
        ineligible: Collection's ineligible snapshots.
        result: The round's landing result.
        notify: The plug-in's notify settings; ``None`` sends no notices.
        diagnostics: The plug-in's diagnostic patterns, for red records.
        gate_host: The host the gates ran on (default: this host).
        extra_records: Bounce records the caller made (a snapshot postponed
            too long), written and announced with the others.
        failed: Receives each ``(branch, snapshot)`` whose landing or bounce
            could not be recorded, so the caller does not count it handled
            and tries again.
        fast: The landings that took the certificate fast path or the docs
            lane, each ``(branch, snapshot)`` with its path (``fast`` or
            ``docs``) and the key class it rested on; their records and
            notices say so.
        derived: The plug-in's derived paths, for the check of each
            landing commit that its record keeps (the landing policy's
            "no write skips a hook").
        notice_budget: Seconds all the notices together may take. Each
            may take the plug-in's timeout twice (the session, then its
            manager), so a notifier that hangs would otherwise hold the
            queue for that times the number of notices. Records are
            written whatever the budget; a notice past it is not sent,
            and one alert names those left unsent.

    Returns:
        Alert lines for the queue's owner; empty when all went well.
    """
    gate_host = gate_host or socket.gethostname()
    alerts: list[str] = []
    deadline = time.monotonic() + notice_budget
    unsent: list[str] = []

    def tell(branch: str, message: str, what: str) -> None:
        session = sessions.get(branch, "")
        if notify is None:
            if not session:
                alerts.append(f"{branch} has no session: {what} was recorded, but no one "
                              "can be told")
            return
        if time.monotonic() >= deadline:
            unsent.append(f"{branch} ({what})")
            return
        delivery = send(notify, session, message)
        if delivery.delivered_to is None:
            alerts.append(f"notice for {branch} not delivered ({what}): "
                          + "; ".join(delivery.errors))

    for branch, snapshot in result.landed:
        merge = landing_merge(checkout, snapshot, result.landed_tip) if result.landed_tip else None
        if merge is None:
            alerts.append(f"{branch} at {snapshot[:12]} was reported landed, but "
                          f"{landing_branch} does not contain it: not recorded")
            if failed is not None:
                failed.add((branch, snapshot))
            continue
        path, key_class = (fast or {}).get((branch, snapshot), (None, None))
        # Regenerated derived paths are allowed on any landing commit here:
        # a round that lands groups in order has several regenerated tips,
        # and only the last is result.landed_tip. The strict checks ran
        # before the push (merge_commit, and check_regeneration in the gate).
        check = _landing_check(checkout, merge, derived, True)
        if check[0].startswith("FAILED"):
            alerts.append(f"the landing commit {merge[:12]} of {branch} at {snapshot[:12]} "
                          f"fails its check: {check[0]}")
        try:
            record_landing(store, repo, branch, snapshot, merge, now,
                           path=path, key_class=key_class, check=check)
        except (RegistryError, StoreError, ValueError) as error:
            alerts.append(f"cannot record the landing of {branch} at {snapshot[:12]}: {error}")
            if failed is not None:
                failed.add((branch, snapshot))
            continue
        how = (f" on the certificate fast path ({key_class} key), with no check run by the "
               "queue" if path == "fast" else
               f" on the docs lane ({key_class} key), with no check run by the queue"
               if path == "docs" else "")
        tell(branch, f"{repo}: {branch} at {snapshot[:12]} landed on {landing_branch} as "
                     f"{merge[:12]}{how}", "its landing")

    records: list[BounceRecord] = []
    for item in ineligible:
        records.append(from_ineligible(
            repo, item, landing_branch, landing_tip,
            merge_base(checkout, landing_tip, item.snapshot), sessions.get(item.branch, ""), now))
    for item in result.left_out:
        records.append(from_left_out(repo, item, landing_branch, sessions.get(item.branch, ""),
                                     now))
    for bounce in result.bounces:
        records.append(from_gate(
            repo, bounce, landing_branch, sessions.get(bounce.candidate.branch, ""), now,
            diagnostics, merge_base(checkout, bounce.base, bounce.candidate.snapshot), gate_host))

    records += list(extra_records)
    for record in records:
        try:
            path = record_path(record.repo, record.branch, record.snapshot)
            kept = write_record(store, record)
        except BounceError as error:
            alerts.append(f"cannot record the bounce of {record.branch} at "
                          f"{record.snapshot[:12]} ({record.reason}): {error}")
            if failed is not None:
                failed.add((record.branch, record.snapshot))
            continue
        against = (f" against {landing_branch} {kept.tried_against[:12]}"
                   if kept.tried_against else "")
        tell(kept.branch,
             # The record's path before the detail, so a cut line keeps it.
             f"{repo}: {kept.branch} at {kept.snapshot[:12]} bounced ({kept.reason}){against}; "
             f"record {path} in the record store: {kept.detail}",
             f"its bounce ({kept.reason})")
    if unsent:
        alerts.append(f"notices not sent, the round's {notice_budget:g} s for notices being "
                      f"spent (the records are written): {', '.join(unsent)}")
    return alerts


__all__ = ["NOTICE_BUDGET", "landing_merge", "merge_base", "report_round"]
