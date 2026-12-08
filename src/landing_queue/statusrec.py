"""The status record (Q10): what the queue is doing, readable from any host.

The run loop writes one JSON file, ``status.json``, at each change of its
phase, on its own ref of the record store's remote,
``refs/landing/<repo>/status``: a commit with no parent, replaced by
compare-and-swap, as the lease is (:meth:`RecordStore.update_ref_file`),
so the writes add no history to the store's branch. ``landing-queue
status`` reads it, with the lease, and prints each figure with its age.

The record holds:

``instance``, ``host``, ``written_at``
    Who wrote it, where, and when.
``phase``, ``phase_since``
    ``collecting``, ``gating``, ``reporting`` or ``idle``, and since when.
    Only the lease holder writes the record.
``gate``
    The gate in progress, or ``null``: its tip, its base, the branches of
    its candidates, and when it started.
``waiting``
    Each waiting snapshot: branch, snapshot, when it arrived, and its state
    (``candidate``, ``postponed`` or ``deferred``).
``landed``
    The last landings: branch, snapshot, the landing merge, when.
``bounces``
    The last bounces: branch, snapshot, reason, when.
``in_flight``
    The batches gated and not yet recorded (tip and base), so the next
    holder of the lease records them after a takeover or a hand-back.

Times are whole Unix seconds.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from typing import Any

from landing_queue.lease import Lease
from landing_queue.refnames import is_repo_name
from landing_queue.store import RecordStore

STATUS_FILE = "status.json"

#: How many recent landings and bounces the record keeps.
RECENT = 10


class StatusError(Exception):
    """The status record cannot be read."""


def status_ref(repo: str) -> str:
    if not is_repo_name(repo):
        raise StatusError(f"{repo!r} is not a repository name")
    return f"refs/landing/{repo}/status"


def write_status(store: RecordStore, repo: str, record: Mapping[str, Any]) -> None:
    """Replace the status record.

    Raises:
        store.StoreError: the store cannot be written.
    """
    data = json.dumps(record, sort_keys=True, indent=1).encode("utf-8") + b"\n"
    store.update_ref_file(status_ref(repo), STATUS_FILE, lambda old, message: data,
                          f"landing: {repo} status ({record.get('phase', '?')})")


def read_status(store: RecordStore, repo: str) -> dict[str, Any] | None:
    """The status record, fetched now, or ``None`` when there is none.

    Raises:
        StatusError: the record is not JSON.
        store.StoreError: the store cannot be read.
    """
    found = store.read_ref_file(status_ref(repo), STATUS_FILE)
    if found is None or found[0] is None:
        return None
    try:
        record = json.loads(found[0].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise StatusError(f"the status record is not JSON: {error}") from error
    if not isinstance(record, dict):
        raise StatusError("the status record is not a JSON object")
    return record


def age(seconds: float) -> str:
    """A duration as people read it: ``45 s``, ``5 min``, ``3 h 10 min``, ``2 d 4 h``."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes} min" if minutes else f"{hours} h"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h" if hours else f"{days} d"


def _when(record: Mapping[str, Any], key: str, now: float) -> str:
    value = record.get(key)
    return age(now - value) if isinstance(value, (int, float)) else "unknown"


def format_status(record: Mapping[str, Any] | None, now: float | None = None,
                  lease: Lease | None = None,
                  last_landed: Mapping[str, tuple[str, str, Any]] | None = None) -> str:
    """The status for people: each figure with its age.

    Args:
        record: The status record (:func:`read_status`), or ``None``.
        lease: The queue lease, or ``None``.
        last_landed: Each registered branch's last landing, ``(snapshot,
            merge, when)`` with ``when`` as the registry writes it.
    """
    now = time.time() if now is None else now
    lines = []
    if lease is not None:
        state = "released" if lease.expires_at == 0 else (
            "expired" if lease.expires_at < now else "live")
        beat = (f", heartbeat {age(now - lease.renewed_at)} ago"
                if lease.renewed_at is not None else "")
        lines.append(f"lease: {lease.holder} ({state}, taken {age(now - lease.acquired_at)} "
                     f"ago{beat}, expires in {age(lease.expires_at - now)})"
                     if state == "live" else f"lease: {lease.holder} ({state}{beat})")
    else:
        lines.append("lease: none")
    if record is None:
        lines.append("no status record: the queue has not run")
        return "\n".join(lines) + "\n"
    lines.append(f"instance: {record.get('instance', '?')} on {record.get('host', '?')}, "
                 f"written {_when(record, 'written_at', now)} ago")
    lines.append(f"phase: {record.get('phase', '?')} for {_when(record, 'phase_since', now)}")
    gate = record.get("gate")
    if isinstance(gate, dict):
        names = ", ".join(gate.get("candidates", [])) or "?"
        lines.append(f"gate in progress: {names} on {str(gate.get('base', '?'))[:12]} "
                     f"({_when(gate, 'started_at', now)})")
    else:
        lines.append("gate in progress: none")
    waiting = record.get("waiting") or []
    lines.append(f"waiting: {len(waiting)}")
    for item in waiting:
        lines.append(f"  {item.get('branch', '?')} at {str(item.get('snapshot', '?'))[:12]}: "
                     f"{item.get('state', 'candidate')}, waiting {_when(item, 'arrived_at', now)}")
    if last_landed:
        lines.append("last landed, by branch:")
        for branch, (snapshot, merge, when) in sorted(last_landed.items()):
            lines.append(f"  {branch}: {snapshot[:12]} as {merge[:12]}, at {when}")
    for title, key in (("landed", "landed"), ("bounced", "bounces")):
        items = record.get(key) or []
        if not items:
            continue
        lines.append(f"recently {title}:")
        for item in items:
            extra = (f" as {str(item.get('merge', ''))[:12]}" if key == "landed"
                     else f" ({item.get('reason', '?')})")
            lines.append(f"  {item.get('branch', '?')} at {str(item.get('snapshot', '?'))[:12]}"
                         f"{extra}, {_when(item, 'at', now)} ago")
    return "\n".join(lines) + "\n"


__all__ = ["RECENT", "STATUS_FILE", "StatusError", "age", "format_status", "read_status",
           "status_ref", "write_status"]
