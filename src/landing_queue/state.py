"""The queue's state file: what one instance remembers between rounds.

The run loop (:mod:`landing_queue.run`) keeps one JSON file in its state
directory, written atomically (a temporary file renamed over it) after
every round and at each gate, so a restart resumes where the queue was
(policy "Never Stuck"):

``previous``
    Each registration's last handled snapshot, by ``(branch,
    registered_at)``: landed, bounced or found already landed. Collection
    skips it (:func:`collect.collect`). Deferred and postponed snapshots are
    never put here, so they are collected again.
``arrivals``
    When each requested snapshot was first seen; arrival order.
``postponed_since``
    When each postponed snapshot was first postponed, to bound its wait.
``strikes``
    :class:`gate.Strikes`, the no-verdict and timeout counts.
``unserved``
    Closing tips origin no longer serves that were already reported, so the
    report is made once.
``in_flight``
    The batches gated and not yet recorded, each its tip and base: the one
    being gated, and any that landed before their landing was recorded
    (policy "Never Stuck": a batch stays in flight until its landing is
    recorded). Each round, and each restart, first settles them: a tip on
    the landing branch's first-parent history is recorded as landed; any
    other is abandoned, and its candidates are collected again. ``tries``
    counts the settles whose record failed. The queue never pushes outside
    a gate, so nothing half-checked can land.
``repairs_tried``
    Each repair rule's pattern and the landing tip its repair last ran on,
    so a repair that does not help runs again only once the tip has moved.
``check_errors``
    Each snapshot a candidate check gave no answer on (Q14), with what was
    wrong, kept until the snapshot is judged otherwise or no longer
    requested: a round that does not reach it (it ended after a landing,
    or at ``batch_max``) keeps its alert raised instead of clearing it.
``fast_pending``
    The certificate fast path's landings sampled for the audit and not
    audited yet, oldest first: each its merge, branch and signing keys.
``fast_held``
    Fast-path landings whose audit ended in a host failure too often to go
    on: their keys land nothing more on the fast path. The operator ends
    it with ``landing-queue fast-release``, which the running queue applies
    in its next round (an edit of this file would be lost at the running
    queue's next save), or by revoking the key in the key store.
``fast_unconfirmed``
    The newest fast-path landing no gate has passed since: its merge,
    branch and signing keys. While the landing tip holds it, the tip is
    not known green, so a red or timed-out gate checks the tip alone
    before judging anyone (:func:`landing.land`'s ``red_base``). A landing
    that passes a gate, or that check passing, clears it.
``queue_tip``
    The last landing tip the queue pushed (a batch, a fast-path landing or
    a docs landing). The docs lane lands only on it: a tip a direct push
    made is not known to have passed anything.
``docs_refused``
    Candidates whose docs-lane landing failed (branch, snapshot): they go
    to a batch from then on, so one cannot hold the lane round after round.
``fast_bad_tip``
    A landing tip that check found red, or timing out (its ``tip`` and
    ``kind``), so the next rounds on the same tip do not check it again.
``fast_waiting``
    The candidates (branch, snapshot) gated on that tip with no verdict:
    they are not gated again until the tip changes.
``last_landing_at``, ``restarts``, ``alerts``, ``counters``
    For the alerts and metrics: the last landing, the restarts of the last
    hour, each raised alert with when it was raised, and the counters the
    metrics report.

Times are whole Unix seconds, except ``arrivals``, which keeps the
datetimes collection uses.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from landing_queue.gate import Strikes

SCHEMA = "landing-queue.state.v1"


class StateError(Exception):
    """The state file cannot be read."""


#: The keys a batch in flight keeps: its tip and base, how many settles
#: failed, and, for a certificate fast-path landing, what its record and
#: the audit need (:mod:`landing_queue.fastpath`).
IN_FLIGHT_KEYS = ("tip", "base", "tries", "fast_branch", "fast_snapshot", "fast_key_class",
                  "fast_key_ids", "fast_sampled", "fast_lane")


@dataclass
class QueueState:
    """The state file's content; see the module notes."""

    previous: dict[tuple[str, str], str] = field(default_factory=dict)
    arrivals: dict[tuple[str, str], datetime] = field(default_factory=dict)
    postponed_since: dict[tuple[str, str], int] = field(default_factory=dict)
    strikes: Strikes = field(default_factory=Strikes)
    unserved: set[tuple[str, str]] = field(default_factory=set)
    in_flight: list[dict[str, str]] = field(default_factory=list)
    last_landing_at: int | None = None
    restarts: list[int] = field(default_factory=list)
    alerts: dict[str, int] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)
    repairs_tried: dict[str, str] = field(default_factory=dict)
    check_errors: dict[tuple[str, str], str] = field(default_factory=dict)
    fast_pending: list[dict] = field(default_factory=list)
    fast_held: list[dict] = field(default_factory=list)
    fast_unconfirmed: dict | None = None
    fast_bad_tip: dict | None = None
    queue_tip: str | None = None
    docs_refused: list[tuple[str, str]] = field(default_factory=list)
    fast_waiting: list[tuple[str, str]] = field(default_factory=list)

    def count(self, name: str, by: int = 1) -> None:
        """Add to a counter the metrics report."""
        self.counters[name] = self.counters.get(name, 0) + by


def _pairs(mapping: dict[tuple[str, str], Any], value=lambda v: v) -> list[list[Any]]:
    return [[a, b, value(v)] for (a, b), v in sorted(mapping.items())]


def to_json(state: QueueState) -> dict:
    return {
        "schema": SCHEMA,
        "previous": _pairs(state.previous),
        "arrivals": _pairs(state.arrivals, lambda v: v.isoformat()),
        "postponed_since": _pairs(state.postponed_since),
        "strikes": state.strikes.to_json(),
        "unserved": sorted([a, b] for a, b in state.unserved),
        "in_flight": list(state.in_flight),
        "last_landing_at": state.last_landing_at,
        "restarts": list(state.restarts),
        "alerts": dict(state.alerts),
        "counters": dict(state.counters),
        "repairs_tried": dict(state.repairs_tried),
        "check_errors": _pairs(state.check_errors),
        "fast_pending": [dict(item) for item in state.fast_pending],
        "fast_held": [dict(item) for item in state.fast_held],
        "fast_unconfirmed": (dict(state.fast_unconfirmed)
                             if state.fast_unconfirmed is not None else None),
        "fast_bad_tip": (dict(state.fast_bad_tip)
                         if state.fast_bad_tip is not None else None),
        "fast_waiting": sorted([a, b] for a, b in state.fast_waiting),
        "queue_tip": state.queue_tip,
        "docs_refused": sorted([a, b] for a, b in state.docs_refused),
    }


def from_json(data: Any) -> QueueState:
    """Raises: StateError, for anything that is not a state of this format."""
    try:
        if not isinstance(data, dict) or data.get("schema") != SCHEMA:
            raise StateError(f"not a {SCHEMA} file")
        in_flight = data.get("in_flight") or []
        if not isinstance(in_flight, list) or not all(
                isinstance(item, dict) and all(isinstance(item.get(k), str)
                                               for k in ("tip", "base")) for item in in_flight):
            raise StateError("in_flight must be a list of batches, each with a tip and a base")
        return QueueState(
            previous={(str(a), str(b)): str(v) for a, b, v in data.get("previous", [])},
            arrivals={(str(a), str(b)): datetime.fromisoformat(v)
                      for a, b, v in data.get("arrivals", [])},
            postponed_since={(str(a), str(b)): int(v)
                             for a, b, v in data.get("postponed_since", [])},
            strikes=Strikes.from_json(data.get("strikes", {})),
            unserved={(str(a), str(b)) for a, b in data.get("unserved", [])},
            in_flight=[{key: str(value) for key, value in item.items()
                        if key in IN_FLIGHT_KEYS} for item in in_flight],
            last_landing_at=(int(data["last_landing_at"])
                             if data.get("last_landing_at") is not None else None),
            restarts=[int(t) for t in data.get("restarts", [])],
            alerts={str(k): int(v) for k, v in data.get("alerts", {}).items()},
            counters={str(k): int(v) for k, v in data.get("counters", {}).items()},
            repairs_tried={str(k): str(v) for k, v in data.get("repairs_tried", {}).items()},
            check_errors={(str(a), str(b)): str(v)
                          for a, b, v in data.get("check_errors", [])},
            fast_pending=[{"merge": str(item["merge"]), "branch": str(item.get("branch", "")),
                           "key_ids": [str(k) for k in item.get("key_ids", [])],
                           "at": int(item.get("at", 0)), "tries": int(item.get("tries", 0)),
                           "host_tries": int(item.get("host_tries", 0)),
                           "lane": str(item.get("lane", "fast"))}
                          for item in data.get("fast_pending", [])],
            fast_held=[{"merge": str(item["merge"]), "branch": str(item.get("branch", "")),
                        "key_ids": [str(k) for k in item.get("key_ids", [])],
                        "lane": str(item.get("lane", "fast"))}
                       for item in data.get("fast_held", [])],
            fast_unconfirmed=_unconfirmed(data.get("fast_unconfirmed")),
            fast_bad_tip=({"tip": str(data["fast_bad_tip"]["tip"]),
                           "kind": str(data["fast_bad_tip"]["kind"])}
                          if data.get("fast_bad_tip") else None),
            fast_waiting=[(str(a), str(b)) for a, b in data.get("fast_waiting", [])],
            queue_tip=str(data["queue_tip"]) if data.get("queue_tip") else None,
            docs_refused=[(str(a), str(b)) for a, b in data.get("docs_refused", [])],
        )
    except StateError:
        raise
    except (TypeError, ValueError, AttributeError, KeyError) as error:
        raise StateError(f"invalid state: {error}") from error


def _unconfirmed(item: Any) -> dict | None:
    if item is None:
        return None
    return {"merge": str(item["merge"]), "branch": str(item.get("branch", "")),
            "key_ids": [str(k) for k in item.get("key_ids", [])],
            "lane": str(item.get("lane", "fast"))}


def load_state(path: Path) -> QueueState:
    """The state in ``path``; an empty state when there is no file.

    Raises:
        StateError: the file exists but cannot be read as a state.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return QueueState()
    except OSError as error:
        raise StateError(f"cannot read {path}: {error}") from error
    try:
        return from_json(json.loads(text))
    except json.JSONDecodeError as error:
        raise StateError(f"{path}: not JSON: {error}") from error


def save_state(path: Path, state: QueueState) -> None:
    """Write ``state`` to ``path`` atomically: a reader, or a restart after
    a crash, sees the old file or the new one, never part of one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(to_json(state), out, indent=1, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


__all__ = ["QueueState", "SCHEMA", "StateError", "load_state", "save_state"]
