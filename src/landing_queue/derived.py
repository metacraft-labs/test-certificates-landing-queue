"""Derived paths (Q2): files that are pure functions of the rest of the tree.

A project declares them in its plug-in's ``[derived]`` table, with the
command that regenerates them. Their only correct value after a merge is
the one regeneration gives on the merged tree, so the queue treats them
apart from every other file (the landing queue's one exception to "the
queue never resolves a conflict"):

* **On merge** (:func:`batch.build_batch`): a candidate whose conflicts are
  all in derived paths is merged anyway, with the tip's content for them.
  Stale but coherent: no intermediate merge of a batch is ever gated, and
  none is consistent either. They reach the landing branch's first-parent
  history, so a derived file below the landing merge of a batch's last
  candidate may not match its sources (checking one out, or bisecting to
  it, shows that); only the batch tip is regenerated.
* **On the batch tip** (the gate step): the regenerate command runs once;
  the tree may then differ from the tip only in derived paths, with no
  untracked file outside them; any change is amended into the tip, the
  last candidate's merge, so the first-parent history keeps one commit per
  landed branch. The check and the push see the regenerated tip.
* **When regeneration fails** or writes anything else, the landing tip is
  regenerated alone: a failure there is the queue's error (an alert, no
  bounce); otherwise the batch lands in order, and the candidate whose own
  regeneration fails is bounced as ``regeneration-failed``, with the
  generator's output (:func:`landing.land`).

``paths`` is an exact list: file paths, or a whole directory written with
a trailing ``/``; no globs, no absolute paths, no ``..``. The command must
be deterministic and offline; that is the project's to prove. ``inputs``,
the paths the generator reads, is used by the docs lane.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DerivedSettings:
    """The plug-in's ``[derived]`` table.

    Attributes:
        paths: The derived paths; a directory ends with ``/``.
        regenerate: The argv that regenerates them, run at the top of the
            gate checkout; ``None`` when the project declares none.
        inputs: The paths the generator reads (for the docs lane), or
            ``None`` when the project does not declare them, which keeps
            the docs lane off.
    """

    paths: tuple[str, ...] = ()
    regenerate: tuple[str, ...] | None = None
    inputs: tuple[str, ...] | None = None

    def covers(self, path: str) -> bool:
        """Whether ``path`` (a file path, relative to the top) is derived."""
        return any(path == entry if not entry.endswith("/") else path.startswith(entry)
                   for entry in self.paths)

    def covers_all(self, paths) -> bool:
        """Whether every one of ``paths`` is derived (and there is one)."""
        paths = list(paths)
        return bool(paths) and bool(self.paths) and all(self.covers(p) for p in paths)


__all__ = ["DerivedSettings"]
