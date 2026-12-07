"""Who broke a red batch: attribution by diagnostics (policy "Red").

When a batch of several candidates fails its gate, the queue looks at the
files the failure names. Each diagnostic pattern the project's plug-in
declares (``[diagnostics] patterns``) is a regular expression with a
``path`` group, matched line by line against the gate's log: a compiler
error location, a failing test's file. When every path so named was
changed, in this batch, by exactly one candidate, and the same one, that
candidate is blamed: the others are gated again, once, without it, and it
is bounced only if they land, since it is then red against what landed.

This is only a heuristic for whom to bounce. It never lets anything land
unchecked, because the rest of the batch is gated again in its final
form. A blame the re-gate does not confirm bounces no one: a compiler
that stops at its first error names the first file that imports what
another candidate broke. When the paths name no candidate, more than
one, or a file outside the checkout, there is no culprit, and the batch
lands one candidate at a time instead.

A candidate's changes are those of its own merge commit against the one
before it in the batch (its first parent), so a file two candidates both
changed belongs to both, and attributes to neither.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.batch import Merged

#: How much of a gate log is read for diagnostics: its end, where the
#: failure is.
LOG_LIMIT = 16 * 1024 * 1024


class AttributionError(Exception):
    """The files a merge changed could not be read."""


@dataclass(frozen=True)
class Diagnostics:
    """The paths a failure names.

    Attributes:
        paths: Paths inside the gate checkout, relative to it.
        foreign: Whether a diagnostic named a path outside the checkout,
            which no candidate can have changed.
    """

    paths: frozenset[str]
    foreign: bool = False


def read_log(path: str | None, fallback: Iterable[str] = ()) -> str:
    """The end of a gate log, or ``fallback`` lines when it cannot be read."""
    if path:
        try:
            with open(path, "rb") as stream:
                stream.seek(0, os.SEEK_END)
                size = stream.tell()
                stream.seek(max(0, size - LOG_LIMIT))
                # As file names are decoded below, so a name that is not
                # UTF-8 still compares equal.
                return stream.read().decode("utf-8", errors="surrogateescape")
        except OSError:
            pass
    return "\n".join(fallback)


def diagnostic_paths(log: str, patterns: Sequence[str], checkout: str | Path) -> Diagnostics:
    """The paths the ``patterns`` find in ``log``, relative to ``checkout``.

    A relative path is taken as relative to the checkout, where the gate
    runs; backslashes are read as separators, as tools on Windows print
    them. Both the checkout and each path are resolved through symbolic
    links (a tool may print the real path of a checkout reached through
    one). A path outside the checkout makes the result foreign. Paths a
    tool prints relative to a subdirectory are not recognised as such:
    they match nothing, or, rarely, a file of the same name at the top,
    which can blame the wrong candidate; attribution is a heuristic, and
    the rest of the batch is gated again either way. The patterns come
    from the landing tip's plug-in and run without a time limit, so a
    pattern that backtracks badly on a large log would slow the round:
    the plug-in's authors keep them anchored and simple.
    """
    root = os.path.realpath(str(checkout))
    paths: set[str] = set()
    foreign = False
    for pattern in patterns:
        for match in re.finditer(pattern, log, re.MULTILINE):
            raw = match.group("path")
            if not raw:
                continue
            raw = raw.replace("\\", "/")
            resolved = os.path.realpath(os.path.join(root, raw))
            if resolved == root or not resolved.startswith(root + os.sep):
                foreign = True
                continue
            paths.add(os.path.relpath(resolved, root).replace(os.sep, "/"))
    return Diagnostics(frozenset(paths), foreign)


def changed_paths(checkout: Path, merge: str) -> frozenset[str]:
    """The paths a batch merge changed against its first parent.

    Renames count as a deletion and an addition, so both names belong to
    the candidate.

    Raises:
        AttributionError: git could not compare them.
    """
    try:
        # Plumbing, so no user configuration (diff.ignoreSubmodules, say)
        # hides a change.
        done = gitcmd.run(checkout, "diff-tree", "-r", "--no-commit-id", "--name-only",
                          "--no-renames", "-z", f"{merge}^1", merge, timeout=120)
    except gitcmd.GitError as error:
        raise AttributionError(str(error)) from error
    if done.returncode != 0:
        raise AttributionError(f"cannot list the changes of {merge[:12]}: "
                               f"{gitcmd.text(done.stderr)}")
    names = done.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return frozenset(name for name in names if name)


def find_culprit(
    diagnostics: Diagnostics, merged: Sequence[Merged], checkout: Path
) -> Merged | None:
    """The one candidate that changed every path the failure names, or
    ``None`` when there is no such candidate (see the module notes)."""
    if not diagnostics.paths or diagnostics.foreign:
        return None
    try:
        changes = [(candidate, changed_paths(checkout, candidate.merge)) for candidate in merged]
    except AttributionError:
        return None
    culprit: Merged | None = None
    for path in diagnostics.paths:
        owners = [candidate for candidate, paths in changes if path in paths]
        if len(owners) != 1:
            return None
        if culprit is not None and owners[0] != culprit:
            return None
        culprit = owners[0]
    return culprit
