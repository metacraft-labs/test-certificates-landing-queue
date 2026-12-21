"""Asks, as the gate user, whether it can reach any path the queue protects.

The root runner (gaterun.py) runs this program as the ``probe`` kind, as the
gate user, with every protected path as its arguments (the configured
inaccessible paths and the signing key), and without the sandbox's
file-system narrowing: the question is whether the plain permissions keep
the gate user out, which ``InaccessiblePaths=`` would hide. ``access(2)``
answers for the real uid and its groups, which are the gate user's.

The paths after a ``--not-writable`` word (the pinned git configuration,
which every user may read and which holds no secret) must only be closed
to writing.

It prints one line per path, in the order given:
``<path> r=<0|1> w=<0|1> x=<0|1>``, or ``<path> missing`` when the gate
user can see that the path does not exist (a protected path that is not
there protects nothing, so the list is wrong). It exits 0 only if every
path exists, none before ``--not-writable`` is readable, writable or
searchable, and none after it is writable; the queue starts only on that
verdict.

Self-contained: it imports nothing of ``landing_queue``.
"""

from __future__ import annotations

import errno
import os
import re
import sys


#: The word after which each path need only be closed to writing.
NOT_WRITABLE = "--not-writable"


def probe(path: str, closed: bool = True) -> tuple[str, bool]:
    """The line for ``path``, and whether it is closed to this user: to
    everything, or with ``closed`` false, to writing."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return f"{path} missing", False
    except OSError as error:
        if error.errno not in (errno.EACCES, errno.EPERM):
            return f"{path} unreadable-status", False
    r, w, x = (os.access(path, mode, follow_symlinks=False)
               for mode in (os.R_OK, os.W_OK, os.X_OK))
    ok = not (r or w or x) if closed else not w
    return f"{path} r={int(r)} w={int(w)} x={int(x)}", ok


def main(argv: list[str] | None = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    usage = f"gateprobe: usage: gateprobe.py <path> ... [{NOT_WRITABLE} <path> ...]"
    split = words.index(NOT_WRITABLE) if NOT_WRITABLE in words else len(words)
    closed_paths, open_paths = words[:split], words[split + 1:]
    if not closed_paths or (split < len(words) and not open_paths) \
            or NOT_WRITABLE in open_paths:
        print(usage, file=sys.stderr)
        return 2
    passed = True
    for path, closed in [(path, True) for path in closed_paths] + \
            [(path, False) for path in open_paths]:
        if not path.startswith("/") or os.path.normpath(path) != path \
                or re.search(r"[\x00-\x1f\x7f]", path):
            print("gateprobe: a path must be absolute, normalized, with no control character",
                  file=sys.stderr)
            return 2
        line, ok = probe(path, closed)
        print(line)
        passed = passed and ok
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
