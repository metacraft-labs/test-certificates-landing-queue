"""Asks, as the gate user, whether it can reach any path the queue protects.

The root runner (gaterun.py) runs this program as the ``probe`` kind, as the
gate user, with every protected path as its arguments (the configured
inaccessible paths and the signing key), and without the sandbox's
file-system narrowing: the question is whether the plain permissions keep
the gate user out, which ``InaccessiblePaths=`` would hide. ``access(2)``
answers for the real uid and its groups, which are the gate user's.

It prints one line per path, in the order given:
``<path> r=<0|1> w=<0|1> x=<0|1>``, or ``<path> missing`` when the gate
user can see that the path does not exist (a protected path that is not
there protects nothing, so the list is wrong). It exits 0 only if every
path exists and none is readable, writable or searchable; the queue starts
only on that verdict.

Self-contained: it imports nothing of ``landing_queue``.
"""

from __future__ import annotations

import errno
import os
import re
import sys


def probe(path: str) -> tuple[str, bool]:
    """The line for ``path``, and whether it is closed to this user."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return f"{path} missing", False
    except OSError as error:
        if error.errno not in (errno.EACCES, errno.EPERM):
            return f"{path} unreadable-status", False
    r, w, x = (os.access(path, mode, follow_symlinks=False)
               for mode in (os.R_OK, os.W_OK, os.X_OK))
    return f"{path} r={int(r)} w={int(w)} x={int(x)}", not (r or w or x)


def main(argv: list[str] | None = None) -> int:
    paths = list(sys.argv[1:] if argv is None else argv)
    if not paths:
        print("gateprobe: usage: gateprobe.py <path> ...", file=sys.stderr)
        return 2
    closed = True
    for path in paths:
        if not path.startswith("/") or os.path.normpath(path) != path \
                or re.search(r"[\x00-\x1f\x7f]", path):
            print("gateprobe: a path must be absolute, normalized, with no control character",
                  file=sys.stderr)
            return 2
        line, ok = probe(path)
        print(line)
        closed = closed and ok
    return 0 if closed else 1


if __name__ == "__main__":
    sys.exit(main())
