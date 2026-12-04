"""Names the queue accepts for branches, repositories and commits."""

from __future__ import annotations

import re

# The parts of git's ref-name rules (git-check-ref-format(1),
# https://git-scm.com/docs/git-check-ref-format) that a short branch name can
# break, plus two of our own: no "refs/" prefix, because the plug-in names a
# branch, not a ref; and not "HEAD", which git would read as the current
# checkout rather than a branch.
_FORBIDDEN_IN_REF = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//")


def is_branch_name(name: str) -> bool:
    if not name or name in ("@", "HEAD") or name.startswith(("-", "/", "refs/")):
        return False
    if name.endswith(("/", ".")) or _FORBIDDEN_IN_REF.search(name):
        return False
    return all(
        part and not part.startswith(".") and not part.endswith(".lock")
        for part in name.split("/")
    )


_REPO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_HEX = frozenset("0123456789abcdef")


def is_repo_name(name: str) -> bool:
    """A repository's short name: one path segment, no leading dot or dash."""
    return bool(_REPO_NAME.fullmatch(name)) and not name.endswith(".lock")


def is_commit_id(text: str) -> bool:
    """A full commit id as git prints it: 40 (SHA-1) or 64 (SHA-256) lower-case hex."""
    return len(text) in (40, 64) and set(text) <= _HEX
