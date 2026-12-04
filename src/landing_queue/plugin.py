"""The project plug-in: ``.landing-queue.toml`` on the landing branch.

A project tells the queue its own rules through this file: which branch it
lands on, where its record store is cloned from, and the commands that know
about its own files. The queue's code never names a project's paths or tools;
everything specific to one project arrives through here.

Two rules make the file safe to act on:

* **It is read from the landing tip, never from a candidate.** A candidate
  branch could otherwise weaken the checks that judge it. :func:`load_plugin`
  therefore resolves a revision to a commit and reads the file's blob from
  that commit's tree; it never looks at a working tree. A change to the plug-in
  lands through the queue like any other change, and takes effect from the
  next round.
* **Nothing is guessed.** An unknown key, a value of the wrong type or a
  missing required key is an error naming the key, so a typo cannot silently
  turn a rule off.

Its rules are settings and commands (argv lists), never code the queue
imports: a project in any language can plug in, and the queue never runs a
candidate's code in its own process.

**The trust boundary covers the settings, not the commands.** A command's
argv comes from the landing tip, but when it names a script in the tree
(``scripts/pins.py``), the version that runs is the one in the tree the
command runs on, which may hold a candidate's changes. That is accepted
because the gate runs candidate code anyway, and the queue treats such a
command's output as untrusted. No later check may rely on a command being
the landing tip's.

The file format is TOML 1.0 (https://toml.io/en/v1.0.0), parsed with the
standard library's :mod:`tomllib`.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from landing_queue import gitcmd

#: The plug-in's path, relative to the root of the landing branch's tree.
PLUGIN_FILE = ".landing-queue.toml"

#: Every key the queue understands, as dotted paths. A table maps to the set
#: of keys it may hold. Keys that later parts of the queue add are listed
#: here as they are implemented, so an unknown key is always an error.
_SCHEMA: dict[str, frozenset[str] | None] = {
    "landing_branch": None,
    "store": frozenset({"hint"}),
    "siblings": frozenset({"pins"}),
}


class PluginError(Exception):
    """The plug-in file is missing, unreadable or invalid."""


@dataclass(frozen=True)
class Plugin:
    """A validated plug-in.

    Attributes:
        landing_branch: The branch the queue lands on, as a short name
            (``agents``, not ``refs/heads/agents``).
        store_hint: Where a contributor clones the record store from. The
            push hook names it when it finds no store. ``None`` when the
            project gives none.
        sibling_pins: The argv of the command that prints the sibling
            checkouts the gate needs and the commits they are pinned at, or
            ``None`` when the project has no siblings. See
            :mod:`landing_queue.siblings` for its contract.
    """

    landing_branch: str
    store_hint: str | None
    sibling_pins: tuple[str, ...] | None


def load_plugin(repo: Path, revision: str) -> Plugin:
    """Read and validate the plug-in at ``revision`` of the repository.

    Args:
        repo: The top of the repository's checkout.
        revision: The landing tip, as a commit id or a ref naming a commit.
            It is resolved to a commit first, and the file is read from that
            commit's tree as a regular file; the working tree is never
            consulted.

    Raises:
        PluginError: the revision names no commit, the file is missing, not
            a regular file, not UTF-8, or invalid. The message names the
            revision.
    """
    commit = _resolve_commit(repo, revision)
    try:
        listing = gitcmd.git(repo, "ls-tree", "-z", "--full-tree", commit, "--", PLUGIN_FILE)
    except gitcmd.GitError as error:
        raise PluginError(f"cannot read {PLUGIN_FILE} at {commit[:12]}: {error}") from error
    # NUL-separated "<mode> <type> <object>\t<path>" records. Exactly one,
    # for exactly our path: pathspec matching can be case-insensitive.
    records = [
        record for record in listing.split("\0") if record.split("\t", 1)[-1] == PLUGIN_FILE
    ]
    if len(records) != 1:
        raise PluginError(f"there is no {PLUGIN_FILE} at {commit[:12]}")
    # Only a regular file counts. A symlink would be read as its target's
    # name, and a tree is not a file at all.
    mode, kind, blob = records[0].split("\t", 1)[0].split()
    if kind != "blob" or mode not in ("100644", "100755"):
        raise PluginError(f"{PLUGIN_FILE} at {commit[:12]} is not a regular file (mode {mode})")
    done = gitcmd.run(repo, "cat-file", "blob", blob)
    if done.returncode != 0:
        raise PluginError(f"cannot read {PLUGIN_FILE} at {commit[:12]}: {gitcmd.text(done.stderr)}")
    try:
        # TOML documents are UTF-8 by definition (TOML 1.0, "Spec").
        return parse_plugin(done.stdout.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise PluginError(f"{PLUGIN_FILE} at {commit[:12]}: not UTF-8: {error}") from error
    except PluginError as error:
        raise PluginError(f"{PLUGIN_FILE} at {commit[:12]}: {error}") from error


def _resolve_commit(repo: Path, revision: str) -> str:
    """The full id of the commit ``revision`` names.

    ``--end-of-options`` keeps a revision that begins with ``-`` from being
    read as an option, and ``^{commit}`` refuses anything that is not a
    commit, such as ``HEAD:path``, which names a tree or a blob.
    """
    try:
        done = gitcmd.run(
            repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{revision}^{{commit}}"
        )
    except gitcmd.GitError as error:
        raise PluginError(str(error)) from error
    if done.returncode != 0:
        raise PluginError(f"{revision!r} does not name a commit")
    return gitcmd.text(done.stdout)


def parse_plugin(text: str) -> Plugin:
    """Validate the text of a plug-in file.

    Raises:
        PluginError: naming the first problem found.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise PluginError(f"not valid TOML: {error}") from error
    _reject_unknown_keys(data)

    landing_branch = data.get("landing_branch")
    if not isinstance(landing_branch, str) or not _is_branch_name(landing_branch):
        raise PluginError(
            "landing_branch is required, and must be a short branch name such as \"agents\""
        )

    store = data.get("store", {})
    hint = store.get("hint")
    if hint is not None and (not isinstance(hint, str) or not hint):
        raise PluginError("store.hint must be a non-empty string")

    siblings = data.get("siblings", {})
    pins = siblings.get("pins")
    if pins is not None:
        pins = _command("siblings.pins", pins)

    return Plugin(landing_branch=landing_branch, store_hint=hint, sibling_pins=pins)


def _reject_unknown_keys(data: dict[str, Any]) -> None:
    for key, value in data.items():
        if key not in _SCHEMA:
            raise PluginError(f"unknown key '{key}'")
        allowed = _SCHEMA[key]
        if allowed is None:
            continue
        if not isinstance(value, dict):
            raise PluginError(f"'{key}' must be a table")
        for inner in value:
            if inner not in allowed:
                raise PluginError(f"unknown key '{key}.{inner}'")


def _command(name: str, value: Any) -> tuple[str, ...]:
    """Validate an argv list: non-empty, every element a non-empty string."""
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(part, str) and part for part in value)
    ):
        raise PluginError(f"{name} must be a command: a non-empty list of non-empty strings")
    return tuple(value)


# The parts of git's ref-name rules (git-check-ref-format(1),
# https://git-scm.com/docs/git-check-ref-format) that a short branch name can
# break, plus two of our own: no "refs/" prefix, because the plug-in names a
# branch, not a ref; and not "HEAD", which git would read as the current
# checkout rather than a branch.
_FORBIDDEN_IN_REF = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//")


def _is_branch_name(name: str) -> bool:
    if not name or name in ("@", "HEAD") or name.startswith(("-", "/", "refs/")):
        return False
    if name.endswith(("/", ".")) or _FORBIDDEN_IN_REF.search(name):
        return False
    return all(
        part and not part.startswith(".") and not part.endswith(".lock")
        for part in name.split("/")
    )
