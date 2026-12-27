"""The local git configuration of the queue's checkouts: an allow-list.

Git runs programs that a repository's own configuration names
(``core.fsmonitor``, ``core.sshCommand``, ``filter.*``, a remote's
``uploadpack``, a URL rewritten to ``ext::``, an included file that names
any of them). The queue runs git in its gate checkout, its sibling
checkouts and their submodules, and while candidate code runs as the
queue's own user it could write their configuration. So each of those
configuration files may hold **only** the keys the queue itself writes,
with the values it writes, and anything else refuses (the landing-queue
specification's allow-list, the same as agent-harbor's):

* ``core.repositoryformatversion``, ``core.filemode``, ``core.bare``,
  ``core.logallrefupdates``, ``core.ignorecase``, ``core.precomposeunicode``;
* ``core.worktree``, in a submodule's own configuration only, pointing into
  its own superproject;
* ``extensions.objectformat``, and no other extension (so git never reads
  a ``config.worktree`` file);
* ``remote.<name>.url`` (``https://`` or ``file://``, with no user
  information) and ``remote.<name>.fetch``; never ``pushurl``;
* ``branch.<name>.remote`` and ``branch.<name>.merge``;
* ``submodule.<name>.url``, ``submodule.<name>.active``, and
  ``submodule.<name>.update`` with the value ``checkout`` only.

**Reading a file as data.** The file is opened by this module with
``O_NOFOLLOW | O_NONBLOCK``, checked with ``fstat`` on that descriptor (a
regular file, within :data:`MAX_BYTES`), read with a cap, and its bytes
are piped to ``git config --file - --no-includes --null --list`` run from
``/``. git never opens the path itself, so a link or a FIFO swapped in for
the file can neither redirect the read nor hang it, and an ``include`` is
never followed.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

from landing_queue import gitcmd

#: The largest configuration file read.
MAX_BYTES = 256 * 1024

_PLAIN_KEYS = frozenset({
    "core.repositoryformatversion", "core.filemode", "core.bare",
    "core.logallrefupdates", "core.ignorecase", "core.precomposeunicode",
    "extensions.objectformat",
})
_SECTIONED = re.compile(r"(remote|branch|submodule)\.(.+)\.([A-Za-z0-9-]+)")
_ALLOWED_SUBKEYS = {
    "remote": {"url", "fetch"},
    "branch": {"remote", "merge"},
    "submodule": {"url", "active", "update"},
}


class LocalConfigError(Exception):
    """A configuration file could not be read as data."""


def read_config(path: Path) -> list[tuple[str, str]]:
    """The ``(key, value)`` pairs of one configuration file, read as data.

    Raises:
        LocalConfigError: the path is a link, not a regular file, too
            large, or not a configuration file git can parse.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise LocalConfigError(f"cannot open {path}: {error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise LocalConfigError(f"{path} is not a regular file")
        if info.st_size > MAX_BYTES:
            raise LocalConfigError(f"{path} is larger than {MAX_BYTES} bytes")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BYTES:
                raise LocalConfigError(f"{path} is larger than {MAX_BYTES} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    done = gitcmd.run(Path("/"), "config", "--file", "-", "--no-includes", "--null",
                      "--list", input_bytes=b"".join(chunks), timeout=30)
    if done.returncode != 0:
        raise LocalConfigError(f"{path} is not a configuration git can read: "
                               f"{gitcmd.text(done.stderr)}")
    pairs = []
    for record in done.stdout.split(b"\0"):
        if not record:
            continue
        key, _, value = record.partition(b"\n")
        pairs.append((key.decode("utf-8", "replace"), value.decode("utf-8", "replace")))
    return pairs


def url_problem(value: str) -> str | None:
    """Why ``value`` breaks the remote url rule, or ``None``."""
    parts = urlsplit(value)
    if parts.scheme not in ("https", "file"):
        return "is not an https:// or file:// URL"
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return "carries user information"
    return None


def check_pairs(pairs: list[tuple[str, str]], *, submodule_git_dir: Path | None = None,
                superproject: Path | None = None) -> list[str]:
    """The problems with one file's pairs, each naming the key; empty when
    every pair is allowed. ``submodule_git_dir`` and ``superproject`` are
    given for a submodule's own configuration."""
    problems = []
    for key, value in pairs:
        lowered = key.lower()
        if lowered in _PLAIN_KEYS:
            continue
        if lowered == "core.worktree":
            if submodule_git_dir is None or superproject is None:
                problems.append(f"{key} is allowed only in a submodule's configuration")
                continue
            target = Path(os.path.normpath(submodule_git_dir / value))
            root = Path(os.path.normpath(superproject))
            if target != root and root not in target.parents:
                problems.append(f"{key} = {value} points outside its superproject")
            continue
        found = _SECTIONED.fullmatch(key)
        if found is None:
            problems.append(f"{key} is not on the allow-list")
            continue
        section, _, sub = found.group(1).lower(), found.group(2), found.group(3).lower()
        if sub not in _ALLOWED_SUBKEYS[section]:
            problems.append(f"{key} is not on the allow-list")
            continue
        if section in ("remote", "submodule") and sub == "url":
            problem = url_problem(value)
            if problem:
                problems.append(f"{key} = {value} {problem}")
        if section == "submodule" and sub == "update" and value != "checkout":
            problems.append(f"{key} = {value} is not 'checkout'")
    return problems


def find_git_dir(checkout: Path) -> Path:
    """The checkout's git directory, found without running git.

    Git is never run inside the checkout for this: it would read the very
    configuration being checked (an ``include``, say) before it is checked.
    ``.git`` is read as data instead:

    * a real directory is the git directory;
    * a regular file is a gitfile, ``gitdir: <path>``, resolved against the
      checkout;
    * anything else (a link, say) refuses.

    The git directory must be inside the checkout, reached through no
    link: one outside it could be shared with, or written by, something
    the queue does not control.

    Raises:
        LocalConfigError: none of these holds.
    """
    dot_git = checkout / ".git"
    try:
        info = os.lstat(dot_git)
    except OSError as error:
        raise LocalConfigError(f"cannot read {dot_git}: {error}") from error
    if stat.S_ISDIR(info.st_mode):
        return dot_git
    if stat.S_ISLNK(info.st_mode):
        raise LocalConfigError(f"{dot_git} is a link")
    if not stat.S_ISREG(info.st_mode):
        raise LocalConfigError(f"{dot_git} is neither a directory nor a gitfile")
    try:
        fd = os.open(dot_git, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            text = os.read(fd, 4097).decode("utf-8")
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError) as error:
        raise LocalConfigError(f"cannot read the gitfile {dot_git}: {error}") from error
    lines = text.splitlines()
    if len(text) > 4096 or len(lines) != 1 or not lines[0].startswith("gitdir: "):
        raise LocalConfigError(f"{dot_git} is not a 'gitdir: <path>' gitfile")
    root = Path(os.path.normpath(os.path.abspath(checkout)))
    target = Path(os.path.normpath(root / lines[0][len("gitdir: "):]))
    if root not in target.parents:
        raise LocalConfigError(
            f"{dot_git} points outside the checkout, at {target}: each of the queue's "
            "checkouts must be a plain clone with its own .git directory (a linked worktree "
            "shares its configuration, refs and hooks with another repository)")
    # Every component from the checkout down must be a real directory.
    walk = root
    for part in target.relative_to(root).parts:
        walk = walk / part
        try:
            if not stat.S_ISDIR(os.lstat(walk).st_mode):
                raise LocalConfigError(f"{dot_git} reaches its git directory through "
                                       f"{walk}, which is a link or not a directory")
        except OSError as error:
            raise LocalConfigError(f"cannot read {walk}: {error}") from error
    return target


#: Files that make a git directory borrow another repository's state:
#: ``commondir`` (its configuration, refs and hooks; gitrepository-layout(5))
#: and object alternates (its objects). A queue checkout is a plain clone
#: and has neither.
_BORROWING = ("commondir", "objects/info/alternates")


def borrowed_state(git_dir: Path) -> list[str]:
    """The problems with ``git_dir`` borrowing another repository's state;
    empty for a plain clone's git directory. Any file of those names, of
    any type, refuses: a ``commondir`` would point git at configuration and
    hooks these checks never read."""
    problems = []
    for name in _BORROWING:
        path = git_dir / name
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            problems.append(f"cannot read {path}: {error}")
            continue
        problems.append(f"{path} makes the repository borrow another's state; a queue "
                        "checkout must be a plain clone")
    return problems


#: Files that make git read history other than the commits' own:
#: ``info/grafts`` and ``shallow`` change a commit's parents, and a
#: ``reftable`` directory holds refs (refs/replace/ among them) that are not
#: files these checks could read (gitrepository-layout(5)).
_REWRITING = ("info/grafts", "shallow", "reftable")


def rewritten_history(git_dir: Path) -> list[str]:
    """The problems with ``git_dir`` making git see other objects than the
    ones named: any replace ref (``refs/replace/``, loose or packed; with
    one, git reads another commit wherever the replaced one is named, so a
    check and a signature verification could pass on a commit other than
    the one pushed), grafts, a shallow file, or reftable refs. The queue
    also runs every git with ``GIT_NO_REPLACE_OBJECTS=1``; this refuses a
    checkout that tries anyway."""
    problems = []
    replace = git_dir / "refs" / "replace"
    try:
        info = os.lstat(replace)
    except FileNotFoundError:
        info = None
    except OSError as error:
        problems.append(f"cannot read {replace}: {error}")
        info = None
    if info is not None:
        if not stat.S_ISDIR(info.st_mode):
            problems.append(f"{replace} is not a directory")
        else:
            # Any entry but a real folder counts: a file is a ref, and a
            # link (to a folder or a file) is followed by git but not by
            # this walk, which never follows links, so it is refused unread.
            for folder, folders, names in os.walk(replace):
                if names or any(os.path.islink(os.path.join(folder, name))
                                for name in folders):
                    problems.append(f"{replace} holds replace refs")
                    break
    packed = git_dir / "packed-refs"
    try:
        with open(packed, "rb") as file:
            if any(b" refs/replace/" in line for line in file):
                problems.append(f"{packed} holds replace refs")
    except FileNotFoundError:
        pass
    except OSError as error:
        problems.append(f"cannot read {packed}: {error}")
    for name in _REWRITING:
        path = git_dir / name
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            problems.append(f"cannot read {path}: {error}")
            continue
        problems.append(f"{path} makes git read other history than the commits' own")
    return problems


def check_checkout(checkout: Path) -> list[str]:
    """The problems with a checkout's own configuration and its
    submodules' (``.git/modules/**/config``), each naming the file and the
    key; empty when all are allowed.
    """
    try:
        git_dir = find_git_dir(checkout)
    except LocalConfigError as error:
        return [str(error)]
    problems = borrowed_state(git_dir) + rewritten_history(git_dir)
    try:
        problems += [f"{git_dir / 'config'}: {p}"
                     for p in check_pairs(read_config(git_dir / "config"))]
    except LocalConfigError as error:
        problems.append(str(error))
    modules = git_dir / "modules"
    if modules.is_dir() and not modules.is_symlink():
        for config in sorted(modules.rglob("config")):
            if config.parent == modules or not config.parent.name:
                continue
            # A submodule's work tree is under the superproject's top level,
            # whose git directory holds this one.
            superproject = checkout
            problems += borrowed_state(config.parent) + rewritten_history(config.parent)
            try:
                problems += [f"{config}: {p}" for p in check_pairs(
                    read_config(config), submodule_git_dir=config.parent,
                    superproject=superproject)]
            except LocalConfigError as error:
                problems.append(str(error))
    return problems


__all__ = ["LocalConfigError", "MAX_BYTES", "borrowed_state", "check_checkout", "check_pairs",
           "find_git_dir", "read_config", "rewritten_history", "url_problem"]
