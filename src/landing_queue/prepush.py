"""The pre-push hook client: what a push to a queue-managed repository is told.

A project that lands through the queue lists this hook first among its
``pre-push`` hooks (prek's ``landing-pre-push-check``, or git's own hook
through ``landing-queue pre-push-check``). Its checks are quick, so its
messages arrive within seconds, before any slow hook starts. For each
pushed branch:

* **The landing branch** (the plug-in's ``landing_branch``):
  - while a queue gate holds it (:mod:`landing_queue.hold`), the push is
    warned that it races the gate, with the time left; it goes through,
    unless the project sets ``hold.refuse``, when it is refused. Holds are
    read where the push goes, and the pusher's own queue instance is
    exempt. An unreadable hold means not held;
  - in ``queue`` mode (:mod:`landing_queue.queueconfig`) the push is told
    that the queue lands registered branches, and goes through.
* **A registered branch** (an active registry entry): **R1**. Its new tip
  must contain the branch's tip on the remote and its last landed snapshot;
  otherwise the push is refused with "merge, do not rebase", because the
  queue would land a snapshot its owner has since discarded. This is the
  hook's only refusal of the project's own choosing, and it concerns the
  session's own branch, never the landing branch. Deleting a registered
  branch goes through, with a reminder to close the registration.
* **Any other branch** is never refused.

**Failing open.** The mode and R1 need the record store
(:mod:`landing_queue.hookenv` finds it). Without one, or when it cannot be
read, the hook takes ``direct`` mode, skips R1, and says so with the
remedy: every push it lets through still meets the full gate, so this is
safe. A repository whose landing tip and pushed commits hold no valid
plug-in is not managed, and the hook says nothing.

The plug-in is read from the landing branch as last fetched
(``refs/remotes/<remote>/<landing_branch>``), whose name is first read
from a pushed commit or the remote's default branch. Exit status: 0 to let
the push through, 1 to refuse it.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO

from landing_queue import gitcmd, hookenv
from landing_queue.hold import check_holds, exempt_instances, hold_message
from landing_queue.plugin import Plugin, PluginError, load_plugin
from landing_queue.queueconfig import MODES, QueueConfigError, config_path, parse_mode
from landing_queue.registry import BranchEntry, RegistryError, entry_path, parse_entry
from landing_queue.store import RecordStore, StoreError

PREFIX = "landing-queue: "


def _plugin(checkout: Path, remote: str, refs: Sequence[tuple[str, str, str, str]]) -> Plugin | None:
    """The plug-in from the landing branch as last fetched, or from a pushed
    commit when that ref is missing; ``None`` when nothing holds a valid one."""
    tried = [local for _, local, _, _ in refs if not hookenv.is_zero(local)]
    tried.append(f"refs/remotes/{remote}/HEAD")
    first = None
    for revision in tried:
        try:
            first = load_plugin(checkout, revision)
            break
        except PluginError:
            continue
    if first is None:
        return None
    try:
        return load_plugin(checkout, f"refs/remotes/{remote}/{first.landing_branch}")
    except PluginError:
        return first


def _contains(checkout: Path, descendant: str, ancestor: str) -> bool:
    """Whether ``descendant`` contains ``ancestor``. An ancestor this clone
    does not have is not contained: the new tip cannot hold it."""
    try:
        done = gitcmd.run(checkout, "merge-base", "--is-ancestor", ancestor, descendant,
                          timeout=hookenv.GIT_TIMEOUT)
    except gitcmd.GitError:
        return False
    return done.returncode == 0


def _remote_tip(checkout: Path, url: str, branch: str) -> tuple[str | None, str | None]:
    """The branch's tip where the push goes, and an error when it cannot be read."""
    try:
        done = gitcmd.run(checkout, "ls-remote", "--end-of-options", url, f"refs/heads/{branch}",
                          timeout=hookenv.GIT_TIMEOUT)
    except gitcmd.GitError as error:
        return None, str(error)
    if done.returncode != 0:
        return None, gitcmd.text(done.stderr) or f"git ls-remote exited {done.returncode}"
    for line in gitcmd.text(done.stdout).splitlines():
        oid, _, name = line.partition("\t")
        if name == f"refs/heads/{branch}":
            return oid, None
    return None, None


class _StoreView:
    """The store's mode and registry entries, from one fetch."""

    def __init__(self, mode: str, entries: dict[str, BranchEntry | None]) -> None:
        self.mode = mode
        self.entries = entries


def _read_store(store_dir: str, branch: str, repo: str, branches: Sequence[str]) -> _StoreView:
    """Raises: StoreError, QueueConfigError, RegistryError."""
    store = RecordStore(Path(store_dir), branch=branch)
    with store.snapshot() as snap:
        mode = parse_mode(snap.read(config_path(repo)), config_path(repo))
        entries: dict[str, BranchEntry | None] = {}
        for name in branches:
            data = snap.read(entry_path(repo, name))
            entries[name] = None if data is None else parse_entry(data.decode("utf-8"))
    return _StoreView(mode, entries)


def check_push(
    checkout: Path,
    remote: str,
    url: str,
    refs: Sequence[tuple[str, str, str, str]],
    environ: Mapping[str, str],
    now: int,
) -> tuple[int, list[str]]:
    """The hook's verdict on one push: ``(exit status, messages)``."""
    plugin = _plugin(checkout, remote, refs)
    if plugin is None:
        return 0, []
    messages: list[str] = []
    status = 0
    branches = [ref[len("refs/heads/"):] for _, _, ref, _ in refs if ref.startswith("refs/heads/")]
    if not branches:
        return 0, []

    view: _StoreView | None = None
    store_dir = hookenv.find_store(str(checkout), environ)
    repo = hookenv.repo_name(url, environ)
    remedy = (f"set LANDING_STORE to a clone of the record store"
              f"{' (' + plugin.store_hint + ')' if plugin.store_hint else ''}")
    if store_dir is None:
        messages.append(f"no record store found, so direct mode is assumed and R1 is not "
                        f"checked: {remedy}")
    else:
        store_ref = hookenv.store_branch(store_dir, environ)
        if store_ref is None:
            messages.append(f"cannot tell the record store's branch at {store_dir} (set "
                            "LANDING_STORE_BRANCH): direct mode is assumed and R1 is not checked")
        else:
            try:
                view = _read_store(store_dir, store_ref, repo,
                                   [b for b in branches if b != plugin.landing_branch])
            except (StoreError, QueueConfigError, RegistryError, UnicodeDecodeError) as error:
                messages.append(f"cannot read the record store ({error}): direct mode is "
                                "assumed and R1 is not checked")

    for _, local, remote_ref, _ in refs:
        if not remote_ref.startswith("refs/heads/"):
            continue
        branch = remote_ref[len("refs/heads/"):]
        if branch == plugin.landing_branch:
            if hookenv.is_zero(local):
                continue
            # The project's own cap is the queue's: a reader's cap constant
            # may never be shorter than it (policy "the hold").
            held = check_holds(checkout, url, now, exempt_instances(environ),
                               cap=plugin.hold.cap)
            if held.in_force:
                messages.append(hold_message(held.in_force, now, branch, plugin.hold.refuse,
                                             plugin.hold.cap))
                if plugin.hold.refuse:
                    status = 1
            if view is not None and view.mode == "queue":
                messages.append(f"{repo} lands through the queue (in queue mode): this direct "
                                f"push to {branch} goes through, but you can register your "
                                "branch and push it instead, and the queue lands it")
            continue
        found = view.entries.get(branch) if view is not None else None
        if found is None or found.state != "active":
            continue
        if hookenv.is_zero(local):
            messages.append(f"{branch} is registered with the landing queue: when its session "
                            "ends, run `landing-queue close` for it")
            continue
        required: list[tuple[str, str]] = []
        tip, error = _remote_tip(checkout, url, branch)
        if tip is not None:
            required.append((tip, "its tip on the remote"))
        elif error is not None:
            messages.append(f"cannot read {branch}'s tip on the remote ({error}); R1 is checked "
                            "against its last landed snapshot only")
        if found.last_landed is not None:
            required.append((found.last_landed[0], "its last landed snapshot"))
        for commit, what in required:
            if not _contains(checkout, local, commit):
                messages.append(
                    f"refused: {branch} is registered with the landing queue, and this push "
                    f"drops {what} ({commit[:12]}). R1: merge, do not rebase or force-push a "
                    f"registered branch; fetch it, merge {commit[:12]} back in, and push again")
                status = 1
                break
    return status, messages


def main(argv: Sequence[str], stdin: IO[str] | None, environ: Mapping[str, str],
         stderr: IO[str] | None = None) -> int:
    """Run the hook; return its exit status."""
    stderr = stderr or sys.stderr
    text = "" if stdin is None or stdin.isatty() else stdin.read()
    remote, url, refs = hookenv.read_push(list(argv), text, environ)
    if not refs:
        return 0
    top = gitcmd.try_git(Path(os.getcwd()), "rev-parse", "--show-toplevel")
    checkout = Path(top) if top else Path(os.getcwd())
    status, messages = check_push(checkout, remote or url, url or remote, refs, environ,
                                  int(time.time()))
    for message in messages:
        stderr.write(PREFIX + message + "\n")
    return status


__all__ = ["MODES", "check_push", "main"]
