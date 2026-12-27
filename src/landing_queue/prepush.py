"""The pre-push hook client: what a push to a queue-managed repository is told.

A project that lands through the queue lists this hook first among its
``pre-push`` hooks (prek's ``landing-pre-push-check``, or git's own hook
through ``landing-queue pre-push-check``). Its checks are quick, and each
message is printed as soon as it is known, so a warning arrives within
seconds, before any slow hook starts. For each pushed branch:

* **The landing branch** (the plug-in's ``landing_branch``):
  - while a queue gate holds it (:mod:`landing_queue.hold`), the push is
    warned that it races the gate, with the time left; it goes through,
    unless the project sets ``hold.refuse``, when it is refused. Holds are
    read where the push goes, first, before anything slower; the pusher's
    own queue instance is exempt, and an unreadable hold means not held;
  - in ``queue`` mode (:mod:`landing_queue.queueconfig`) the push is told
    that the queue lands registered branches, and goes through.
* **A registered branch** (an active registry entry): **R1**. Its new tip
  must contain the branch's tip on the remote and its last landed snapshot;
  otherwise the push is refused with "merge, do not rebase", because the
  queue would land a snapshot its owner has since discarded. This is the
  hook's only refusal of the project's own choosing, and it concerns the
  session's own branch, never the landing branch. Deleting a registered
  branch goes through, with a reminder to close the registration. In a
  shallow clone, whose history may stop short of those commits, R1 is not
  checked, and the hook says so.
* **Any other branch** is never refused.

**The queue's own writes** (the landing policy's "no write skips a
hook", and its rule for how they are recognised). The queue
pushes its holds, its lease and its records with this hook on. They are
recognised by the push's destination ref alone, never by a commit message
or any other property the pusher controls, and every commit a push brings
to one of these refs must change only record paths:

* a **hold ref** (:func:`landing_queue.refnames.is_hold_ref`) must point at
  a commit the remote already has (its landing branch contains it); it
  brings no commit;
* the **lease ref** (:func:`landing_queue.refnames.is_lease_ref`) may bring
  only commits that change ``lease.toml`` alone;
* the **record store's branch**, recognised only when this hook runs in
  the record store's own clone (``LANDING_STORE``), may bring only commits
  that change paths under ``landing/``.

A push to one of these refs that brings anything else is refused, whatever
else it holds. A push whose every update is one of them passes at once and
says nothing. Any other push gets the full checks below; a near miss (a
branch named like a hold, say) is an ordinary ref.

**Which pushes.** Only a push to the project's own remote is judged: the
remote ``LANDING_REMOTE`` names (``origin`` by default), by name or by one
of its urls. A push to a fork or any other remote is left alone, since
the registry describes the branches on the project's remote.

**The plug-in** is read from the landing branch as last fetched from that
remote (``refs/remotes/<remote>/<landing_branch>``), never from a pushed
commit while that ref exists, so a candidate cannot weaken the checks it
is judged by (see :func:`_plugin` for how the branch is found).
A repository with no valid plug-in is not managed, and the hook says
nothing.

**Failing open.** The mode and R1 need the record store
(:mod:`landing_queue.hookenv` finds it), read with a short time limit
(:data:`STORE_TIMEOUT`, or ``LANDING_STORE_TIMEOUT`` seconds, at most four
times that). Without one, or when it cannot be read in time,
the hook takes ``direct`` mode, skips R1, and says so with the remedy:
every push it lets through still meets the full gate, so this is safe. An
error the hook does not expect lets the push through too, with one line
saying so. Exit status: 0 to let the push through, 1 to refuse it.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO

from landing_queue import gitcmd, hookenv
from landing_queue.hold import check_holds, exempt_instances, hold_message
from landing_queue.plugin import Plugin, PluginError, load_plugin
from landing_queue.queueconfig import QueueConfigError, config_path, parse_mode
from landing_queue.refnames import is_branch_name, is_hold_ref, is_lease_ref, is_queue_ref
from landing_queue.registry import BranchEntry, RegistryError, entry_path, parse_entry
from landing_queue.store import RecordStore, StoreError

PREFIX = "landing-queue: "

#: How long the record store may take to answer, in seconds, unless
#: ``LANDING_STORE_TIMEOUT`` says otherwise. A push waits for it, so a store
#: that does not answer in time is treated as absent.
STORE_TIMEOUT = 15.0


def _store_timeout(environ: Mapping[str, str]) -> float:
    try:
        value = float(environ.get("LANDING_STORE_TIMEOUT", ""))
    except ValueError:
        return STORE_TIMEOUT
    return value if 0 < value <= STORE_TIMEOUT * 4 else STORE_TIMEOUT

Ref = tuple[str, str, str, str]


def _plugin(checkout: Path, remote: str, refs: Sequence[Ref]) -> tuple[Plugin | None, str]:
    """The plug-in from the landing branch as last fetched from ``remote``,
    and, when there is none, one line saying where it was looked for.

    A branch name is taken from the remote's default branch as last fetched
    (``refs/remotes/<remote>/HEAD``), from the pushed branches, then from
    each pushed commit's plug-in, and
    accepted only when ``refs/remotes/<remote>/<name>`` exists and the
    plug-in there names that same branch: the plug-in then comes from that
    ref, never from a pushed commit, so a candidate cannot weaken its own
    checks. The default branch need not be the landing branch, nor hold a
    plug-in (a product repository defaults to ``stable`` and lands on
    ``dev``). Only when no named branch has a remote-tracking ref at all is
    a pushed commit's own plug-in used.
    """
    def load(revision: str) -> Plugin | None:
        try:
            return load_plugin(checkout, revision)
        except PluginError:
            return None

    def tracked(name: str) -> bool:
        return bool(gitcmd.try_git(checkout, "rev-parse", "--verify", "--quiet",
                                   f"refs/remotes/{remote}/{name}"))

    names: list[str] = []
    default = load(f"refs/remotes/{remote}/HEAD")
    if default is not None:
        names.append(default.landing_branch)
    # The pushed branches themselves: a push to the landing branch finds
    # its plug-in there even when the default branch has none and a pushed
    # commit names another branch.
    names += [ref[len("refs/heads/"):] for _, _, ref, _ in refs if ref.startswith("refs/heads/")]
    own: Plugin | None = None
    named: list[str] = [default.landing_branch] if default is not None else []
    for _, local, _, _ in refs:
        if hookenv.is_zero(local):
            continue
        found = load(local)
        if found is not None:
            own = own or found
            names.append(found.landing_branch)
            named.append(found.landing_branch)
    for name in dict.fromkeys(names):
        if not tracked(name):
            continue
        at_tip = load(f"refs/remotes/{remote}/{name}")
        if at_tip is not None and at_tip.landing_branch == name:
            return at_tip, ""
    if own is not None and not any(tracked(name) for name in named):
        return own, ""
    if default is None and own is None:
        return None, ""  # no plug-in anywhere: a repository the queue does not manage
    head = gitcmd.try_git(checkout, "symbolic-ref", "--quiet", "--short",
                          f"refs/remotes/{remote}/HEAD")
    return None, (f"cannot confirm the landing branch's plug-in: the branch named by "
                  f"{remote}'s default branch{' (' + head + ')' if head else ''} or the pushed "
                  f"commits ({', '.join(dict.fromkeys(named))}) has no plug-in naming it as "
                  "last fetched, so the landing queue's checks were skipped; fetch it")


def _contains(checkout: Path, descendant: str, ancestor: str) -> bool:
    """Whether ``descendant`` contains ``ancestor``. An ancestor this clone
    does not have is not contained: the new tip cannot hold it."""
    try:
        done = gitcmd.run(checkout, "merge-base", "--is-ancestor", ancestor, descendant,
                          timeout=hookenv.GIT_TIMEOUT)
    except gitcmd.GitError:
        return False
    return done.returncode == 0


def _is_shallow(checkout: Path) -> bool:
    return gitcmd.try_git(checkout, "rev-parse", "--is-shallow-repository") == "true"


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


def _read_store(store_dir: str, branch: str, repo: str, branches: Sequence[str],
                timeout: float) -> _StoreView:
    """Raises: StoreError, QueueConfigError, RegistryError, UnicodeDecodeError."""
    # A failed fetch is followed by an ls-remote, so each gets half: the
    # whole read stays within ``timeout``.
    store = RecordStore(Path(store_dir), branch=branch, timeout=timeout / 2)
    try:
        # Private refs a hook interrupted mid-read left behind (best effort).
        store.prune_private_refs()
    except (StoreError, gitcmd.GitError):
        pass
    with store.snapshot() as snap:
        mode = parse_mode(snap.read(config_path(repo)), config_path(repo))
        entries: dict[str, BranchEntry | None] = {}
        for name in branches:
            if not is_branch_name(name):
                continue  # no entry can name it; it is not a registered branch
            data = snap.read(entry_path(repo, name))
            entries[name] = None if data is None else parse_entry(data.decode("utf-8"))
    return _StoreView(mode, entries)


#: The paths a record commit may change: the queue's records in the store.
RECORD_PATHS = ("landing/",)
#: The one file a lease commit holds.
LEASE_FILE = "lease.toml"


def _new_commits(checkout: Path, local: str, remote_old: str) -> list[str] | None:
    """The commits a ref update brings that the remote does not have, as
    far as this repository can tell: those reachable from ``local`` and
    neither from the ref's old value nor from any remote-tracking ref.
    ``None`` when git cannot say."""
    args = ["rev-list", local, "--not", "--remotes"]
    if not hookenv.is_zero(remote_old):
        args.append(remote_old)
    done = gitcmd.run(checkout, *args, timeout=60, extra_env=_NO_FETCH)
    if done.returncode != 0:
        return None
    return gitcmd.text(done.stdout).split()


def _changed_paths(checkout: Path, commit: str) -> list[str] | None:
    """Every path ``commit`` changes, against each of its parents (or none,
    for a root commit); ``None`` when git cannot say."""
    done = gitcmd.run(checkout, "diff-tree", "-r", "-z", "-m", "--root", "--no-commit-id",
                      "--no-renames", "--name-only", commit, timeout=60,
                      extra_env=_NO_FETCH)
    if done.returncode != 0:
        return None
    return [os.fsdecode(name) for name in done.stdout.split(b"\0") if name]


#: Never fetch a missing object from inside the hook (a partial clone would).
_NO_FETCH = {"GIT_NO_LAZY_FETCH": "1"}


def _on_remote(checkout: Path, url: str, commit: str) -> bool:
    """Whether a branch on the remote contains ``commit``: one ``ls-remote``,
    then one ``rev-list`` against the tips this repository holds."""
    done = gitcmd.run(checkout, "ls-remote", "--heads", "--end-of-options", url, timeout=60)
    if done.returncode != 0:
        return False
    tips = [line.split("\t", 1)[0] for line in gitcmd.text(done.stdout).splitlines()]
    if not tips:
        return False
    present = gitcmd.run(checkout, "cat-file", "--batch-check=%(objectname) %(objecttype)",
                         input_bytes=("\n".join(tips) + "\n").encode(), timeout=60,
                         extra_env=_NO_FETCH)
    held = [line.split()[0] for line in gitcmd.text(present.stdout).splitlines()
            if line.endswith(" commit")]
    if not held:
        return False
    outside = gitcmd.run(checkout, "rev-list", "-n1", commit, "--not", *held, timeout=60,
                         extra_env=_NO_FETCH)
    return outside.returncode == 0 and not gitcmd.text(outside.stdout)


def queue_push(checkout: Path, url: str, refs: Sequence[Ref],
               store_branch: str | None) -> tuple[str, str]:
    """How a push stands against the queue's own namespaces.

    Returns ``("queue", "")`` when every update goes to one of them and
    brings only record content, ``("refuse", reason)`` when an update to
    one of them brings anything else, and ``("other", "")`` otherwise.
    ``store_branch`` is the record store's branch when this repository is
    the record store's clone, else ``None``.
    """
    try:
        return _queue_push(checkout, url, refs, store_branch)
    except gitcmd.GitError as error:
        # Inside the queue's namespaces, a check that cannot finish refuses;
        # it never lets the push through unchecked.
        if any(is_queue_ref(ref) or (store_branch is not None
                                     and ref == f"refs/heads/{store_branch}")
               for _, _, ref, _ in refs):
            return "refuse", f"cannot check the push to the queue's refs: {error}"
        return "other", ""


def _queue_push(checkout: Path, url: str, refs: Sequence[Ref],
                store_branch: str | None) -> tuple[str, str]:
    queue = bool(refs)
    for _, local, remote_ref, remote_old in refs:
        if is_hold_ref(remote_ref):
            if not hookenv.is_zero(local) and not _on_remote(checkout, url, local):
                return "refuse", (f"{remote_ref} must point at a commit the remote already "
                                  "has")
            continue
        if is_lease_ref(remote_ref):
            allowed = lambda path: path == LEASE_FILE  # noqa: E731
        elif store_branch is not None and remote_ref == f"refs/heads/{store_branch}":
            allowed = lambda path: path.startswith(RECORD_PATHS)  # noqa: E731
        else:
            queue = False
            continue
        if hookenv.is_zero(local):
            continue  # a deletion brings nothing
        commits = _new_commits(checkout, local, remote_old)
        if commits is None:
            return "refuse", f"cannot tell what the push to {remote_ref} brings"
        for commit in commits:
            paths = _changed_paths(checkout, commit)
            if paths is None:
                return "refuse", f"cannot tell what {commit[:12]} changes"
            stray = [path for path in paths if not allowed(path)]
            if stray:
                return "refuse", (f"{remote_ref} takes only record paths, and {commit[:12]} "
                                  f"changes {', '.join(stray[:5])}")
    return ("queue" if queue else "other"), ""


def queue_refs_only(refs: Sequence[Ref]) -> bool:
    """Whether a push updates the queue's own refs and nothing else."""
    return bool(refs) and all(is_queue_ref(remote_ref) for _, _, remote_ref, _ in refs)


def check_push(
    checkout: Path,
    remote: str,
    url: str,
    refs: Sequence[Ref],
    environ: Mapping[str, str],
    now: int,
    say: Callable[[str], None],
) -> int:
    """Judge one push, passing each message to ``say`` as soon as it is
    known; return the exit status."""
    store = hookenv.find_store(environ)
    in_store = store is not None and Path(store).resolve() == checkout.resolve()
    kind, reason = queue_push(checkout, url, refs,
                              hookenv.store_branch(store, environ) if in_store else None)
    if kind == "refuse":
        say(f"refused: {reason}")
        return 1
    if kind == "queue":
        return 0
    project = hookenv.project_remote(str(checkout), remote, url, environ)
    if project is None:
        return 0
    branches = [ref[len("refs/heads/"):] for _, _, ref, _ in refs if ref.startswith("refs/heads/")]
    if not branches:
        return 0
    plugin, missing = _plugin(checkout, project, refs)
    if plugin is None:
        # Said only when a plug-in was seen but none could be trusted; a
        # repository with none anywhere is simply not managed.
        if missing:
            say(missing)
        return 0
    status = 0
    repo = hookenv.repo_name(url, environ)

    # Holds first: they need only the remote, and the warning must not wait
    # on the record store.
    for _, local, remote_ref, _ in refs:
        if remote_ref != f"refs/heads/{plugin.landing_branch}" or hookenv.is_zero(local):
            continue
        # The project's own cap is the queue's: a reader's cap constant may
        # never be shorter than it (policy "the hold").
        held = check_holds(checkout, url, now, exempt_instances(environ), cap=plugin.hold.cap)
        if held.in_force:
            say(hold_message(held.in_force, now, plugin.landing_branch, plugin.hold.refuse,
                             plugin.hold.cap))
            if plugin.hold.refuse:
                status = 1

    view: _StoreView | None = None
    store_dir = hookenv.find_store(environ)
    remedy = (f"set LANDING_STORE to a clone of the record store"
              f"{' (' + plugin.store_hint + ')' if plugin.store_hint else ''}")
    configured = bool(environ.get("LANDING_STORE", ""))
    if store_dir is None and configured:
        # Configured but not there: an unknown, not a pass.
        say(f"cannot read the record store ({environ['LANDING_STORE']} is not a clone): "
            "the push is refused, since whether this branch is the queue's cannot be told")
        return 1
    if store_dir is None and exempt_instances(environ):
        # The queue names its own store on every push it makes; its push
        # never takes the developer's path below.
        say("the queue's own push names no record store (LANDING_STORE): refused")
        return 1
    if store_dir is None:
        # Absent altogether: a developer's push goes through, and the queue
        # checks the branch again, authoritatively, at admission.
        say(f"WARNING: no record store is configured (LANDING_STORE is unset), so direct "
            f"mode is assumed and R1 is not checked here; the queue checks it at "
            f"admission. {remedy}")
    else:
        store_ref = hookenv.store_branch(store_dir, environ)
        if store_ref is None:
            say(f"cannot read the record store: its branch at {store_dir} cannot be told "
                "(set LANDING_STORE_BRANCH); the push is refused")
            return 1
        else:
            try:
                view = _read_store(store_dir, store_ref, repo, branches,
                                   _store_timeout(environ))
            except (StoreError, QueueConfigError, RegistryError, UnicodeDecodeError) as error:
                # A store that is there but cannot be read is an unknown, not
                # a pass: the push is refused until it can be read.
                say(f"cannot read the record store ({error}): the push is refused, since "
                    "whether this branch is the queue's cannot be told")
                return 1

    shallow: bool | None = None
    for _, local, remote_ref, _ in refs:
        if not remote_ref.startswith("refs/heads/"):
            continue
        branch = remote_ref[len("refs/heads/"):]
        found = view.entries.get(branch) if view is not None else None
        # A registered branch is a session's, never the landing branch,
        # whatever a plug-in says: a candidate whose own pushed plug-in
        # names its branch must not be spared R1 (an external review).
        if branch == plugin.landing_branch and (found is None or found.state != "active"):
            if view is not None and view.mode == "queue" and not hookenv.is_zero(local):
                say(f"{repo} lands through the queue (in queue mode): this direct push to "
                    f"{branch} goes through, but you can register your branch and push it "
                    "instead, and the queue lands it")
            continue
        if found is None or found.state != "active":
            continue
        if hookenv.is_zero(local):
            say(f"{branch} is registered with the landing queue: when its session ends, run "
                "`landing-queue close` for it")
            continue
        if shallow is None:
            shallow = _is_shallow(checkout)
        if shallow:
            say(f"this clone is shallow, so R1 is not checked for {branch}: its history may "
                "stop short of the commits R1 compares")
            continue
        required: list[tuple[str, str]] = []
        tip, error = _remote_tip(checkout, url, branch)
        if tip is not None:
            required.append((tip, "its tip on the remote"))
        elif error is not None:
            say(f"cannot read {branch}'s tip on the remote ({error}); R1 is checked against "
                "its last landed snapshot only")
        if found.last_landed is not None:
            required.append((found.last_landed[0], "its last landed snapshot"))
        for commit, what in required:
            if not _contains(checkout, local, commit):
                say(f"refused: {branch} is registered with the landing queue, and this push "
                    f"drops {what} ({commit[:12]}). R1: merge, do not rebase or force-push a "
                    f"registered branch; fetch it, merge {commit[:12]} back in, and push again")
                status = 1
                break
    return status


def main(argv: Sequence[str], stdin: IO[str] | None, environ: Mapping[str, str],
         stderr: IO[str] | None = None) -> int:
    """Run the hook; return its exit status.

    Standard input is read only when git gave its arguments: prek gives
    none, and leaves standard input alone.
    """
    stderr = stderr or sys.stderr

    def say(message: str) -> None:
        stderr.write(PREFIX + message + "\n")
        stderr.flush()

    try:
        argv = list(argv)
        text = stdin.read() if len(argv) >= 2 and stdin is not None else ""
        remote, url, refs = hookenv.read_push(argv, text, environ)
        if not refs:
            return 0
        top = gitcmd.try_git(Path(os.getcwd()), "rev-parse", "--show-toplevel")
        checkout = Path(top) if top else Path(os.getcwd())
        return check_push(checkout, remote or url, url or remote, refs, environ,
                          int(time.time()), say)
    except Exception as error:  # noqa: BLE001 - the hook must never block a push by failing
        say(f"the landing queue's checks failed ({type(error).__name__}: {error}); the push "
            "goes through without them")
        return 0


__all__ = ["STORE_TIMEOUT", "check_push", "main", "queue_refs_only"]
