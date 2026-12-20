"""The record store: a git repository the queue and its users share.

The registry, the queue's configuration, its lease and its bounce records
live as files in one git repository, on one branch, so every session host
and the queue read the same state. Every write is a **compare-and-swap** on
that branch: fetch, compute the new file from the file as just fetched, make
a commit on top of the fetched tip, push it without forcing, and start again
from the fetch, after a short random pause, when the push lost the race to
another writer.

A session host keeps one checkout of the store that several sessions use at
once. So nothing here uses that checkout's working tree, index or current
branch, and no two calls share a ref:

* each read or write fetches the tip into a ref of its own, deleted when
  the call ends, and reads files from that tip, never from disk;
* a write builds its commit with git's plumbing (a private index file,
  ``write-tree``, ``commit-tree``) and pushes the commit by id.

Writes push with the store checkout's own pre-push hooks (the landing
policy's "no write skips a hook"): nothing here passes ``--no-verify`` or
sets ``core.hooksPath``. The hooks recognise the queue's lease ref by its
exact name (:func:`landing_queue.refnames.is_lease_ref`) and pass it. A
refusal is obeyed: the write fails with :class:`StoreError`, as any push
that cannot land does, and is never retried without hooks.

Paths are relative to the store's root and use ``/``. One limit follows
from storing one file per name: a file ``a.toml`` and a directory
``a.toml/`` cannot both exist.
"""

from __future__ import annotations

import contextlib
import functools
import os
import random
import re
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypeVar

from landing_queue import gitcmd, hookset
from landing_queue.refguard import guard_ref_move
from landing_queue.signing import Signer, SigningError
from landing_queue.processes import ProcessIdentity, is_gone, local_identity
from landing_queue.refnames import is_branch_name

#: How many times a write is retried after losing the race to another writer.
MAX_ATTEMPTS = 20

# A private ref older than this is a leftover, whoever made it.
_PRIVATE_REF_MAX_AGE = 24 * 3600

# Each call's private ref lives here, so concurrent calls never contend for
# a ref and the checkout's own branches never move.
_PRIVATE_REFS = "refs/landing-queue/store/"

T = TypeVar("T")


class StoreError(Exception):
    """The store could not be read or written."""


def _store_errors(method: Callable[..., T]) -> Callable[..., T]:
    """Report a git failure inside a store operation (a timeout, a git that
    cannot start) as :class:`StoreError`, the one error callers handle."""
    @functools.wraps(method)
    def wrapper(*args: Any, **kwargs: Any) -> T:
        try:
            return method(*args, **kwargs)
        except gitcmd.GitError as error:
            raise StoreError(f"git failed on the record store: {error}") from error
    return wrapper


class Snapshot:
    """The store's files at one fetched tip. Obtain with :meth:`RecordStore.snapshot`."""

    def __init__(self, checkout: Path, tip: str | None) -> None:
        self.checkout = checkout
        self.tip = tip

    @_store_errors
    def read(self, path: str) -> bytes | None:
        """The file's content at this tip, or None if it does not exist."""
        _check_path(path)
        if self.tip is None:
            return None
        listing = gitcmd.git(self.checkout, "ls-tree", "-z", "--full-tree", self.tip, "--", path)
        records = [r for r in listing.split("\0") if r.split("\t", 1)[-1] == path]
        if not records:
            return None
        mode, kind, blob = records[0].split("\t", 1)[0].split()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise StoreError(f"{path} in the record store is not a regular file")
        done = gitcmd.run(self.checkout, "cat-file", "blob", blob)
        if done.returncode != 0:
            raise StoreError(f"cannot read {path}: {gitcmd.text(done.stderr)}")
        return done.stdout

    @_store_errors
    def list(self, directory: str) -> list[str]:
        """Every file below ``directory`` at this tip, as store paths."""
        _check_path(directory)
        if self.tip is None:
            return []
        done = gitcmd.run(
            self.checkout, "ls-tree", "-r", "-z", "--name-only", "--full-tree", self.tip, "--", directory
        )
        if done.returncode != 0:
            raise StoreError(f"cannot list {directory}: {gitcmd.text(done.stderr)}")
        names = done.stdout.decode("utf-8", errors="replace").split("\0")
        prefix = directory.rstrip("/") + "/"
        return [name for name in names if name.startswith(prefix)]


class RecordStore:
    """One branch of a record-store repository, through a local checkout.

    Args:
        checkout: A clone of the store repository. Only its object
            database and its ``origin`` remote are used.
        branch: The store's branch on the remote.
        remote: The remote to read from and write to.
        timeout: How long each command that reaches the remote (fetch,
            ls-remote, push) may run, in seconds. A caller that must answer
            quickly, such as a push hook, passes a short one.
    """

    def __init__(self, checkout: Path, branch: str, remote: str = "origin",
                 timeout: float = gitcmd.DEFAULT_TIMEOUT,
                 managed_hooks: hookset.Manifest | None = None,
                 signer: Signer | None = None) -> None:
        if not is_branch_name(branch):
            raise StoreError(f"{branch!r} is not a branch name")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", remote):
            raise StoreError(f"{remote!r} is not a remote name")
        self.checkout = checkout
        self.branch = branch
        self.remote = remote
        self.timeout = timeout
        # With a manifest, the clone's hooks must be exactly the store set.
        self.managed_hooks = managed_hooks
        # The queue's signer with the switch on: every store commit is
        # signed and verified before it is pushed; None: unsigned.
        self.signer = signer

    def _guard(self) -> None:
        """Refuse to move a ref in a clone that fails the check before a
        ref move (refguard): its configuration, or its hooks."""
        problems = guard_ref_move(self.checkout, self.managed_hooks, "store")
        if problems:
            raise StoreError("the record store's clone is not as the queue left it:\n"
                             + "\n".join(problems))

    @_store_errors
    def prune_private_refs(self) -> int:
        """Delete private refs left by processes that are provably gone.

        :meth:`snapshot` deletes its ref when it ends, but a process killed
        outright (SIGKILL, the OOM killer) cannot. Each ref's name carries
        its process's identity (:mod:`landing_queue.processes`) and when it
        was made. A ref is deleted when its process is provably gone (same
        machine, boot and pid namespace as this one, and no such process),
        or when it is older than a day, whatever its identity: every git
        call is bounded by a timeout far shorter, so no live call still
        holds it. A ref named in any other form was not made by this code
        and is left alone. Returns how many were deleted.
        """
        self._guard()
        listed = gitcmd.git(self.checkout, "for-each-ref", "--format=%(refname)", _PRIVATE_REFS)
        pruned = 0
        for ref in listed.splitlines():
            parsed = _owner_of(ref.removeprefix(_PRIVATE_REFS))
            if parsed is None:
                continue
            owner, made = parsed
            if time.time() - made > _PRIVATE_REF_MAX_AGE or is_gone(owner):
                gitcmd.run(self.checkout, "update-ref", "-d", ref)
                pruned += 1
        return pruned

    @_store_errors
    def read_ref_file(self, ref: str, filename: str) -> tuple[bytes | None, str] | None:
        """A one-file ref's content and commit message, or None if the ref does not exist.

        The content is None when the ref's commit holds no such file.
        """
        _check_path(filename)
        for _ in range(MAX_ATTEMPTS):
            commit = self._remote_ref(ref)
            if commit is None:
                return None
            with self._fetched(ref) as fetched:
                if fetched != commit:
                    continue
                content = Snapshot(self.checkout, fetched).read(filename)
                return content, gitcmd.git(self.checkout, "show", "-s", "--format=%B", fetched)
        raise StoreError(f"cannot read {ref}: it kept moving")

    @_store_errors
    def update_ref_file(
        self,
        ref: str,
        filename: str,
        edit: Callable[[bytes | None, str | None], bytes | None],
        message: str,
    ) -> None:
        """Replace a ref that holds one small file, by compare-and-swap.

        For state rewritten often, such as a lease, which must not add a
        commit to the store's branch each time. The ref points at a commit
        with no parent whose tree holds only ``filename``. ``edit`` receives
        the file's content and the commit message as the ref now has them
        (None, None if the ref does not exist; None and a message if its
        commit holds no such file), and returns the new content, or None to
        delete the ref. The push names the value it expects to replace
        (``--force-with-lease``), so a writer that lost the race retries
        on the new value.

        Raises:
            StoreError: as :meth:`update`.
        """
        self._guard()
        if not ref.startswith("refs/") or not is_branch_name(ref.removeprefix("refs/")):
            raise StoreError(f"{ref!r} is not a ref name")
        _check_path(filename)
        for attempt in range(MAX_ATTEMPTS):
            old_commit = self._remote_ref(ref)
            old_content, old_message = None, None
            if old_commit is not None:
                with self._fetched(f"{ref}") as fetched:
                    if fetched != old_commit:
                        continue  # it moved between the two reads; start again
                    snap = Snapshot(self.checkout, fetched)
                    old_content = snap.read(filename)
                    old_message = gitcmd.git(self.checkout, "show", "-s", "--format=%B", fetched)
            new = edit(old_content, old_message)
            if old_commit is not None and new == old_content:
                return
            if new is None:
                if old_commit is None:
                    return
                spec = f":{ref}"
            else:
                spec = f"{self._single_file_commit(filename, new, message)}:{ref}"
            pushed = _hooked_push(
                self.checkout, "push", "--porcelain",
                f"--force-with-lease={ref}:{old_commit or ''}", self.remote, spec,
                timeout=self.timeout,
            )
            if pushed.returncode == 0:
                return
            if self._remote_ref(ref) == old_commit:
                raise StoreError(f"cannot write {ref}: {gitcmd.text(pushed.stderr)}")
            time.sleep(random.uniform(0, min(2.0, 0.05 * 2**attempt)))
        raise StoreError(f"cannot write {ref}: lost the race {MAX_ATTEMPTS} times")

    @contextmanager
    def snapshot(self) -> Iterator[Snapshot]:
        """Fetch the store's branch once, and read from that tip."""
        self._guard()
        ref = _private_ref()
        try:
            try:
                tip = self._fetch(ref)
            except gitcmd.GitError as error:
                raise StoreError(f"cannot fetch the record store: {error}") from error
            yield Snapshot(self.checkout, tip)
        finally:
            # A ref left behind is pruned later (prune_private_refs).
            with contextlib.suppress(gitcmd.GitError):
                gitcmd.run(self.checkout, "update-ref", "-d", ref)

    @contextmanager
    def _fetched(self, remote_ref: str) -> Iterator[str | None]:
        """Fetch one ref of the remote into a private ref; yield its commit."""
        ref = _private_ref()
        try:
            done = gitcmd.run(
                self.checkout, "fetch", "--quiet", "--no-tags", "--refmap=", self.remote,
                f"+{remote_ref}:{ref}", timeout=self.timeout,
            )
            yield gitcmd.git(self.checkout, "rev-parse", ref) if done.returncode == 0 else None
        finally:
            with contextlib.suppress(gitcmd.GitError):
                gitcmd.run(self.checkout, "update-ref", "-d", ref)

    def _remote_ref(self, ref: str) -> str | None:
        """The commit the remote's ``ref`` points at, or None."""
        listed = gitcmd.run(self.checkout, "ls-remote", self.remote, ref, timeout=self.timeout)
        if listed.returncode != 0:
            raise StoreError(f"cannot read {ref} from the record store: {gitcmd.text(listed.stderr)}")
        for line in gitcmd.text(listed.stdout).splitlines():
            commit, name = line.split("\t", 1)
            if name == ref:
                return commit
        return None

    def _single_file_commit(self, filename: str, content: bytes, message: str) -> str:
        done = gitcmd.run(self.checkout, "hash-object", "-w", "--stdin", input_bytes=content)
        if done.returncode != 0:
            raise StoreError(f"cannot store {filename}: {gitcmd.text(done.stderr)}")
        blob = gitcmd.text(done.stdout)
        made = gitcmd.run(self.checkout, "mktree", input_bytes=f"100644 blob {blob}\t{filename}\n".encode())
        if made.returncode != 0:
            raise StoreError(f"cannot store {filename}: {gitcmd.text(made.stderr)}")
        return self._make_commit(gitcmd.text(made.stdout), [], message)

    @_store_errors
    def read(self, path: str) -> bytes | None:
        """The file's content at the store's tip, fetched now."""
        with self.snapshot() as snap:
            return snap.read(path)

    @_store_errors
    def list(self, directory: str) -> list[str]:
        """Every file below ``directory`` at the store's tip, fetched now."""
        with self.snapshot() as snap:
            return snap.list(directory)

    @_store_errors
    def update(
        self,
        path: str,
        edit: Callable[[bytes | None], bytes | None],
        message: str,
    ) -> None:
        """Replace one file by compare-and-swap.

        ``edit`` receives the file's content at the freshly fetched tip (or
        None) and returns the new content, or None to delete the file. It is
        called again with the newer content after each lost race, so it must
        compute from what it is given and change only its own part.
        Returning the content unchanged writes nothing.

        Raises:
            StoreError: the store cannot be read or written (a git command that
                fails, times out or cannot start included), or the race was
                lost :data:`MAX_ATTEMPTS` times in a row.
        """
        # The check runs in snapshot(), before each try's first git command.
        _check_path(path)
        for attempt in range(MAX_ATTEMPTS):
            with self.snapshot() as snap:
                old = snap.read(path)
                new = edit(old)
                if new == old:
                    return
                parent = snap.tip
                commit = self._commit(parent, path, new, message)
            pushed = _hooked_push(
                self.checkout, "push", "--porcelain",
                self.remote, f"{commit}:refs/heads/{self.branch}", timeout=self.timeout,
            )
            if pushed.returncode == 0:
                return
            if not _remote_moved(self, parent):
                raise StoreError(f"cannot write {path}: {gitcmd.text(pushed.stderr)}")
            # Jittered exponential backoff, so writers that collided do not
            # collide again in lock step.
            time.sleep(random.uniform(0, min(2.0, 0.05 * 2**attempt)))
        raise StoreError(f"cannot write {path}: lost the race {MAX_ATTEMPTS} times")

    def _fetch(self, ref: str) -> str | None:
        """Fetch the branch into ``ref``; return its tip, or None if it has none."""
        done = gitcmd.run(
            self.checkout, "fetch", "--quiet", "--no-tags", "--refmap=", self.remote,
            f"+refs/heads/{self.branch}:{ref}", timeout=self.timeout,
        )
        if done.returncode == 0:
            return gitcmd.git(self.checkout, "rev-parse", ref)
        listed = gitcmd.run(self.checkout, "ls-remote", "--heads", self.remote,
                            f"refs/heads/{self.branch}", timeout=self.timeout)
        if listed.returncode == 0 and not listed.stdout.strip():
            return None
        raise StoreError(f"cannot fetch the record store: {gitcmd.text(done.stderr)}")

    def _commit(self, parent: str | None, path: str, content: bytes | None, message: str) -> str:
        """A commit on ``parent`` with ``path`` set to ``content``, built in a private index."""
        with tempfile.TemporaryDirectory(prefix="landing-queue-index-") as directory:
            env = {"GIT_INDEX_FILE": str(Path(directory) / "index")}
            if parent is not None:
                gitcmd.git(self.checkout, "read-tree", parent, extra_env=env)
            if content is None:
                gitcmd.git(self.checkout, "update-index", "--force-remove", "--", path, extra_env=env)
            else:
                done = gitcmd.run(self.checkout, "hash-object", "-w", "--stdin", input_bytes=content)
                if done.returncode != 0:
                    raise StoreError(f"cannot store {path}: {gitcmd.text(done.stderr)}")
                blob = gitcmd.text(done.stdout)
                done = gitcmd.run(
                    self.checkout, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}",
                    extra_env=env,
                )
                if done.returncode != 0:
                    raise StoreError(f"cannot store {path}: {gitcmd.text(done.stderr)}")
            tree = gitcmd.git(self.checkout, "write-tree", extra_env=env)
        return self._make_commit(tree, ["-p", parent] if parent is not None else [], message)

    def _make_commit(self, tree: str, parents: list[str], message: str) -> str:
        """Make one of the store's commits: signed with the queue's key and
        verified against it when the store has a signer (the switch on),
        else unsigned with the user's configuration isolated.

        Raises:
            StoreError: signing or its verification failed; the commit is
                never made unsigned instead.
        """
        identity = gitcmd.queue_commit_env(self.checkout)
        if self.signer is None:
            return gitcmd.git(self.checkout, "commit-tree", "--no-gpg-sign", tree, *parents,
                              "-m", message, extra_env=identity)
        try:
            commit = self.signer.commit_tree(self.checkout, tree, [*parents, "-m", message],
                                             extra_env=identity)
            self.signer.verify(self.checkout, commit)
        except SigningError as error:
            raise StoreError(f"the record store's commit: {error}") from error
        return commit


def _hooked_push(checkout: Path, *args: str, timeout: float):
    """``git push`` with the store clone's own hooks, which get a throwaway
    global configuration (as the landing push's hooks do), so a hook's
    ``git config --global`` never reaches what the queue's git reads.

    Raises:
        gitcmd.GitError: git could not run, or the copy could not be made.
    """
    from landing_queue.gate import throwaway_global_env  # gate imports this module
    try:
        with throwaway_global_env() as hook_env:
            # The store names itself to its own hooks: a queue push always
            # names its store.
            return gitcmd.run(checkout, *args, timeout=timeout,
                              extra_env={**hook_env, "LANDING_STORE": str(checkout)})
    except OSError as error:
        raise gitcmd.GitError(f"cannot prepare the push: {error}") from error


def _remote_moved(store: "RecordStore", parent: str | None) -> bool:
    """Whether the store's branch on the remote is no longer at ``parent``.

    After a rejected push this tells a lost race (someone else wrote first,
    so retry) from a real failure (permissions, a broken remote), by what
    the remote holds now rather than by the wording of its message, which
    varies with git's version and the remote's locale.
    """
    listed = gitcmd.run(store.checkout, "ls-remote", "--heads", store.remote,
                        f"refs/heads/{store.branch}", timeout=store.timeout)
    if listed.returncode != 0:
        return False
    ref = f"refs/heads/{store.branch}"
    tips = [l.split("\t", 1)[0] for l in gitcmd.text(listed.stdout).splitlines() if l.split("\t", 1)[-1] == ref]
    current = tips[0] if tips else None
    return current != parent


def _private_ref() -> str:
    """A ref name no other call uses, carrying this process's identity."""
    me = local_identity()
    return (
        f"{_PRIVATE_REFS}{me.machine or 'unknown'}-{me.pidns or 'unknown'}-{me.pid}-{me.start}"
        f"-{int(time.time())}-{uuid.uuid4().hex}"
    )


def _owner_of(name: str) -> tuple[ProcessIdentity, int] | None:
    """The identity and creation time a private ref's name carries, if in this code's form."""
    parts = name.split("-")
    if len(parts) != 6 or not all(p.isascii() and p.isdecimal() for p in parts[2:5]):
        return None
    machine, pidns, pid, start, made, _ = parts
    # An unknown machine or namespace makes the identity unprovable; it
    # still ages out.
    owner = ProcessIdentity(
        host="",
        machine="" if machine == "unknown" else machine,
        pidns="" if pidns == "unknown" else pidns,
        pid=int(pid),
        start=int(start),
    )
    return owner, int(made)


def _check_path(path: str) -> None:
    segments = path.split("/")
    if not path or path.startswith("/") or any(s in ("", ".", "..") for s in segments) or segments[0] == ".git":
        raise StoreError(f"{path!r} is not a path inside the record store")
