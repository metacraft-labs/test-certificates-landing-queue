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

Writes push without running the checkout's own hooks: the store holds data
records, not code, and a code repository's push gate has nothing to judge
there. (The landing policy pushes its hold refs the same way.)

Paths are relative to the store's root and use ``/``. One limit follows
from storing one file per name: a file ``a.toml`` and a directory
``a.toml/`` cannot both exist.
"""

from __future__ import annotations

import os
import random
import re
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.processes import process_exists
from landing_queue.refnames import is_branch_name

#: How many times a write is retried after losing the race to another writer.
MAX_ATTEMPTS = 20

# Each call's private ref lives here, so concurrent calls never contend for
# a ref and the checkout's own branches never move.
_PRIVATE_REFS = "refs/landing-queue/store/"

# The identity of the queue's store commits when the checkout has none.
_FALLBACK_IDENTITY = {
    "GIT_AUTHOR_NAME": "landing-queue",
    "GIT_AUTHOR_EMAIL": "landing-queue@invalid",
    "GIT_COMMITTER_NAME": "landing-queue",
    "GIT_COMMITTER_EMAIL": "landing-queue@invalid",
}


class StoreError(Exception):
    """The store could not be read or written."""


class Snapshot:
    """The store's files at one fetched tip. Obtain with :meth:`RecordStore.snapshot`."""

    def __init__(self, checkout: Path, tip: str | None) -> None:
        self.checkout = checkout
        self.tip = tip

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
    """

    def __init__(self, checkout: Path, branch: str, remote: str = "origin") -> None:
        if not is_branch_name(branch):
            raise StoreError(f"{branch!r} is not a branch name")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", remote):
            raise StoreError(f"{remote!r} is not a remote name")
        self.checkout = checkout
        self.branch = branch
        self.remote = remote

    def prune_private_refs(self) -> int:
        """Delete private refs left by processes that no longer exist here.

        :meth:`snapshot` deletes its ref when it ends, but a process killed
        outright (SIGKILL, the OOM killer) cannot. Each ref is named after
        its process id, so a ref whose process is gone, or whose name holds
        no process id, is a leftover. Returns how many were deleted.
        """
        listed = gitcmd.git(self.checkout, "for-each-ref", "--format=%(refname)", _PRIVATE_REFS)
        pruned = 0
        for ref in listed.splitlines():
            owner = ref.removeprefix(_PRIVATE_REFS).split("-", 1)[0]
            if owner.isdigit() and process_exists(int(owner)):
                continue
            gitcmd.run(self.checkout, "update-ref", "-d", ref)
            pruned += 1
        return pruned

    @contextmanager
    def snapshot(self) -> Iterator[Snapshot]:
        """Fetch the store's branch once, and read from that tip."""
        ref = f"{_PRIVATE_REFS}{os.getpid()}-{uuid.uuid4().hex}"
        try:
            yield Snapshot(self.checkout, self._fetch(ref))
        finally:
            gitcmd.run(self.checkout, "update-ref", "-d", ref)

    def read(self, path: str) -> bytes | None:
        """The file's content at the store's tip, fetched now."""
        with self.snapshot() as snap:
            return snap.read(path)

    def list(self, directory: str) -> list[str]:
        """Every file below ``directory`` at the store's tip, fetched now."""
        with self.snapshot() as snap:
            return snap.list(directory)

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
            StoreError: the store cannot be read or written, or the race was
                lost :data:`MAX_ATTEMPTS` times in a row.
        """
        _check_path(path)
        for attempt in range(MAX_ATTEMPTS):
            with self.snapshot() as snap:
                old = snap.read(path)
                new = edit(old)
                if new == old:
                    return
                parent = snap.tip
                commit = self._commit(parent, path, new, message)
            pushed = gitcmd.run(
                self.checkout, "-c", "core.hooksPath=/dev/null", "push", "--porcelain",
                self.remote, f"{commit}:refs/heads/{self.branch}",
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
            f"+refs/heads/{self.branch}:{ref}",
        )
        if done.returncode == 0:
            return gitcmd.git(self.checkout, "rev-parse", ref)
        listed = gitcmd.run(self.checkout, "ls-remote", "--heads", self.remote, f"refs/heads/{self.branch}")
        if listed.returncode == 0 and not listed.stdout.strip():
            return None
        raise StoreError(f"cannot fetch the record store: {gitcmd.text(done.stderr)}")

    def _commit(self, parent: str | None, path: str, content: bytes | None, message: str) -> str:
        """A commit on ``parent`` with ``path`` set to ``content``, built in a private index."""
        identity = {} if self._has_identity() else _FALLBACK_IDENTITY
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
        args = ["commit-tree", "--no-gpg-sign", tree, "-m", message]
        if parent is not None:
            args[2:2] = ["-p", parent]
        return gitcmd.git(self.checkout, *args, extra_env=identity)

    def _has_identity(self) -> bool:
        return gitcmd.try_git(self.checkout, "var", "GIT_COMMITTER_IDENT") is not None


def _remote_moved(store: "RecordStore", parent: str | None) -> bool:
    """Whether the store's branch on the remote is no longer at ``parent``.

    After a rejected push this tells a lost race (someone else wrote first,
    so retry) from a real failure (permissions, a broken remote), by what
    the remote holds now rather than by the wording of its message, which
    varies with git's version and the remote's locale.
    """
    listed = gitcmd.run(store.checkout, "ls-remote", "--heads", store.remote, f"refs/heads/{store.branch}")
    if listed.returncode != 0:
        return False
    ref = f"refs/heads/{store.branch}"
    tips = [l.split("\t", 1)[0] for l in gitcmd.text(listed.stdout).splitlines() if l.split("\t", 1)[-1] == ref]
    current = tips[0] if tips else None
    return current != parent


def _check_path(path: str) -> None:
    segments = path.split("/")
    if not path or path.startswith("/") or any(s in ("", ".", "..") for s in segments) or segments[0] == ".git":
        raise StoreError(f"{path!r} is not a path inside the record store")
