"""The record store: a git repository the queue and its users share.

The registry, the queue's configuration, its lease and its bounce records
live as files in one git repository, on one branch, so every session host
and the queue read the same state. Every write is a **compare-and-swap** on
that branch: fetch, compute the new file from the file as just fetched, make
a commit on top of the fetched tip, push it without forcing, and start again
from the fetch when the push is rejected because someone else wrote first.

A session host keeps one checkout of the store that several sessions use at
once. So a write never uses that checkout's working tree, index or current
branch: it builds the commit with git's plumbing (a private index file,
``write-tree``, ``commit-tree``) from the fetched tip, and reads files from
the fetched tip, never from disk. Two sessions writing at once each get
their own index, and the remote decides which push lands first.

Paths are relative to the store's root and use ``/``.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from pathlib import Path

from landing_queue import gitcmd

#: How many times a write is retried after losing the race to another writer.
MAX_ATTEMPTS = 20

# The remote-tracking ref a store reads from. A private name, so the
# checkout's own remote-tracking branches are never moved by the queue.
_TRACKING = "refs/landing-queue/store"


class StoreError(Exception):
    """The store could not be read or written."""


class RecordStore:
    """One branch of a record-store repository, through a local checkout.

    Args:
        checkout: A clone of the store repository. Only its object
            database and its ``origin`` remote are used.
        branch: The store's branch on ``origin``.
        remote: The remote to read from and write to.
    """

    def __init__(self, checkout: Path, branch: str, remote: str = "origin") -> None:
        self.checkout = checkout
        self.branch = branch
        self.remote = remote

    def fetch(self) -> str | None:
        """Fetch the store's branch; return its tip, or None if it has none."""
        done = gitcmd.run(
            self.checkout, "fetch", "--quiet", "--no-tags", self.remote,
            f"+refs/heads/{self.branch}:{_TRACKING}",
        )
        if done.returncode != 0:
            remote_has = gitcmd.run(
                self.checkout, "ls-remote", "--heads", self.remote, f"refs/heads/{self.branch}"
            )
            if remote_has.returncode == 0 and not remote_has.stdout.strip():
                return None
            raise StoreError(f"cannot fetch the record store: {gitcmd.text(done.stderr)}")
        return gitcmd.git(self.checkout, "rev-parse", _TRACKING)

    def read(self, path: str, fetch: bool = True) -> bytes | None:
        """The file's content at the store's tip, or None if it does not exist."""
        _check_path(path)
        tip = self.fetch() if fetch else gitcmd.try_git(self.checkout, "rev-parse", "--verify", "--quiet", _TRACKING)
        if tip is None:
            return None
        return self._read_at(tip, path)

    def list(self, directory: str, fetch: bool = True) -> list[str]:
        """Every file below ``directory`` at the store's tip, as store paths."""
        _check_path(directory)
        tip = self.fetch() if fetch else gitcmd.try_git(self.checkout, "rev-parse", "--verify", "--quiet", _TRACKING)
        if tip is None:
            return []
        done = gitcmd.run(
            self.checkout, "ls-tree", "-r", "-z", "--name-only", "--full-tree", tip, "--", directory
        )
        if done.returncode != 0:
            raise StoreError(f"cannot list {directory}: {gitcmd.text(done.stderr)}")
        names = done.stdout.decode("utf-8", errors="strict").split("\0")
        return [name for name in names if name and (name + "/").startswith(directory.rstrip("/") + "/")]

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
        for _ in range(MAX_ATTEMPTS):
            tip = self.fetch()
            old = None if tip is None else self._read_at(tip, path)
            new = edit(old)
            if new == old:
                return
            commit = self._commit(tip, path, new, message)
            pushed = gitcmd.run(
                self.checkout, "push", "--quiet", "--porcelain", self.remote,
                f"{commit}:refs/heads/{self.branch}",
            )
            if pushed.returncode == 0:
                gitcmd.run(self.checkout, "update-ref", _TRACKING, commit)
                return
            if not _lost_race(pushed):
                raise StoreError(f"cannot write {path}: {gitcmd.text(pushed.stderr)}")
        raise StoreError(f"cannot write {path}: lost the race {MAX_ATTEMPTS} times")

    def _read_at(self, tip: str, path: str) -> bytes | None:
        listing = gitcmd.git(self.checkout, "ls-tree", "-z", "--full-tree", tip, "--", path)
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

    def _commit(self, parent: str | None, path: str, content: bytes | None, message: str) -> str:
        """A commit on ``parent`` with ``path`` set to ``content``, built in a private index."""
        handle, index = tempfile.mkstemp(prefix="landing-queue-index-")
        os.close(handle)
        os.unlink(index)  # git creates it; an empty file is not a valid index
        env = {"GIT_INDEX_FILE": index}
        try:
            if parent is not None:
                gitcmd.git(self.checkout, "read-tree", parent, extra_env=env)
            if content is None:
                gitcmd.git(self.checkout, "update-index", "--force-remove", "--", path, extra_env=env)
            else:
                done = gitcmd.run(self.checkout, "hash-object", "-w", "--stdin", input_bytes=content)
                if done.returncode != 0:
                    raise StoreError(f"cannot store {path}: {gitcmd.text(done.stderr)}")
                blob = gitcmd.text(done.stdout)
                gitcmd.git(
                    self.checkout, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}",
                    extra_env=env,
                )
            tree = gitcmd.git(self.checkout, "write-tree", extra_env=env)
        finally:
            if os.path.exists(index):
                os.unlink(index)
        args = ["commit-tree", tree, "-m", message]
        if parent is not None:
            args[2:2] = ["-p", parent]
        return gitcmd.git(self.checkout, *args)


def _lost_race(pushed) -> bool:
    """Whether a rejected push lost to another writer (as opposed to failing)."""
    report = gitcmd.text(pushed.stdout) + "\n" + gitcmd.text(pushed.stderr)
    return any(word in report for word in ("[rejected]", "non-fast-forward", "fetch first", "cannot lock ref", "stale info"))


def _check_path(path: str) -> None:
    segments = path.split("/")
    if not path or path.startswith("/") or any(s in ("", ".", "..") for s in segments) or segments[0] == ".git":
        raise StoreError(f"{path!r} is not a path inside the record store")
