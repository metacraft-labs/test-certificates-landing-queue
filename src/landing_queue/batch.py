"""A batch: candidates merged one by one onto the landing tip.

The queue gates a batch once, on its tip. This module builds that tip from
the landing branch's tip ``A`` and the round's candidates, in their arrival
order, as the landing-queue policy's "Merge" step describes:

* **``--no-ff``, one merge commit per candidate,** even when the candidate
  could be fast-forwarded. The first parent is the previous merge (or
  ``A``), so the landing branch's first-parent history is the sequence of
  landings. The second parent is the candidate's snapshot itself, so the
  candidate's commits land unchanged: same ids, authors, dates and
  signatures, and the lock records their pushes published stay valid.
* **The message names the branch, the snapshot and the session.**
* **A candidate that does not merge cleanly is left out,** with the
  conflicting paths, and the batch goes on without it. The queue never
  resolves a conflict.
* **A candidate's submodule pins must already be published.** Every
  gitlink a candidate's merge changes must point at a commit reachable
  from a branch or tag of that submodule's remote, as ``.gitmodules`` in
  the merged tree names it. A pin that is not is left out
  (``unpublished-submodule``). A remote that cannot be read is no verdict
  on the candidate, so that candidate is postponed to a later round, never
  bounced.
* **At most ``batch_max`` candidates are merged.** A candidate left out
  takes no place; those beyond the limit wait for the next batch.

The merges are computed in the object store alone, with
``git merge-tree --write-tree`` (git 2.38 or later; the same "ort" merge
``git merge`` runs) and ``git commit-tree``. No work tree, index, branch or
hook of the checkout is touched, so building a batch cannot disturb a
checkout or run a candidate's code.

A candidate's ``.gitmodules`` is untrusted input. Its URLs are fetched
with git's user-protocol restriction in force (``GIT_PROTOCOL_FROM_USER=0``),
so only ``http(s)``, ``ssh`` and ``git`` URLs are used; ``file`` URLs and
local paths are refused unless the caller allows them (tests do), and
``ext`` never runs. An option-shaped URL is refused outright.
See git-merge-tree(1) and gitprotocol / git-config(1), ``protocol.allow``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.collect import Candidate
from landing_queue.refnames import is_commit_id

#: How long one fetch of a submodule's remote may take.
SUBMODULE_FETCH_TIMEOUT = 300.0

_GITLINK = "160000"


class BatchError(Exception):
    """The batch cannot be built: a queue error, never a candidate's fault."""


@dataclass(frozen=True)
class Merged:
    """A candidate merged into the batch, and the merge commit it got."""

    branch: str
    snapshot: str
    merge: str


@dataclass(frozen=True)
class LeftOut:
    """A candidate left out of the batch, to be bounced.

    Attributes:
        reason: ``conflict`` or ``unpublished-submodule``.
        paths: The conflicting paths, or the submodule paths at fault.
        detail: A sentence for the bounce.
    """

    branch: str
    snapshot: str
    reason: str
    paths: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class Postponed:
    """A candidate that could not be judged this round, and is not bounced."""

    branch: str
    snapshot: str
    detail: str


@dataclass(frozen=True)
class Batch:
    """A built batch.

    Attributes:
        base: The landing tip it was built on.
        tip: The last merge commit, or ``base`` when nothing was merged.
        merged: The merged candidates, in order; the first-parent chain
            from ``tip`` back to ``base`` is their merge commits.
        left_out: Candidates to bounce, in order.
        postponed: Candidates to try again in a later round.
        rest: Candidates beyond ``batch_max``, untouched.
    """

    base: str
    tip: str
    merged: tuple[Merged, ...]
    left_out: tuple[LeftOut, ...]
    postponed: tuple[Postponed, ...]
    rest: tuple[Candidate, ...]


def build_batch(
    checkout: Path,
    base: str,
    candidates: Iterable[Candidate],
    sessions: Mapping[str, str],
    landing_branch: str,
    batch_max: int,
    cache_dir: Path,
    remote: str = "origin",
    allow_file_urls: bool = False,
) -> Batch:
    """Merge ``candidates`` onto ``base``, in order.

    Args:
        checkout: The gate checkout. It must hold ``base`` and every
            snapshot (``collect`` fetches them); only its object store is
            written.
        base: The landing tip ``A``, as a full commit id.
        candidates: The round's candidates, oldest arrival first.
        sessions: The registered session of each branch, for the merge
            message.
        landing_branch: The landing branch's short name, for the message.
        batch_max: The most candidates to merge; at least 1.
        cache_dir: Where bare caches of submodule remotes are kept between
            batches, so a publication check fetches only what is new.
        remote: The checkout's remote for the landing repository; a
            relative submodule URL is resolved against its URL.
        allow_file_urls: Let submodule URLs use the file transport. Only
            for tests: a candidate's ``.gitmodules`` is untrusted.

    Raises:
        BatchError: ``batch_max`` is not positive, ``base`` or a snapshot is
            not a commit the checkout holds, or git fails in a way that is
            no verdict on a candidate.
    """
    if batch_max < 1:
        raise BatchError(f"batch_max must be at least 1, not {batch_max}")
    _require_commit(checkout, base, "the landing tip")
    publication = _Publication(checkout, remote, cache_dir, allow_file_urls)
    tip = base
    merged: list[Merged] = []
    left_out: list[LeftOut] = []
    postponed: list[Postponed] = []
    rest: list[Candidate] = []
    for candidate in candidates:
        if len(merged) == batch_max:
            rest.append(candidate)
            continue
        _require_commit(checkout, candidate.snapshot, f"the snapshot of {candidate.branch}")
        tree, conflicts = _merge_tree(checkout, tip, candidate.snapshot)
        if tree is None:
            left_out.append(LeftOut(
                candidate.branch, candidate.snapshot, "conflict", conflicts,
                f"{candidate.branch} at {candidate.snapshot[:12]} does not merge cleanly onto "
                f"{tip[:12]}: {', '.join(conflicts)}",
            ))
            continue
        verdict = publication.check(tip, tree)
        if verdict is not None:
            kind, paths, detail = verdict
            if kind == "unpublished":
                left_out.append(LeftOut(
                    candidate.branch, candidate.snapshot, "unpublished-submodule", paths, detail
                ))
            else:
                postponed.append(Postponed(candidate.branch, candidate.snapshot, detail))
            continue
        message = (
            f"Merge branch '{candidate.branch}' into {landing_branch}\n\n"
            f"Snapshot: {candidate.snapshot}\n"
            f"Session: {sessions.get(candidate.branch) or 'unknown'}\n"
        )
        tip = gitcmd.git(
            checkout, "commit-tree", "--no-gpg-sign", "-p", tip, "-p", candidate.snapshot,
            "-m", message, tree, extra_env=gitcmd.commit_identity_env(checkout),
        )
        merged.append(Merged(candidate.branch, candidate.snapshot, tip))
    return Batch(base, tip, tuple(merged), tuple(left_out), tuple(postponed), tuple(rest))


def _require_commit(checkout: Path, commit: str, what: str) -> None:
    ok = is_commit_id(commit) and gitcmd.run(
        checkout, "cat-file", "-e", f"{commit}^{{commit}}"
    ).returncode == 0
    if not ok:
        raise BatchError(f"{what}, {commit!r}, is not a commit in {checkout}")


def _merge_tree(checkout: Path, ours: str, theirs: str) -> tuple[str | None, tuple[str, ...]]:
    """The merged tree, or ``None`` and the conflicting paths.

    ``git merge-tree --write-tree`` exits 0 for a clean merge and 1 for a
    conflicted one; with ``-z --name-only --no-messages`` its output is the
    tree id, then each conflicted path, NUL-terminated.
    """
    done = gitcmd.run(
        checkout, "merge-tree", "--write-tree", "-z", "--name-only", "--no-messages",
        "--end-of-options", ours, theirs,
    )
    fields = done.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    if done.returncode == 0:
        return fields[0], ()
    if done.returncode == 1:
        paths = tuple(dict.fromkeys(field for field in fields[1:] if field))
        return None, paths or ("(no path named)",)
    error = gitcmd.text(done.stderr)
    if "unrelated histories" in error:
        return None, ("(no common history)",)
    raise BatchError(f"git merge-tree {ours[:12]} {theirs[:12]} failed: {error}")


def resolve_submodule_url(superproject_url: str, url: str) -> str:
    """A submodule URL as git resolves it: relative ones (``./``, ``../``)
    against the superproject's remote URL, others unchanged.

    Each ``../`` removes one path component of the superproject URL, the
    part after its last ``/`` or, for scp-like URLs (``host:path``), ``:``
    (gitsubmodules(7); git-submodule(1), "add").
    """
    if not url.startswith(("./", "../")):
        return url
    base = superproject_url.rstrip("/")
    while True:
        if url.startswith("./"):
            url = url[2:]
        elif url.startswith("../"):
            url = url[3:]
            cut = max(base.rfind("/"), base.rfind(":"))
            base = base[:cut] if cut > 0 else ""
            if base.endswith(":"):
                base = base[:-1]
            continue
        else:
            break
    if not base:
        return url
    return f"{base}/{url}"


class _Publication:
    """Checks that the gitlinks a merge changes point at published commits.

    Each submodule remote is fetched at most once per batch into a bare
    cache, with ``--prune``, so a commit that is only in the cache (fetched
    when a branch that has since been deleted still held it) does not count.
    """

    def __init__(self, checkout: Path, remote: str, cache_dir: Path, allow_file: bool) -> None:
        self.checkout = checkout
        self.remote = remote
        self.cache_dir = cache_dir
        self.allow_file = allow_file
        self._fetched: dict[str, str | None] = {}
        self._superproject_url: str | None = None

    def check(self, before: str, tree: str) -> tuple[str, tuple[str, ...], str] | None:
        """``None`` if every changed pin is published; otherwise
        ``("unpublished", paths, detail)`` or ``("unreadable", paths, detail)``."""
        urls = self._submodule_urls(tree)
        changed = dict(self._changed_gitlinks(before, tree))
        # A pin published at the old url need not exist at a new one, so a
        # gitlink whose url the merge changes is checked too.
        old_urls = self._submodule_urls(f"{before}^{{tree}}")
        for path, url in urls.items():
            if path not in changed and old_urls.get(path) != url:
                commit = self._gitlink(tree, path)
                if commit is not None:
                    changed[path] = commit
        if not changed:
            return None
        unpublished: list[tuple[str, str]] = []
        unreadable: list[tuple[str, str]] = []
        for path, commit in sorted(changed.items()):
            url = urls.get(path)
            if url is None:
                unpublished.append(
                    (path, f"{path} pins {commit[:12]}, but .gitmodules names no url for it")
                )
                continue
            if not url or url.startswith("-"):
                unpublished.append((path, f"{path} has a submodule url git would refuse: {url!r}"))
                continue
            resolved = resolve_submodule_url(self._superproject(), url)
            error = self._fetch(resolved)
            if error is not None:
                unreadable.append((path, f"cannot read {resolved} for {path}: {error}"))
                continue
            if not self._published(resolved, commit):
                unpublished.append((
                    path,
                    f"{path} pins {commit}, which no branch or tag of {resolved} contains",
                ))
        for kind, found in (("unpublished", unpublished), ("unreadable", unreadable)):
            if found:
                return kind, tuple(p for p, _ in found), "; ".join(d for _, d in found)
        return None

    def _changed_gitlinks(self, before: str, tree: str) -> list[tuple[str, str]]:
        done = gitcmd.run(
            self.checkout, "diff-tree", "-r", "-z", "--no-renames", "--end-of-options",
            f"{before}^{{tree}}", tree,
        )
        if done.returncode != 0:
            raise BatchError(f"git diff-tree failed: {gitcmd.text(done.stderr)}")
        fields = done.stdout.decode("utf-8", errors="surrogateescape").split("\0")
        changed = []
        # Records are ":<old mode> <new mode> <old id> <new id> <status>" then the path.
        for header, path in zip(fields[0::2], fields[1::2]):
            parts = header.lstrip(":").split()
            if len(parts) == 5 and parts[1] == _GITLINK:
                changed.append((path, parts[3]))
        return changed

    def _gitlink(self, tree: str, path: str) -> str | None:
        """The commit the gitlink at ``path`` pins, or ``None`` if there is none."""
        done = gitcmd.run(self.checkout, "ls-tree", "-z", "--full-tree", tree, "--", path)
        for record in done.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
            header, _, name = record.partition("\t")
            parts = header.split()
            if name == path and len(parts) == 3 and parts[0] == _GITLINK:
                return parts[2]
        return None

    def _submodule_urls(self, tree: str) -> dict[str, str]:
        """``path -> url`` from the tree's ``.gitmodules``, if it has one."""
        if gitcmd.run(self.checkout, "cat-file", "-e", f"{tree}:.gitmodules").returncode != 0:
            return {}
        done = gitcmd.run(
            self.checkout, "config", "-z", "--blob", f"{tree}:.gitmodules",
            "--get-regexp", r"^submodule\..*\.(path|url)$",
        )
        if done.returncode not in (0, 1):
            return {}
        paths: dict[str, str] = {}
        urls: dict[str, str] = {}
        for record in done.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
            key, _, value = record.partition("\n")
            if key.endswith(".path"):
                paths[key[len("submodule."):-len(".path")]] = value
            elif key.endswith(".url"):
                urls[key[len("submodule."):-len(".url")]] = value
        return {path: urls[name] for name, path in paths.items() if name in urls}

    def _superproject(self) -> str:
        if self._superproject_url is None:
            url = gitcmd.try_git(
                self.checkout, "remote", "get-url", "--end-of-options", self.remote
            )
            if not url:
                raise BatchError(
                    f"the checkout has no remote {self.remote!r} to resolve submodule urls against"
                )
            self._superproject_url = url
        return self._superproject_url

    def _cache(self, url: str) -> Path:
        return self.cache_dir / (hashlib.sha256(url.encode()).hexdigest()[:32] + ".git")

    def _fetch(self, url: str) -> str | None:
        """Fetch ``url``'s branches and tags into its cache; the error, if any."""
        if url in self._fetched:
            return self._fetched[url]
        cache = self._cache(url)
        error = None
        try:
            if not (cache / "HEAD").exists():
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                gitcmd.git(self.cache_dir, "init", "--quiet", "--bare", str(cache))
            options = ["-c", "protocol.file.allow=always"] if self.allow_file else []
            done = gitcmd.run(
                cache, *options, "fetch", "--quiet", "--prune", "--no-tags", "--refmap=",
                "--end-of-options", url,
                "+refs/heads/*:refs/published/heads/*", "+refs/tags/*:refs/published/tags/*",
                timeout=SUBMODULE_FETCH_TIMEOUT,
                extra_env={"GIT_PROTOCOL_FROM_USER": "0"},
            )
            if done.returncode != 0:
                error = gitcmd.text(done.stderr) or f"git fetch exited {done.returncode}"
        except gitcmd.GitError as caught:
            error = str(caught)
        self._fetched[url] = error
        return error

    def _published(self, url: str, commit: str) -> bool:
        cache = self._cache(url)
        if gitcmd.run(cache, "cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
            return False
        done = gitcmd.run(
            cache, "for-each-ref", "--count=1", "--format=%(refname)", "--contains", commit,
            "refs/published/",
        )
        return done.returncode == 0 and bool(gitcmd.text(done.stdout))
