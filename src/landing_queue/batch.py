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
  A snapshot the tip already contains gets no merge commit (``contained``),
  as ``git merge`` would say "Already up to date".
* **The message names the branch, the snapshot and the session.**
* **A candidate that does not merge cleanly is left out,** with the
  conflicting paths, and the batch goes on without it. The queue never
  resolves a conflict.
* **A candidate's submodule pins must already be published.** Every
  gitlink a candidate's merge changes, or whose url it changes, must point
  at a commit that a branch or tag of that submodule's remote contains, as
  ``.gitmodules`` in the merged tree names it. A pin that is not, or a url
  the queue will not fetch, is left out (``unpublished-submodule``). A
  remote that cannot be read is no verdict, so that candidate is
  **postponed**: not bounced this round. The caller bounds how many rounds
  a snapshot may be postponed.
* **At most ``batch_max`` candidates are merged.** A candidate left out
  takes no place; those beyond the limit wait for the next batch.

The merges are computed in the object store alone, with
``git merge-tree --write-tree`` (the same "ort" merge ``git merge`` runs)
and ``git commit-tree``. No work tree, index, branch or hook of the
checkout is touched, so building a batch cannot disturb a checkout, and
attributes are read from the tip being merged onto
(``git --attr-source``, git 2.42 or later), never from whatever the
checkout has checked out. A merge driver named in ``.gitattributes`` runs
only if the gate host's own git configuration defines it.

**A candidate's ``.gitmodules`` is untrusted input.** Its urls are fetched
only over ``https``, ``ssh`` and ``git``, enforced with git's own
``protocol.allow`` settings, and only from an allowed host: the landing
repository's own host, a host the landing tip's ``.gitmodules`` already
uses, or one the project's plug-in lists. So a candidate cannot point the
gate host at an arbitrary address, or present its ssh keys to a host the
candidate chose. An option-shaped url is refused outright. Every fetch has
a timeout, and each candidate a time budget for all of its fetches.

See git-merge-tree(1), gitsubmodules(7), and git-config(1),
``protocol.allow``.
"""

from __future__ import annotations

import fcntl
import hashlib
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.collect import Candidate
from landing_queue.refnames import is_commit_id

#: How long one git step of a merge (merge-tree, commit-tree) may take, and
#: one fetch of a submodule remote (policy "Never Stuck": 2 min each).
STEP_TIMEOUT = 120.0

#: The total time one candidate's submodule fetches may take, so a
#: candidate naming many slow remotes cannot stall the round.
CANDIDATE_FETCH_BUDGET = 240.0

#: The transports a submodule url may use.
_TRANSPORTS = ("https", "ssh", "git")

_GITLINK = "160000"
_OBJECT_ID = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
# An scp-like url: "[user@]host:path", where no "/" comes before the ":".
_SCP = re.compile(r"(?:[^@/:]+@)?(?P<host>[^/:]+):(?!//)")
# A url with a scheme: "scheme://[user@]host[:port]/...".
_SCHEMED = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*)://(?:[^@/]*@)?(?P<host>\[[^\]]*\]|[^:/]*)")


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
        contained: Candidates whose snapshot the tip already contains
            (landed earlier, or the same commit as an earlier candidate):
            nothing to merge, and nothing to bounce.
        rest: Candidates beyond ``batch_max``, untouched.
    """

    base: str
    tip: str
    merged: tuple[Merged, ...]
    left_out: tuple[LeftOut, ...]
    postponed: tuple[Postponed, ...]
    contained: tuple[Candidate, ...]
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
    submodule_hosts: Iterable[str] = (),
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
        remote: The checkout's remote for the landing repository. A
            relative submodule url is resolved against its url, and its
            host is an allowed submodule host.
        submodule_hosts: Further hosts submodule urls may name (the
            plug-in's ``submodules.hosts``).
        allow_file_urls: Let submodule urls use the file transport and
            local paths. Only for tests: a candidate's ``.gitmodules`` is
            untrusted.

    Raises:
        BatchError: ``batch_max`` is not positive, ``base`` or a snapshot is
            not a commit the checkout holds, or the checkout has no
            ``remote``. Nothing a candidate contains raises: a candidate is
            merged, left out, postponed or found contained.
    """
    if batch_max < 1:
        raise BatchError(f"batch_max must be at least 1, not {batch_max}")
    _require_commit(checkout, base, "the landing tip")
    publication = _Publication(checkout, remote, base, cache_dir, submodule_hosts, allow_file_urls)
    tip = base
    merged: list[Merged] = []
    left_out: list[LeftOut] = []
    postponed: list[Postponed] = []
    contained: list[Candidate] = []
    rest: list[Candidate] = []
    for candidate in candidates:
        if len(merged) == batch_max:
            rest.append(candidate)
            continue
        _require_commit(checkout, candidate.snapshot, f"the snapshot of {candidate.branch}")
        try:
            outcome = _merge_one(checkout, tip, candidate, sessions, landing_branch, publication)
        except gitcmd.GitError as error:
            # A timeout or a git failure is no verdict on the candidate.
            outcome = Postponed(candidate.branch, candidate.snapshot, str(error))
        if isinstance(outcome, Merged):
            merged.append(outcome)
            tip = outcome.merge
        elif isinstance(outcome, LeftOut):
            left_out.append(outcome)
        elif isinstance(outcome, Postponed):
            postponed.append(outcome)
        else:
            contained.append(candidate)
    return Batch(
        base, tip, tuple(merged), tuple(left_out), tuple(postponed), tuple(contained), tuple(rest)
    )


def _merge_one(
    checkout: Path,
    tip: str,
    candidate: Candidate,
    sessions: Mapping[str, str],
    landing_branch: str,
    publication: _Publication,
) -> Merged | LeftOut | Postponed | None:
    """Merge one candidate onto ``tip``; ``None`` when ``tip`` contains it.

    Raises:
        gitcmd.GitError: a git step failed or timed out.
    """
    branch, snapshot = candidate.branch, candidate.snapshot
    if _is_ancestor(checkout, snapshot, tip):
        return None
    if not _have_common_history(checkout, tip, snapshot):
        return LeftOut(
            branch, snapshot, "conflict", (),
            f"{branch} at {snapshot[:12]} shares no history with {tip[:12]}",
        )
    tree, conflicts = _merge_tree(checkout, tip, snapshot)
    if tree is None:
        return LeftOut(
            branch, snapshot, "conflict", conflicts,
            f"{branch} at {snapshot[:12]} does not merge cleanly onto {tip[:12]}: "
            f"{', '.join(conflicts)}",
        )
    verdict = publication.check(tip, tree)
    if verdict is not None:
        kind, paths, detail = verdict
        if kind == "unpublished":
            return LeftOut(branch, snapshot, "unpublished-submodule", paths, detail)
        return Postponed(branch, snapshot, detail)
    message = (
        f"Merge branch '{branch}' into {landing_branch}\n\n"
        f"Snapshot: {snapshot}\n"
        f"Session: {sessions.get(branch) or 'unknown'}\n"
    )
    done = gitcmd.run(
        checkout, "commit-tree", "--no-gpg-sign", "-p", tip, "-p", snapshot, "-m", message,
        "--end-of-options", tree,
        timeout=STEP_TIMEOUT, extra_env=gitcmd.commit_identity_env(checkout),
    )
    merge = gitcmd.text(done.stdout)
    if done.returncode != 0 or not _OBJECT_ID.fullmatch(merge):
        raise gitcmd.GitError(f"git commit-tree failed: {gitcmd.text(done.stderr)}")
    return Merged(branch, snapshot, merge)


def _require_commit(checkout: Path, commit: str, what: str) -> None:
    try:
        ok = is_commit_id(commit) and gitcmd.run(
            checkout, "cat-file", "-e", f"{commit}^{{commit}}", timeout=STEP_TIMEOUT
        ).returncode == 0
    except gitcmd.GitError as error:
        raise BatchError(f"cannot read {what}: {error}") from error
    if not ok:
        raise BatchError(f"{what}, {commit!r}, is not a commit in {checkout}")


def _is_ancestor(checkout: Path, ancestor: str, descendant: str) -> bool:
    done = gitcmd.run(
        checkout, "merge-base", "--is-ancestor", ancestor, descendant, timeout=STEP_TIMEOUT
    )
    if done.returncode not in (0, 1):
        raise gitcmd.GitError(f"git merge-base --is-ancestor failed: {gitcmd.text(done.stderr)}")
    return done.returncode == 0


def _have_common_history(checkout: Path, one: str, other: str) -> bool:
    # merge-base exits 1, with no output, when the two share no commit.
    done = gitcmd.run(checkout, "merge-base", one, other, timeout=STEP_TIMEOUT)
    if done.returncode not in (0, 1):
        raise gitcmd.GitError(f"git merge-base failed: {gitcmd.text(done.stderr)}")
    return done.returncode == 0


def _display(raw: bytes) -> str:
    """A path from git's output, as text that always encodes again."""
    return raw.decode("utf-8", errors="backslashreplace")


def _merge_tree(checkout: Path, ours: str, theirs: str) -> tuple[str | None, tuple[str, ...]]:
    """The merged tree, or ``None`` and the conflicting paths.

    ``git merge-tree --write-tree`` exits 0 for a clean merge and 1 for a
    conflicted one; with ``-z --name-only --no-messages`` its output is the
    tree id, then each conflicted path, NUL-terminated.

    Raises:
        gitcmd.GitError: merge-tree failed, timed out, or printed no tree.
    """
    done = gitcmd.run(
        checkout, f"--attr-source={ours}", "merge-tree", "--write-tree", "-z", "--name-only",
        "--no-messages", "--end-of-options", ours, theirs,
        timeout=STEP_TIMEOUT,
    )
    fields = done.stdout.split(b"\0")
    if done.returncode not in (0, 1) or not _OBJECT_ID.fullmatch(fields[0].decode("ascii", "replace")):
        raise gitcmd.GitError(
            f"git merge-tree {ours[:12]} {theirs[:12]} failed: {gitcmd.text(done.stderr)}"
        )
    if done.returncode == 0:
        return fields[0].decode("ascii"), ()
    paths = tuple(dict.fromkeys(_display(field) for field in fields[1:] if field))
    return None, paths or ("(no path named)",)


def resolve_submodule_url(superproject_url: str, url: str) -> str:
    """A submodule url as git resolves it.

    A url starting with ``./`` or ``../`` is relative to the superproject's
    remote url; any other is used as it is. Each ``../`` removes the last
    component of the remote url: the part after its last ``/``, or, when
    no ``/`` is left, after the ``:`` of an scp-like url (``host:path``),
    in which case the result joins with ``:`` again. Behaviour as specified
    in gitsubmodules(7) and git-submodule(1), "add".

    Raises:
        ValueError: the url climbs above the root of the remote url.
    """
    if not url.startswith(("./", "../")):
        return url
    base = superproject_url.rstrip("/")
    joiner = "/"
    while True:
        if url.startswith("./"):
            url = url[2:]
        elif url.startswith("../"):
            url = url[3:]
            slash = base.rfind("/")
            if slash >= 0:
                base = base[:slash]
            else:
                colon = base.rfind(":")
                if colon < 0:
                    raise ValueError(f"{url!r} climbs above the root of {superproject_url!r}")
                base = base[:colon]
                joiner = ":"
        else:
            break
    return f"{base}{joiner}{url}"


def _transport_and_host(url: str) -> tuple[str, str | None]:
    """The transport a url uses and its host (``None`` for local ones).

    The transport is ``https``, ``ssh``, ``git``, ``file``, or another
    scheme's name, which the queue does not fetch from.
    """
    schemed = _SCHEMED.match(url)
    if schemed:
        scheme = schemed.group("scheme")
        if scheme == "file":
            return "file", None
        if scheme in ("ssh", "git+ssh", "ssh+git"):
            scheme = "ssh"
        return scheme, schemed.group("host").lower()
    if "::" in url:
        # "<transport>::<address>", a remote helper (ext::, fd::, ...).
        return url.split("::", 1)[0], None
    scp = _SCP.match(url)
    if scp:
        return "ssh", scp.group("host").lower()
    return "file", None


class _Publication:
    """Checks that the gitlinks a merge changes point at published commits.

    Each submodule remote is fetched at most once per batch into a bare
    cache, with ``--prune``, so a commit that is only in the cache (fetched
    when a branch that has since been deleted still held it) does not count.
    A cache is locked while it is fetched and read, so two queues sharing a
    cache directory never interleave.
    """

    def __init__(
        self,
        checkout: Path,
        remote: str,
        base: str,
        cache_dir: Path,
        extra_hosts: Iterable[str],
        allow_file: bool,
    ) -> None:
        self.checkout = checkout
        self.remote = remote
        self.base = base
        self.cache_dir = cache_dir
        self.allow_file = allow_file
        self._extra_hosts = {host.lower() for host in extra_hosts}
        self._hosts: set[str] | None = None
        self._fetched: dict[str, str | None] = {}
        self._superproject_url: str | None = None

    def check(self, before: str, tree: str) -> tuple[str, tuple[str, ...], str] | None:
        """``None`` if every changed pin is published; otherwise
        ``("unpublished", paths, detail)`` or ``("unreadable", paths, detail)``."""
        changed = dict(self._changed_gitlinks(before, tree))
        urls, broken = self._submodule_urls(tree)
        # A pin published at the old url need not exist at a new one, so a
        # gitlink whose url the merge changes is checked too.
        old_urls, _ = self._submodule_urls(f"{before}^{{tree}}")
        for path, url in urls.items():
            if path not in changed and old_urls.get(path) != url:
                commit = self._gitlink(tree, path)
                if commit is not None:
                    changed[path] = commit
        if not changed:
            return None
        unpublished: list[tuple[str, str]] = []
        unreadable: list[tuple[str, str]] = []
        deadline = time.monotonic() + CANDIDATE_FETCH_BUDGET
        for path, commit in sorted(changed.items()):
            problem = self._check_one(path, commit, urls.get(path), broken, deadline)
            if problem is None:
                continue
            kind, detail = problem
            (unpublished if kind == "unpublished" else unreadable).append((path, detail))
        for kind, found in (("unpublished", unpublished), ("unreadable", unreadable)):
            if found:
                return kind, tuple(p for p, _ in found), "; ".join(d for _, d in found)
        return None

    def _check_one(
        self, path: str, commit: str, url: str | None, broken: str | None, deadline: float
    ) -> tuple[str, str] | None:
        if url is None:
            if broken is not None:
                return "unpublished", f"{path} pins {commit[:12]}, but .gitmodules does not parse: {broken}"
            return "unpublished", f"{path} pins {commit[:12]}, but .gitmodules names no url for it"
        if not url or url.startswith("-"):
            return "unpublished", f"{path} has a submodule url git would refuse: {url!r}"
        try:
            resolved = resolve_submodule_url(self._superproject(), url)
        except ValueError as error:
            return "unpublished", f"{path}: {error}"
        refusal = self._refusal(resolved)
        if refusal is not None:
            return "unpublished", f"{path}: {refusal}"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "unreadable", f"no time left this round to read {resolved} for {path}"
        error = self._fetch(resolved, min(STEP_TIMEOUT, remaining))
        if error is not None:
            return "unreadable", f"cannot read {resolved} for {path}: {error}"
        if not self._published(resolved, commit):
            return "unpublished", f"{path} pins {commit}, which no branch or tag of {resolved} contains"
        return None

    def _refusal(self, url: str) -> str | None:
        """Why the queue will not fetch ``url``, or ``None``."""
        transport, host = _transport_and_host(url)
        if transport == "file":
            return None if self.allow_file else f"{url} is a local url, which the queue does not fetch"
        if transport not in _TRANSPORTS:
            return f"{url} uses {transport}, which the queue does not fetch (only {', '.join(_TRANSPORTS)})"
        if host not in self._allowed_hosts():
            return (
                f"{url} names host {host}, which neither the landing branch's own submodules "
                "nor the plug-in's submodules.hosts allow"
            )
        return None

    def _allowed_hosts(self) -> set[str]:
        if self._hosts is None:
            hosts = set(self._extra_hosts)
            superproject = self._superproject()
            for url in [superproject, *self._submodule_urls(f"{self.base}^{{tree}}")[0].values()]:
                try:
                    _, host = _transport_and_host(resolve_submodule_url(superproject, url))
                except ValueError:
                    continue
                if host:
                    hosts.add(host)
            self._hosts = hosts
        return self._hosts

    def _changed_gitlinks(self, before: str, tree: str) -> list[tuple[str, str]]:
        done = gitcmd.run(
            self.checkout, "diff-tree", "-r", "-z", "--no-renames", "--end-of-options",
            f"{before}^{{tree}}", tree, timeout=STEP_TIMEOUT,
        )
        if done.returncode != 0:
            raise gitcmd.GitError(f"git diff-tree failed: {gitcmd.text(done.stderr)}")
        fields = done.stdout.split(b"\0")
        changed = []
        # Records are ":<old mode> <new mode> <old id> <new id> <status>" then the path.
        for header, path in zip(fields[0::2], fields[1::2]):
            parts = header.decode("ascii", "replace").lstrip(":").split()
            if len(parts) == 5 and parts[1] == _GITLINK:
                changed.append((_display(path), parts[3]))
        return changed

    def _gitlink(self, tree: str, path: str) -> str | None:
        """The commit the gitlink at ``path`` pins, or ``None`` if there is none."""
        done = gitcmd.run(
            self.checkout, "ls-tree", "-z", "--full-tree", tree, "--", path, timeout=STEP_TIMEOUT
        )
        for record in done.stdout.split(b"\0"):
            header, _, name = record.partition(b"\t")
            parts = header.decode("ascii", "replace").split()
            if _display(name) == path and len(parts) == 3 and parts[0] == _GITLINK:
                return parts[2]
        return None

    def _submodule_urls(self, tree: str) -> tuple[dict[str, str], str | None]:
        """``path -> url`` from the tree's ``.gitmodules``, and why it does not
        parse, if it does not. No ``.gitmodules`` gives no urls."""
        if gitcmd.run(self.checkout, "cat-file", "-e", f"{tree}:.gitmodules").returncode != 0:
            return {}, None
        done = gitcmd.run(
            self.checkout, "config", "-z", "--blob", f"{tree}:.gitmodules",
            "--get-regexp", r"^submodule\..*\.(path|url)$", timeout=STEP_TIMEOUT,
        )
        # git config exits 1 both when nothing matches and when the blob does
        # not parse; only the latter says anything on standard error.
        problem = gitcmd.text(done.stderr)
        if done.returncode != 0 and (problem or done.returncode != 1):
            return {}, problem or f"git config exited {done.returncode}"
        paths: dict[str, str] = {}
        urls: dict[str, str] = {}
        for record in done.stdout.split(b"\0"):
            key, _, value = _display(record).partition("\n")
            if key.endswith(".path"):
                paths[key[len("submodule."):-len(".path")]] = value
            elif key.endswith(".url"):
                urls[key[len("submodule."):-len(".url")]] = value
        return {path: urls[name] for name, path in paths.items() if name in urls}, None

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

    def _git(self, cache: Path, *args: str, timeout: float = STEP_TIMEOUT, **kwargs):
        # --git-dir names the bare cache explicitly, so a host that sets
        # safe.bareRepository=explicit still lets the queue use it.
        return gitcmd.run(self.cache_dir, f"--git-dir={cache}", *args, timeout=timeout, **kwargs)

    def _fetch(self, url: str, timeout: float) -> str | None:
        """Fetch ``url``'s branches and tags into its cache; the error, if any."""
        if url in self._fetched:
            return self._fetched[url]
        cache = self._cache(url)
        allowed = [*_TRANSPORTS, *(("file",) if self.allow_file else ())]
        # protocol.allow=never then per-transport "always" overrides any
        # host or user setting that would allow more (git-config(1)).
        protocols = ["-c", "protocol.allow=never"]
        for transport in allowed:
            protocols += ["-c", f"protocol.{transport}.allow=always"]
        error = None
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            with open(self.cache_dir / f"{cache.name}.lock", "w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if not (cache / "HEAD").exists():
                    gitcmd.git(self.cache_dir, "init", "--quiet", "--bare", str(cache))
                done = self._git(
                    cache, *protocols, "fetch", "--quiet", "--prune", "--no-tags", "--refmap=",
                    "--end-of-options", url,
                    "+refs/heads/*:refs/published/heads/*", "+refs/tags/*:refs/published/tags/*",
                    timeout=timeout,
                )
            if done.returncode != 0:
                error = gitcmd.text(done.stderr) or f"git fetch exited {done.returncode}"
        except (gitcmd.GitError, OSError) as caught:
            error = str(caught)
        self._fetched[url] = error
        return error

    def _published(self, url: str, commit: str) -> bool:
        cache = self._cache(url)
        with open(self.cache_dir / f"{cache.name}.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            if self._git(cache, "cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
                return False
            done = self._git(
                cache, "for-each-ref", "--count=1", "--format=%(refname)", "--contains", commit,
                "refs/published/",
            )
        return done.returncode == 0 and bool(gitcmd.text(done.stdout))
