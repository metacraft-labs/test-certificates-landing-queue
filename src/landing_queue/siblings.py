"""Moving sibling checkouts to the pins of the tree being gated.

Some projects build against sibling repositories checked out beside them, and
record the revision of each one in their own lock files. A gate that runs with
a sibling at any other revision judges a different build from the one the
tree describes, so before each gate the queue moves every sibling checkout to
the revision the gated tree pins.

The work is split at the project boundary:

* **Reading the pins is the project's.** The plug-in's ``siblings.pins``
  command runs in the gate checkout, at the tree being gated, and prints one
  line per sibling: ``<path> <commit id>``, the path relative to the
  workspace root. It exits 0 when those are the pins, and 2 when the tree's
  pins are inconsistent (for example, two lock files that disagree). The
  queue never reads a project's lock files itself.
* **Moving the checkouts is the queue's** (:func:`move_siblings`).

The pins command runs from the tree being gated, which holds the candidates'
changes, so what it prints is not trusted. A pin may name only a separate
checkout inside the workspace: never the workspace root, never a protected
path (the gate checkout, the record store) or anything above or below one,
and never through a symbolic link.

On success the siblings are left **detached** at the pins, and stay there
until the next gate moves them. The checkouts therefore belong to the
queue: the workspace root must be the queue's own gate workspace, never one
where people work. A checkout with work in it (tracked or untracked
changes, or an operation in progress) is refused, never disturbed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from landing_queue import gitcmd, hookset, localconfig
from landing_queue.refguard import guard_ref_move
from landing_queue.refnames import is_commit_id

#: The pins command's exit status for "this tree's pins are inconsistent".
EXIT_INCONSISTENT = 2

#: How long the pins command may run, by default. The gate's own ceiling
#: bounds the whole step; this keeps a hung command from blocking the queue
#: before that ceiling exists.
DEFAULT_PINS_TIMEOUT = 900.0



class SiblingError(Exception):
    """A sibling could not be read or moved. The queue's own error."""


class PinsInconsistent(SiblingError):
    """The pins command found the gated tree's pins inconsistent.

    This is a property of the tree, not a failure of the queue: the queue
    treats it like a red batch. ``output`` is what the command printed.
    """

    def __init__(self, output: str) -> None:
        super().__init__(f"the tree's sibling pins are inconsistent:\n{output}")
        self.output = output


@dataclass(frozen=True)
class SiblingPin:
    """One sibling checkout and the commit the gated tree pins it at."""

    path: str
    commit: str


def read_pins(
    command: tuple[str, ...] | list[str],
    gate_checkout: Path,
    timeout: float = DEFAULT_PINS_TIMEOUT,
    extra_env: dict[str, str] | None = None,
) -> list[SiblingPin]:
    """Run the plug-in's pins command in the gate checkout.

    ``extra_env`` is added to its environment (the gate gives it a
    throwaway global git configuration).

    Raises:
        PinsInconsistent: the command exited 2.
        SiblingError: the command could not run, ran longer than
            ``timeout`` seconds, exited with any other non-zero status, or
            printed something that is not a pin list.
    """
    try:
        done = gitcmd.run_command(list(command), gate_checkout, timeout, extra_env)
    except gitcmd.CommandTimeout as error:
        raise SiblingError(f"the pins command ran longer than {timeout:g} s") from error
    except OSError as error:
        raise SiblingError(f"cannot run the pins command {command[0]!r}: {error}") from error
    output = gitcmd.text(done.stdout + done.stderr)
    if done.returncode == EXIT_INCONSISTENT:
        raise PinsInconsistent(output)
    if done.returncode != 0:
        raise SiblingError(f"the pins command exited with status {done.returncode}:\n{output}")
    try:
        stdout = done.stdout.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SiblingError(f"the pins command printed text that is not UTF-8: {error}") from error
    return parse_pins(stdout)


def parse_pins(text: str) -> list[SiblingPin]:
    """Parse the pins command's output. Blank lines are ignored."""
    pins: list[SiblingPin] = []
    seen: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 2:
            raise SiblingError(f"pins line {number}: expected '<path> <commit id>', got {line!r}")
        path, commit = fields
        if not _is_workspace_relative(path):
            raise SiblingError(
                f"pins line {number}: {path!r} is not a relative path inside the workspace"
            )
        if not is_commit_id(commit):
            raise SiblingError(f"pins line {number}: {commit!r} is not a full commit id")
        if path in seen:
            raise SiblingError(f"pins line {number}: {path!r} is pinned twice")
        seen.add(path)
        pins.append(SiblingPin(path, commit))
    return pins


def move_siblings(
    pins: list[SiblingPin],
    workspace_root: Path,
    protected: list[Path] | tuple[Path, ...] = (),
    fetch_timeout: float = gitcmd.DEFAULT_TIMEOUT,
    managed_hooks: hookset.Manifest | None = None,
) -> None:
    """Check each sibling out, detached, at its pinned commit.

    Args:
        pins: What the pins command printed.
        workspace_root: The directory the pin paths are relative to.
        protected: Paths no pin may name, contain or lie inside: at least
            the gate checkout and the record store.
        fetch_timeout: The limit, in seconds, for fetching one missing
            pinned commit.
        managed_hooks: The managed-hooks manifest: each sibling's hooks
            directory must hold exactly the ``sibling`` set. ``None``: off.

    Either every sibling ends at its pin, or every checkout is left where it
    was: all checks and fetches happen before any checkout moves, and a
    checkout that fails part-way restores the ones already moved.

    Raises:
        SiblingError: a pin names a protected or unsafe path, a checkout is
            missing or not the top of a git checkout, has tracked changes or
            untracked files that are not ignored, an operation in progress,
            or cannot get the pinned commit in time, or fails the check
            before a ref move (its configuration, or its hooks).
    """
    root = workspace_root.resolve()
    guarded = [Path(path).resolve() for path in protected]
    checkouts = [(pin, _checkout(root, guarded, pin)) for pin in pins]
    # Before git runs in any of them (refguard).
    for pin, checkout in checkouts:
        problems = guard_ref_move(checkout, managed_hooks, "sibling")
        if problems:
            raise SiblingError(f"{pin.path}: not as the queue expects, so it was not moved:\n"
                               + "\n".join(problems))
    for pin, checkout in checkouts:
        _require_idle(pin, checkout)
    for pin, checkout in checkouts:
        _ensure_commit(pin, checkout, fetch_timeout)

    moved: list[tuple[Path, _Position]] = []
    try:
        for pin, checkout in checkouts:
            original = _current_position(checkout)
            moved.append((checkout, original))
            gitcmd.git(checkout, "checkout", "--quiet", "--detach", pin.commit)
            head = gitcmd.git(checkout, "rev-parse", "HEAD")
            if head != pin.commit:
                raise SiblingError(f"{pin.path}: checked out {head[:12]}, not {pin.commit[:12]}")
    except (gitcmd.GitError, SiblingError) as error:
        failures = _restore(moved)
        if failures:
            raise SiblingError(
                f"moving siblings failed: {error}\nand these checkouts were NOT restored: "
                + "; ".join(failures)
            ) from error
        raise SiblingError(f"moving siblings failed, checkouts restored: {error}") from error


def _is_workspace_relative(path: str) -> bool:
    if not path or path.startswith("/") or path.endswith("/") or "//" in path:
        return False
    # Check the raw segments: PurePosixPath(".") has no parts at all, so a
    # check over .parts would let "." name the workspace root itself.
    return all(part not in ("", ".", "..") for part in path.split("/"))


def _checkout(root: Path, guarded: list[Path], pin: SiblingPin) -> Path:
    # No component may be a symbolic link: the queue acts on the path the
    # project named, not on wherever a link from the candidate points.
    current = root
    for part in pin.path.split("/"):
        current = current / part
        if current.is_symlink():
            raise SiblingError(f"{pin.path}: {current} is a symbolic link")
    checkout = current
    if not checkout.resolve().is_relative_to(root) or checkout.resolve() == root:
        raise SiblingError(f"{pin.path}: resolves outside the workspace, or to its root")
    for path in guarded:
        if path == checkout or path.is_relative_to(checkout) or checkout.is_relative_to(path):
            raise SiblingError(f"{pin.path}: is, contains or lies inside protected path {path}")
    if not checkout.is_dir():
        raise SiblingError(f"{pin.path}: no checkout at {checkout}")
    top = gitcmd.try_git(checkout, "rev-parse", "--show-toplevel")
    if top is None or Path(top).resolve() != checkout.resolve():
        raise SiblingError(f"{pin.path}: {checkout} is not the top of a git checkout")
    return checkout


def _require_idle(pin: SiblingPin, checkout: Path) -> None:
    """Refuse a checkout whose owner has work the move could disturb."""
    # Tracked changes and untracked files that are not ignored both make
    # the gate build something other than the pinned tree. Ignored files
    # (build output) may stay.
    changes = gitcmd.git(checkout, "status", "--porcelain", "--untracked-files=normal")
    if changes:
        raise SiblingError(
            f"{pin.path}: has {_describe_changes(changes)}, so it was not moved to "
            f"{pin.commit[:12]}:\n{_capped(changes)}"
        )
    # Files flagged skip-worktree ("S") or assume-unchanged (lower case) hide
    # their changes from `git status`; see git-ls-files(1), option -v. A
    # sparse checkout flags every file outside its cone skip-worktree, and
    # git manages those itself, so there only assume-unchanged counts. That
    # also lets through a file flagged skip-worktree by hand inside the
    # cone, which this check cannot tell apart.
    sparse = gitcmd.try_git(checkout, "config", "--bool", "core.sparseCheckout") == "true"
    flagged = [
        line[2:]
        for line in gitcmd.git(checkout, "ls-files", "-v").splitlines()
        if (line[:1] == "S" and not sparse) or line[:1].islower()
    ]
    if flagged:
        raise SiblingError(
            f"{pin.path}: has files flagged skip-worktree or assume-unchanged: {', '.join(flagged[:5])}"
        )
    for marker in (
        "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_LOG", "rebase-merge", "rebase-apply",
    ):
        # --git-path prints a path relative to the checkout, not to us.
        if (checkout / gitcmd.git(checkout, "rev-parse", "--git-path", marker)).exists():
            raise SiblingError(f"{pin.path}: has an operation in progress ({marker})")


def _describe_changes(porcelain: str) -> str:
    lines = porcelain.splitlines()
    untracked = any(line.startswith("??") for line in lines)
    tracked = any(not line.startswith("??") for line in lines)
    if tracked and untracked:
        return "tracked changes and untracked files"
    return "tracked changes" if tracked else "untracked files"


def _capped(text: str, limit: int = 20) -> str:
    """At most ``limit`` lines of a listing, then a count of the rest."""
    lines = text.splitlines()
    if len(lines) <= limit:
        return text
    return "\n".join(lines[:limit] + [f"... and {len(lines) - limit} more"])


def _ensure_commit(pin: SiblingPin, checkout: Path, timeout: float) -> None:
    if _has_commit(checkout, pin.commit):
        return
    try:
        fetched = gitcmd.run(
            checkout, "fetch", "--quiet", "--no-tags", "--refmap=", "origin", pin.commit, timeout=timeout
        )
    except gitcmd.GitError as error:
        raise SiblingError(f"{pin.path}: fetching {pin.commit[:12]} failed: {error}") from error
    if fetched.returncode != 0 or not _has_commit(checkout, pin.commit):
        raise SiblingError(
            f"{pin.path}: commit {pin.commit[:12]} is not in the checkout and origin did not "
            f"provide it: {gitcmd.text(fetched.stderr)}"
        )


def _has_commit(checkout: Path, commit: str) -> bool:
    return gitcmd.try_git(checkout, "cat-file", "-e", f"{commit}^{{commit}}") is not None


@dataclass(frozen=True)
class _Position:
    """Where a checkout was: its full branch ref (None if detached), and commit."""

    ref: str | None
    commit: str


def _current_position(checkout: Path) -> _Position:
    # The full ref, never --short: a short name can be ambiguous with a tag
    # ("heads/main" when a tag "main" exists).
    ref = gitcmd.try_git(checkout, "symbolic-ref", "--quiet", "HEAD") or None
    return _Position(ref, gitcmd.git(checkout, "rev-parse", "HEAD"))


def _restore(moved: list[tuple[Path, _Position]]) -> list[str]:
    """Put moved checkouts back, verify each, and describe each that failed.

    The tree comes back first: a detached checkout of the original commit
    moves the index and working tree from the pin back to it (the checkout
    was verified clean before it moved). Only then does HEAD point at the
    original branch again, which is safe because the tree already matches
    that branch's commit.
    """
    failures = []
    for checkout, original in reversed(moved):
        try:
            failure = _restore_one(checkout, original)
        except gitcmd.GitError as error:
            failure = f"{checkout}: {error}"
        if failure:
            failures.append(failure)
    return failures


def _restore_one(checkout: Path, original: _Position) -> str | None:
    """Restore one checkout; return what is wrong afterwards, or None."""
    # Only into a checkout whose configuration still passes: git is not run
    # in one that something changed meanwhile, and the problem is reported.
    problems = localconfig.check_checkout(checkout)
    if problems:
        return f"{checkout}: not restored, its configuration changed: " + "; ".join(problems)
    # A checkout whose own move failed before touching anything is already
    # where it was; restoring it would only meet the same fault. A status
    # that cannot be read is not "clean": fall through to the restore.
    # Untracked files count: the checkout had none that were not ignored
    # before it moved, so any now are the failed move's leftovers.
    clean = gitcmd.try_git(checkout, "status", "--porcelain", "--untracked-files=normal") == ""
    if clean and _current_position(checkout) == original:
        return None
    done = gitcmd.run(checkout, "checkout", "--quiet", "--detach", original.commit)
    if done.returncode == 0 and original.ref is not None:
        if gitcmd.try_git(checkout, "rev-parse", "--verify", "--quiet", original.ref) != original.commit:
            return f"{checkout}: {original.ref} no longer points at {original.commit[:12]}"
        done = gitcmd.run(checkout, "symbolic-ref", "HEAD", original.ref)
    now = _current_position(checkout)
    dirty = gitcmd.try_git(checkout, "status", "--porcelain", "--untracked-files=normal")
    if done.returncode != 0 or now != original or dirty != "":
        return (
            f"{checkout}: wanted {original.ref or 'detached'} at {original.commit[:12]}, "
            f"is {now.ref or 'detached'} at {now.commit[:12]}"
            + ("" if dirty == "" else f" with changes, or an unreadable status: {_capped(dirty or '')}")
            + (f": {gitcmd.text(done.stderr)}" if done.returncode != 0 else "")
        )
    return None
