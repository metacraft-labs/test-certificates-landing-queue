"""The check before the queue moves a ref in one of its repositories.

Every ref-moving git command the queue runs (a checkout, a fetch, a
reset, an update-ref, a push) first passes :func:`guard_ref_move` for the
repository it runs in: the gate checkout, a sibling checkout, or the
record store's clone.
"""

from __future__ import annotations

from pathlib import Path

from landing_queue import gitcmd, hookset, localconfig


def hooks_dir(checkout: Path) -> Path:
    """The hooks directory git uses in ``checkout``, as an absolute path.
    Run only after the checkout's configuration has passed the allow-list."""
    path = Path(gitcmd.git(checkout, "rev-parse", "--git-path", "hooks"))
    return path if path.is_absolute() else (checkout / path).resolve()


def guard_ref_move(checkout: Path, manifest: hookset.Manifest | None,
                   kind: str = "product") -> list[str]:
    """The reasons not to run a ref-moving git command in ``checkout``;
    empty when it may run.

    First its local configuration (and its submodules') must be on the
    allow-list, read as data, before git runs there at all: a planted
    ``core.fsmonitor`` would run on the first ``git status``. Then, with a
    managed-hooks manifest, its hooks directory must hold exactly
    ``kind``'s managed set. Without a manifest that second check is off.
    """
    problems = localconfig.check_checkout(checkout)
    if problems or manifest is None:
        return problems
    try:
        hooks = hooks_dir(checkout)
    except gitcmd.GitError as error:
        return [f"cannot find the hooks directory of {checkout}: {error}"]
    return hookset.verify_hooks_dir(hooks, kind, manifest)


__all__ = ["guard_ref_move", "hooks_dir"]
