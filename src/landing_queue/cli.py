"""The ``landing-queue`` command.

Subcommands so far:

``register``
    Register a branch for landing, or re-register it.
``close``
    Close a registered branch: its tip on the project's remote at this
    moment is still landed or bounced, and later pushes are not landing
    requests.

All behaviour lives in the library modules; this module only parses
arguments and reports errors.
"""

from __future__ import annotations

import argparse
import getpass
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.refnames import is_branch_name
from landing_queue.registry import RegistryError, close, register
from landing_queue.store import RecordStore, StoreError


class CliError(Exception):
    """A problem the user can fix, reported as one line."""


def main(argv: list[str] | None = None) -> int:
    """Run the command; return its exit status (0 success, 1 error, 2 usage)."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except (CliError, RegistryError, StoreError, gitcmd.GitError) as error:
        print(f"landing-queue {args.command}: {error}", file=sys.stderr)
        return 1
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="landing-queue")
    commands = parser.add_subparsers(dest="command", required=True)

    reg = commands.add_parser("register", help="register a branch for landing")
    _store_options(reg)
    reg.add_argument("--session", required=True, help="where bounces go: <host>:<window>")
    reg.add_argument("--manager", help="the session's manager, <host>:<window>")
    reg.add_argument("--target", default="agents", help="the landing branch (default: agents)")
    reg.add_argument("--by", help="who registers it (default: <user>@<host>)")
    reg.set_defaults(run=_register)

    cls = commands.add_parser("close", help="close a registered branch")
    _store_options(cls)
    cls.add_argument(
        "--project", type=Path, default=Path.cwd(),
        help="a checkout of the project, whose origin holds the branch (default: here)",
    )
    cls.set_defaults(run=_close)
    return parser


def _store_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--store", type=Path, required=True, help="a clone of the record store")
    parser.add_argument(
        "--store-branch", help="the record store's branch (default: the clone's default branch)"
    )
    parser.add_argument("--repo", required=True, help="the project's repository name")
    parser.add_argument("--branch", required=True, help="the branch to land")


def _store(args: argparse.Namespace) -> RecordStore:
    branch = args.store_branch or _default_branch(args.store)
    return RecordStore(args.store, branch=branch)


def _default_branch(clone: Path) -> str:
    ref = gitcmd.try_git(clone, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    if not ref:
        raise CliError(f"{clone} has no default branch recorded for origin; pass --store-branch")
    return ref.removeprefix("refs/remotes/origin/")


def _register(args: argparse.Namespace) -> None:
    session = args.session if not args.manager else f"{args.session}@{args.manager}"
    by = args.by or f"{getpass.getuser()}@{socket.gethostname()}"
    register(
        _store(args), args.repo, args.branch, session=session, registered_by=by,
        now=datetime.now(timezone.utc), target=args.target,
    )
    print(f"registered {args.repo} {args.branch}: every push of it asks the queue to land it")


def _close(args: argparse.Namespace) -> None:
    if not is_branch_name(args.branch):
        raise CliError(f"{args.branch!r} is not a branch name")
    ref = f"refs/heads/{args.branch}"
    done = gitcmd.run(args.project, "ls-remote", "--heads", "origin", ref)
    if done.returncode != 0:
        raise CliError(f"cannot read origin of {args.project}: {gitcmd.text(done.stderr)}")
    # ls-remote matches the tail of a ref name; take only the exact ref.
    tips = [
        line.split("\t", 1)[0]
        for line in gitcmd.text(done.stdout).splitlines()
        if line.split("\t", 1)[-1] == ref
    ]
    if not tips:
        close(_store(args), args.repo, args.branch, tip=None)
        print(f"closed {args.repo} {args.branch}; origin has no such branch, so nothing is left to land")
        return
    tip = tips[0]
    close(_store(args), args.repo, args.branch, tip=tip)
    print(f"closed {args.repo} {args.branch} at {tip[:12]}: that tip still lands or bounces")


if __name__ == "__main__":
    sys.exit(main())
