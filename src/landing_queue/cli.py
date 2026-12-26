"""The ``landing-queue`` command.

Subcommands so far:

``register``
    Register a branch for landing, or re-register it.
``close``
    Close a registered branch: its tip on the project's remote at this
    moment is still landed or bounced, and later pushes are not landing
    requests.
``pre-push-check``
    The pre-push hook, run as git's own ``pre-push`` hook with git's
    arguments and standard input (:mod:`landing_queue.prepush`); prek runs
    the same check through ``hooks/landing-pre-push-check``. Exit 1
    refuses the push.
``mode``
    Show or set the queue's mode for a repository, ``direct`` or
    ``queue`` (:mod:`landing_queue.queueconfig`).
``run``
    Run the queue's loop (:mod:`landing_queue.run`), configured by the
    ``LANDING_*`` variables of the instance file; ``--once`` runs one round.
``status``
    Show what the queue is doing: its status record and its lease
    (:mod:`landing_queue.statusrec`).
``check-unit``
    Refuse an installed unit that differs from the template (Q7).
``fast-release``
    Release a certificate fast-path landing the audit parked (its keys
    held), or send it back to the audit (``--audit``). The running queue
    applies the request in its next round.
``step``
    One gate step: check a batch tip and push it. The queue runs it under
    the project's ``gate.wrap``; see :mod:`landing_queue.gate`. Its events
    and outcome go to the ``--status`` file; it exits 0 when the tip
    landed, 3 when it did not, and 1 on an error before it started.

All behaviour lives in the library modules; this module only parses
arguments and reports errors.
"""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import os
import re
import signal
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from landing_queue import gitcmd
from landing_queue.queueconfig import MODES, QueueConfigError, read_mode, set_mode
from landing_queue.refnames import is_branch_name
from landing_queue.registry import RegistryError, close, register, session_field
from landing_queue.store import RecordStore, StoreError


class CliError(Exception):
    """A problem the user can fix, reported as one line."""


def _signer(args: argparse.Namespace):
    """The step's signer from its four signing arguments: all, or none.

    Raises:
        CliError: some are given and others not.
    """
    from landing_queue.signing import Signer

    values = (args.signing_key, args.signing_program, args.signing_email,
              args.signing_key_sha256)
    if all(value is None for value in values):
        return None
    if any(value is None for value in values):
        raise CliError("give --signing-key, --signing-program, --signing-email and "
                       "--signing-key-sha256 together")
    return Signer(args.signing_key, args.signing_program, args.signing_email,
                  args.signing_key_sha256)


def _manifest(path: Path | None):
    """The managed-hooks manifest at ``path``, or None when not given.

    Raises:
        CliError: it cannot be read or is malformed.
    """
    from landing_queue import hookset

    if path is None:
        return None
    try:
        return hookset.parse_manifest(path)
    except hookset.HookSetError as error:
        raise CliError(str(error)) from error


class _Once(argparse.Action):
    """A flag that may be given once: argparse keeps the last of several,
    and a pinned value given twice is not clear."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} is given more than once")
        setattr(namespace, self.dest, values)


def main(argv: list[str] | None = None) -> int:
    """Run the command; return its exit status (0 success, 1 error, 2 usage)."""
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        status = args.run(args)
    except (CliError, RegistryError, StoreError, QueueConfigError, gitcmd.GitError) as error:
        print(f"landing-queue {args.command}: {error}", file=sys.stderr)
        return 1
    return status or 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="landing-queue")
    commands = parser.add_subparsers(dest="command", required=True)

    reg = commands.add_parser("register", help="register a branch for landing")
    _store_options(reg)
    reg.add_argument("--session", required=True, help="where bounces go: <host>:<window>")
    reg.add_argument("--manager", help="the session's manager, <host>:<window>")
    reg.add_argument("--target", default="agents", help="the landing branch (default: agents)")
    reg.add_argument("--by", help="who registers it (default: <user>@<host>)")
    reg.add_argument("--key-id", help="the session's signing key id, for the certificate "
                                      "fast path (with --public-key)")
    reg.add_argument("--public-key", type=Path, metavar="FILE",
                     help="the file holding that key's OpenSSH public key line")
    reg.set_defaults(run=_register)

    cls = commands.add_parser("close", help="close a registered branch")
    _store_options(cls)
    cls.add_argument(
        "--project", type=Path, default=Path.cwd(),
        help="a checkout of the project, whose origin holds the branch (default: here)",
    )
    cls.set_defaults(run=_close)

    step = commands.add_parser("step", help="gate a batch tip and push it (run by the queue)")
    step.add_argument("--checkout", type=Path, required=True, help="the gate checkout")
    step.add_argument("--tip", required=True, help="the batch tip T")
    step.add_argument("--base", required=True, help="the landing tip A the batch was built on")
    step.add_argument("--branch", required=True, help="the landing branch")
    step.add_argument("--url", required=True, help="the landing repository's URL")
    step.add_argument("--state-dir", type=Path, required=True, help="the queue's gate directory")
    step.add_argument("--status", type=Path, required=True, help="the file events go to")
    step.add_argument("--log", type=Path, required=True, help="the file output goes to")
    step.add_argument("--workspace-root", type=Path, help="where sibling pins are relative to")
    step.add_argument("--protect", type=Path, action="append", default=[],
                      help="a path no sibling pin may name (repeatable)")
    step.add_argument("--allow-file-urls", action="store_true", help=argparse.SUPPRESS)
    step.add_argument("--store", type=Path, help="the queue's record store, named to the push's hooks")
    step.add_argument("--queue-pushes", action="store_true",
                      help="end with the verdict; the queue pushes (the switch on)")
    step.add_argument("--push-user-config", action="store_true",
                      help="give the landing push the user's own global git configuration")
    step.add_argument("--push-user-global",
                      help="the queue's GIT_CONFIG_GLOBAL, for the landing push only")
    step.add_argument("--signing-key", type=Path, help="the queue's signing key (switch on)")
    step.add_argument("--signing-program", type=Path, help="the pinned ssh-keygen")
    step.add_argument("--signing-email", help="the signer's principal")
    step.add_argument("--signing-key-sha256", help="the pinned public key's sha256")
    step.add_argument("--managed-hooks", type=Path,
                      help="the managed-hooks manifest; without it the hooks check is off")
    step.add_argument("--ack", type=Path, help="wait for this file before checking (the hold)")
    step.add_argument("--scratch", type=Path, help="this gate's own scratch directory")
    step.add_argument("--plugin-revision",
                      help="the commit to read the plug-in from (default: --base)")
    only = step.add_mutually_exclusive_group()
    only.add_argument("--regenerate-only", action="store_true",
                      help="only regenerate the derived paths on the tip; no check, no push")
    only.add_argument("--repair-index", type=int,
                      help="only run the plug-in's repair rule with this index; no push")
    only.add_argument("--prepare-only", dest="mode", action="store_const", const="prepare",
                      help="only check the tip out with its siblings at its pins")
    only.add_argument("--verified", dest="mode", action="store_const", const="verified",
                      help="push a tip a verifier found covered, without the check")
    only.add_argument("--check-only", dest="mode", action="store_const", const="audit",
                      help="only run the check (the fast path's audit); no push")
    step.set_defaults(run=_step)

    hook = commands.add_parser(
        "pre-push-check",
        help="the pre-push hook: run it as git's own hook, with git's arguments",
    )
    hook.add_argument("remote", nargs="?", help="the remote's name, as git passes it")
    hook.add_argument("url", nargs="?", help="the remote's url, as git passes it")
    hook.set_defaults(run=_pre_push_check)

    mode = commands.add_parser("mode", help="show or set the queue's mode for a repository")
    mode.add_argument("--store", type=Path, required=True, help="a clone of the record store")
    mode.add_argument(
        "--store-branch", help="the record store's branch (default: the clone's default branch)"
    )
    mode.add_argument("--repo", required=True, help="the project's repository name")
    mode.add_argument("value", nargs="?", choices=MODES,
                      help="the mode to set; without it, the mode is shown")
    mode.set_defaults(run=_mode)

    verify = commands.add_parser(
        "verify-install",
        help="check, as root, that the install is exactly its recorded commit (the unit's "
             "ExecStartPre=+)")
    verify.add_argument("--install", type=Path, required=True, help="the installed program")
    verify.add_argument("--record", type=Path, required=True, help="the install record")
    verify.add_argument("--install-record-sha256", required=True, help="the record's sha256")
    verify.add_argument("--work-root", type=Path, required=True,
                        help="a root-owned directory for the fresh clone")
    verify.add_argument("--git", type=Path, required=True, help="git, by absolute path")
    verify.set_defaults(run=_verify_install)

    run = commands.add_parser("run", help="run the queue (the unit's command)")
    run.add_argument("--once", action="store_true", help="run one round and stop")
    run.add_argument("--managed-hooks", type=Path,
                     help="the managed-hooks manifest; without it the hooks check is off")
    run.add_argument("--pinned-git-config", type=Path,
                     help="the pinned global git configuration (with its sha256)")
    run.add_argument("--signing-key-sha256",
                     help="the sha256 of the queue's pinned signing public key")
    run.add_argument("--pinned-git-config-sha256",
                     help="the pinned configuration's recorded sha256")
    run.add_argument("--gate-runner", type=Path,
                     help="the root runner's launcher, which the sudo rule names (switch on)")
    run.add_argument("--gate-exchange", type=Path,
                     help="the root runner's exchange directory, holding its verdicts")
    run.add_argument("--gate-user",
                     help="the gate user's name, whose reach the file:// checks judge "
                          "(needs --managed-hooks and --gate-run-config)")
    run.add_argument("--gate-run-config", type=Path,
                     help="the root runner's configuration file, whose gate_user, ids and "
                          "exchange --gate-user and --gate-exchange must match")
    run.add_argument("--gate-run-config-sha256",
                     help="the pinned sha256 of the root runner's configuration file")
    run.add_argument("--managed-hook-sha256",
                     help="the pinned digest of the queue push's chain copy (switch on)")
    for flag, meaning in (
            ("--chain-files", "the queue push's chain copy's files, comma-separated, in "
                              "the digest's order (switch on; no default)"),
            ("--chain-build-file", "the chain file that holds the build line (switch on)"),
            ("--chain-build-variable", "the build line's variable (switch on)")):
        run.add_argument(flag, action=_Once, help=meaning)
    run.add_argument("--install-check-unit",
                     help="the root unit that checks the install before each start "
                          "(switch on); the queue's unit Requires= and After= it")
    run.set_defaults(run=_run)

    status = commands.add_parser("status", help="show what the queue is doing")
    status.add_argument("--store", type=Path, required=True, help="a clone of the record store")
    status.add_argument(
        "--store-branch", help="the record store's branch (default: the clone's default branch)"
    )
    status.add_argument("--repo", required=True, help="the project's repository name")
    status.set_defaults(run=_status)

    release = commands.add_parser(
        "fast-release", help="release a fast-path landing the audit parked, freeing its keys")
    release.add_argument("merge", help="the parked landing's merge commit (or a prefix of it)")
    release.add_argument("--audit", action="store_true",
                         help="audit it again instead, its keys held meanwhile")
    release.add_argument("--state-dir", type=Path,
                         help="the instance's state directory (default: LANDING_STATE_DIR)")
    release.set_defaults(run=_fast_release)

    unit = commands.add_parser("check-unit",
                               help="refuse an installed unit that is not the template (Q7)")
    unit.add_argument("--template", type=Path, required=True, help="the program's template")
    unit.add_argument("--unit", type=Path,
                      help="the installed unit (default: LANDING_UNIT_FILE; unset: no check)")
    unit.set_defaults(run=_check_unit)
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
    by = args.by or f"{getpass.getuser()}@{socket.gethostname()}"
    if (args.key_id is None) != (args.public_key is None):
        raise CliError("--key-id and --public-key go together")
    public_key = None
    if args.public_key is not None:
        try:
            public_key = args.public_key.read_text(encoding="utf-8").strip()
        except OSError as error:
            raise CliError(f"cannot read {args.public_key}: {error}") from error
    register(
        _store(args), args.repo, args.branch, session=session_field(args.session, args.manager),
        registered_by=by, now=datetime.now(timezone.utc), target=args.target,
        key_id=args.key_id, public_key=public_key,
    )
    print(f"registered {args.repo} {args.branch}: every push of it asks the queue to land it")


def _pre_push_check(args: argparse.Namespace) -> int:
    # Imported here: it pulls in the plug-in and hold readers.
    from landing_queue import prepush

    argv = [part for part in (args.remote, args.url) if part is not None]
    return prepush.main(argv, sys.stdin, os.environ)


def _pinned(args: argparse.Namespace) -> tuple[Path | None, str | None]:
    """The pinned git configuration and its digest from ``run``'s argv:
    both, or neither.

    Raises:
        CliError: only one is given, or the digest is not 64 hex digits.
    """
    path, digest = args.pinned_git_config, args.pinned_git_config_sha256
    if (path is None) != (digest is None):
        raise CliError("give --pinned-git-config and --pinned-git-config-sha256 together")
    if digest is not None and re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
        raise CliError("--pinned-git-config-sha256 is not a sha256")
    return path, digest


def run_config(args: argparse.Namespace, environ):
    """The instance configuration for ``run``: the instance file's values
    from the environment, and the pinned git configuration only from the
    argv, which the unit (root-written) gives.

    Raises:
        CliError: the configuration is incomplete or the pin is malformed.
    """
    from landing_queue.run import ConfigError, InstanceConfig

    try:
        config = InstanceConfig.from_env(environ)
    except ConfigError as error:
        raise CliError(str(error)) from error
    path, digest = _pinned(args)
    return dataclasses.replace(config, pinned_git_config=path, pinned_git_config_sha256=digest,
                               managed_hooks=args.managed_hooks,
                               signing_key_sha256=args.signing_key_sha256,
                               managed_hook_sha256=args.managed_hook_sha256,
                               chain_files=getattr(args, "chain_files", None),
                               chain_build_file=getattr(args, "chain_build_file", None),
                               chain_build_variable=getattr(args, "chain_build_variable", None),
                               gate_runner=args.gate_runner, gate_exchange=args.gate_exchange,
                               gate_user=getattr(args, "gate_user", None),
                               gate_run_config=getattr(args, "gate_run_config", None),
                               gate_run_config_sha256=getattr(args, "gate_run_config_sha256",
                                                              None),
                               install_check_unit=getattr(args, "install_check_unit", None))


def _verify_install(args: argparse.Namespace) -> None:
    from landing_queue.installcheck import InstallCheckError, verify_install

    try:
        verify_install(args.install, args.record, args.install_record_sha256, args.work_root,
                       args.git)
    except InstallCheckError as error:
        raise CliError(str(error)) from error
    print("landing-queue verify-install: the install is the recorded commit")


def _run(args: argparse.Namespace) -> int:
    from landing_queue.run import Queue

    config = run_config(args, os.environ)
    queue = Queue(config, log=lambda line: print(line, flush=True))
    if args.once:
        queue.start()
        try:
            queue.round()
        finally:
            queue.stop()
        return 0
    queue.run_forever()
    return 0


def _status(args: argparse.Namespace) -> None:
    from landing_queue import lease
    from landing_queue.statusrec import StatusError, format_status, read_status

    from landing_queue.registry import entries

    store = _store(args)
    try:
        record = read_status(store, args.repo)
        # The ttl only reads agent-harbor's format, which keeps a heartbeat.
        held = lease.read(store, args.repo, lease.AGENT_HARBOR_LEASE_STALE)
        found, _ = entries(store, args.repo)
    except (StatusError, lease.LeaseError) as error:
        raise CliError(str(error)) from error
    landed = {item.branch: (*item.last_landed, item.last_landed_at)
              for item in found if item.last_landed is not None}
    print(format_status(record, lease=held, last_landed=landed), end="")


def _check_unit(args: argparse.Namespace) -> None:
    from landing_queue.unitcheck import UnitDrift, check_unit

    installed = args.unit or (Path(os.environ["LANDING_UNIT_FILE"])
                              if os.environ.get("LANDING_UNIT_FILE") else None)
    if installed is None:
        print("landing-queue check-unit: no LANDING_UNIT_FILE; the unit is not checked")
        return
    try:
        check_unit(installed, args.template)
    except UnitDrift as error:
        raise CliError(str(error)) from error


def _mode(args: argparse.Namespace) -> None:
    store = _store(args)
    if args.value is None:
        print(read_mode(store, args.repo))
        return
    set_mode(store, args.repo, args.value)
    print(f"{args.repo}: mode {args.value}")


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


def _fast_release(args: argparse.Namespace) -> None:
    from landing_queue.fastpath import request_release
    from landing_queue.run import RELEASES

    state_dir = args.state_dir or (Path(os.path.expanduser(os.environ["LANDING_STATE_DIR"]))
                                   if os.environ.get("LANDING_STATE_DIR") else None)
    if state_dir is None:
        raise CliError("give --state-dir, or set LANDING_STATE_DIR")
    if not (state_dir / "state.json").is_file():
        raise CliError(f"{state_dir} holds no queue state")
    try:
        request_release(state_dir / RELEASES, args.merge, args.audit)
    except ValueError as error:
        raise CliError(str(error)) from None
    except OSError as error:
        raise CliError(f"cannot leave the request in {state_dir}: {error}") from None
    print(f"asked the queue to {'audit again' if args.audit else 'release'} the parked "
          f"fast-path landing {args.merge}; it does so in its next round, and logs it")


def _step(args: argparse.Namespace) -> None:
    # Imported here: the other subcommands need none of it.
    from landing_queue.gate import (
        CHECKED, LANDED, PREPARED, REGENERATED, REPAIRED, StatusWriter, StepRequest,
        StepStopped, run_step,
    )

    def stop(signum, frame):
        raise StepStopped()

    # The runner stops a step with SIGTERM; unwinding stops its children,
    # which run in process groups of their own.
    signal.signal(signal.SIGTERM, stop)
    from landing_queue.gate import become_subreaper

    # The reaper of its orphans, so a check's process that leaves its
    # group is still found and killed. The step stays in the group the wrap
    # gave it, so a wrap that stops its group stops the step too.
    become_subreaper()
    request = StepRequest(
        checkout=args.checkout.resolve(), tip=args.tip, base=args.base, branch=args.branch,
        url=args.url, log=args.log, state_dir=args.state_dir, workspace_root=args.workspace_root,
        protected=tuple(args.protect), allow_file_urls=args.allow_file_urls, ack=args.ack,
        scratch=args.scratch, plugin_revision=args.plugin_revision,
        regenerate_only=args.regenerate_only, repair_index=args.repair_index,
        mode=args.mode,
        managed_hooks=_manifest(args.managed_hooks), store=args.store, signer=_signer(args),
        push_user_config=args.push_user_config, push_user_global=args.push_user_global,
        queue_pushes=args.queue_pushes,
    )
    status = StatusWriter(args.status)
    try:
        outcome = run_step(request, status)
    except StepStopped:
        status.write("result", outcome={"kind": "no-verdict", "detail": "stopped",
                                        "message": "the gate step was stopped"})
        raise SystemExit(3)
    except Exception as error:  # the runner must always get an outcome
        status.write("result", outcome={"kind": "queue-error", "detail": "step",
                                        "message": f"the gate step failed: {error!r}"})
        raise SystemExit(3)
    print(f"landing-queue step: {outcome.kind} {outcome.detail}: {outcome.message}".rstrip())
    if outcome.kind not in (LANDED, REGENERATED, REPAIRED, PREPARED, CHECKED):
        raise SystemExit(3)


if __name__ == "__main__":
    sys.exit(main())
