"""Running git safely from the queue.

Every git process the queue starts goes through :func:`run`, which fixes
these hazards:

* **An inherited repository.** Git hooks run with ``GIT_DIR`` and related
  variables set, and the queue's hook client runs inside one. A git command
  started with those variables acts on the hooked repository, whatever its
  working directory. :func:`git_env` removes them, so ``cwd`` alone decides
  the repository.
* **A prompt.** The queue runs unattended, so git must never wait for
  credentials (``GIT_TERMINAL_PROMPT=0``) or read standard input, and ssh,
  which opens the terminal itself to ask about a host key or a passphrase,
  runs in batch mode unless the caller chose an ssh command.
* **The system configuration.** It is never read
  (``GIT_CONFIG_NOSYSTEM=1``, set whatever the caller passed). A driver
  configured there (``filter.*``, say) would otherwise run with a
  candidate's ``.gitattributes`` as the queue's own user.
* **An unbounded wait.** Every command has a timeout, and a command that
  exceeds it is killed with its whole process group (:func:`run_command`).
* **Undecodable output.** Output is decoded as UTF-8 with replacement, so a
  stray byte becomes part of an error message instead of an exception of
  another type. Callers that need the exact bytes ask for them.

The variable list is git's own: git(1), "ENVIRONMENT VARIABLES"
(https://git-scm.com/docs/git#_environment_variables).
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
from collections.abc import Callable
from pathlib import Path

#: The default limit for one git command, in seconds. Local commands take a
#: fraction of a second; this bounds a fetch or a push that stalls.
DEFAULT_TIMEOUT = 600.0

# Variables that point git at a repository, index, object store or config
# other than the one its working directory implies.
_REDIRECTING = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    # These change what a read of the object store returns.
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_GRAFT_FILE",
    "GIT_SHALLOW_FILE",
    # Set inside receive hooks; points at a quarantined object directory.
    "GIT_QUARANTINE_PATH",
)


class GitError(Exception):
    """A git command could not run, or exited non-zero."""


# The pinned global configuration, with the switch on: its path and a check
# that raises GitError when it no longer is the pinned file.
_PINNED: tuple[Path, Callable[[], None]] | None = None


def pin_global(path: Path, check: Callable[[], None]) -> None:
    """From now on, every git command of this process reads ``path`` as its
    global configuration, after ``check`` passes (it raises
    :class:`GitError` when the file is no longer the pinned one, so the
    command is refused)."""
    global _PINNED, _BEFORE_PIN
    if _PINNED is None:
        _BEFORE_PIN = os.environ.get("GIT_CONFIG_GLOBAL")
    _PINNED = (path, check)
    # Also for what reads the process environment rather than git_env: the
    # throwaway copy the hooks get, and the processes the queue starts.
    os.environ["GIT_CONFIG_GLOBAL"] = str(path)


_BEFORE_PIN: str | None = None


def unpin_global() -> None:
    """Undo :func:`pin_global` (tests)."""
    global _PINNED
    if _PINNED is not None:
        if _BEFORE_PIN is None:
            os.environ.pop("GIT_CONFIG_GLOBAL", None)
        else:
            os.environ["GIT_CONFIG_GLOBAL"] = _BEFORE_PIN
    _PINNED = None


def git_env(cwd: Path | None = None) -> dict[str, str]:
    """The process environment, minus repository redirections, never prompting.

    ssh is put in batch mode without taking away the host's own choice of
    ssh. ``GIT_SSH_COMMAND`` outranks both ``core.sshCommand`` and
    ``GIT_SSH`` (git-config(1), core.sshCommand; git(1), GIT_SSH), so:

    * when the caller set ``GIT_SSH_COMMAND`` or ``GIT_SSH``, it is left
      alone;
    * when the repository at ``cwd`` configures ``core.sshCommand`` (a
      deploy key, say), that command is kept, with ``-o BatchMode=yes``
      appended. ssh takes the first value it sees for an option, so a
      command that sets BatchMode itself keeps its own value;
    * otherwise it is ``ssh -o BatchMode=yes``.
    """
    env = {key: value for key, value in os.environ.items() if key not in _REDIRECTING}
    env = {
        key: value
        for key, value in env.items()
        if not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }
    if _PINNED is not None:
        # Re-checked before every command: a file changed since the start
        # refuses it rather than being read.
        path, check = _PINNED
        check()
        env["GIT_CONFIG_GLOBAL"] = str(path)
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Never a replace ref: with one, git reads another commit wherever the
    # replaced one is named, so the tree check and signature verification
    # could judge a commit other than the one pushed (git(1),
    # GIT_NO_REPLACE_OBJECTS).
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    # Never the system configuration, whatever the caller set: a system
    # filter or other driver would run with a candidate's attributes as the
    # queue's own user.
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    # GIT_TERMINAL_PROMPT does not stop askpass helpers (GIT_ASKPASS,
    # core.askPass, SSH_ASKPASS), which can open a dialog and wait. An
    # environment GIT_ASKPASS outranks core.askPass; one that always fails
    # means "no credentials" at once.
    env["GIT_ASKPASS"] = "false"
    env["SSH_ASKPASS_REQUIRE"] = "never"
    if "GIT_SSH_COMMAND" not in env and "GIT_SSH" not in env:
        configured = _configured_ssh_command(cwd, env) if cwd is not None else None
        env["GIT_SSH_COMMAND"] = f"{configured or 'ssh'} -o BatchMode=yes"
    return env


def _configured_ssh_command(cwd: Path, env: dict[str, str]) -> str | None:
    """``core.sshCommand`` as the repository at ``cwd`` resolves it, if set."""
    try:
        done = subprocess.run(
            ["git", "config", "--get", "core.sshCommand"],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = done.stdout.decode("utf-8", errors="replace").strip()
    return value if done.returncode == 0 and value else None


class CommandTimeout(Exception):
    """A command ran longer than its timeout and was killed."""


def run_command(
    argv: list[str],
    cwd: Path,
    timeout: float,
    extra_env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run ``argv`` in its own process group, with a timeout.

    Standard input is ``input_bytes``, or empty. ``extra_env`` is applied
    on top of :func:`git_env`, after its redirections are removed, so a
    caller can still choose a private index deliberately.

    On a timeout the whole group is killed, so a command's children (a
    dev shell, an ssh connection) do not outlive it.

    Raises:
        OSError: the command could not be started.
        CommandTimeout: it ran longer than ``timeout`` seconds.
    """
    env = git_env(cwd)
    env.update(extra_env or {})
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(input=input_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        leader_exited = process.poll() is not None
        _stop_group(process)
        if leader_exited:
            raise CommandTimeout(
                f"{argv[0]} exited, but a process it started kept its output open "
                f"for longer than {timeout:g} s"
            ) from None
        raise CommandTimeout(f"{argv[0]} ran longer than {timeout:g} s") from None
    except BaseException:
        # An interrupt must not leave the group running: it is in its own
        # session, so it never sees the terminal's Ctrl-C.
        _stop_group(process)
        raise
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def _stop_group(process: subprocess.Popen[bytes]) -> None:
    """Stop a command's process group: SIGTERM, a short grace, then SIGKILL.

    git removes its lock files (``index.lock``) when it gets SIGTERM, so
    the grace keeps a timed-out checkout from wedging the repository.
    """
    for sig, grace in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            # A grandchild that left the group could still hold the pipes;
            # never wait on it for long.
            process.communicate(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def run(
    cwd: Path,
    *args: str,
    timeout: float = DEFAULT_TIMEOUT,
    extra_env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run ``git <args>`` in ``cwd`` and return the finished process.

    git's messages are untranslated (``LC_MESSAGES=C``, with an inherited
    ``LC_ALL`` cleared, since it would override that), so output the queue
    reads never depends on a translation. The rest of the locale is left
    alone, so hooks git runs (a push's pre-push gate) see the host's
    character set and collation. File names are bytes either way.

    Raises:
        GitError: git could not be started, or ran longer than ``timeout``
            seconds (the message says "longer than").
    """
    # An empty LC_ALL counts as unset (POSIX, "Internationalization
    # Variables"), and gettext ignores LANGUAGE when messages are "C".
    env = {"LC_ALL": "", "LC_MESSAGES": "C", **(extra_env or {})}
    try:
        return run_command(["git", *args], cwd, timeout, env, input_bytes)
    except CommandTimeout as error:
        raise GitError(f"git {' '.join(args)} in {cwd}: {error}") from error
    except OSError as error:
        raise GitError(f"cannot run git in {cwd}: {error}") from error


def text(data: bytes) -> str:
    """Decode git output for display; never raises."""
    return data.decode("utf-8", errors="replace").strip()


def git(cwd: Path, *args: str, extra_env: dict[str, str] | None = None) -> str:
    """Run git and return its decoded, stripped standard output.

    Raises:
        GitError: git could not start or exited non-zero; the message holds
            its standard error.
    """
    done = run(cwd, *args, extra_env=extra_env)
    if done.returncode != 0:
        raise GitError(f"git {' '.join(args)} in {cwd} failed: {text(done.stderr)}")
    return text(done.stdout)


def try_git(cwd: Path, *args: str) -> str | None:
    """Like :func:`git`, but ``None`` when git exits non-zero."""
    done = run(cwd, *args)
    return text(done.stdout) if done.returncode == 0 else None


# The identity of the queue's own commits when the repository configures none.
_FALLBACK_IDENTITY = {
    "GIT_AUTHOR_NAME": "landing-queue",
    "GIT_AUTHOR_EMAIL": "landing-queue@invalid",
    "GIT_COMMITTER_NAME": "landing-queue",
    "GIT_COMMITTER_EMAIL": "landing-queue@invalid",
}


_IDENT = re.compile(r"(?P<name>.*) <(?P<email>[^<>]*)> \d+ [+-]\d{4}")


def queue_commit_env(cwd: Path) -> dict[str, str]:
    """Environment for a commit the queue itself creates in ``cwd`` while
    it does not sign (the gate-user switch off).

    The identity is resolved first, as the repository and the user's
    configuration give it (or the queue's fallback), and passed explicitly;
    then the user's global configuration is not read at all for the commit
    (``GIT_CONFIG_GLOBAL=/dev/null``; the system one never is), so no
    setting there (``commit.gpgSign``, ``gpg.program``, a commit encoding)
    changes what the queue makes. The commit itself is made with
    ``--no-gpg-sign``.
    """
    env = commit_identity_env(cwd)
    if not env:
        for kind in ("AUTHOR", "COMMITTER"):
            found = _IDENT.fullmatch(try_git(cwd, "var", f"GIT_{kind}_IDENT") or "")
            if found is not None:
                env[f"GIT_{kind}_NAME"] = found.group("name")
                env[f"GIT_{kind}_EMAIL"] = found.group("email")
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def commit_identity_env(cwd: Path) -> dict[str, str]:
    """Environment for a commit the queue itself creates in ``cwd``.

    Empty when git can form a committer identity there (from the
    repository's or the user's configuration, or the environment), and the
    queue's fallback identity otherwise, so an unattended host with no
    ``user.email`` can still commit.
    """
    return {} if try_git(cwd, "var", "GIT_COMMITTER_IDENT") is not None else dict(_FALLBACK_IDENTITY)
