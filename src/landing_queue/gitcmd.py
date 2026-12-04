"""Running git safely from the queue.

Every git process the queue starts goes through :func:`run`, which fixes
three hazards:

* **An inherited repository.** Git hooks run with ``GIT_DIR`` and related
  variables set, and the queue's hook client runs inside one. A git command
  started with those variables acts on the hooked repository, whatever its
  working directory. :func:`git_env` removes them, so ``cwd`` alone decides
  the repository.
* **A prompt.** The queue runs unattended, so git must never wait for
  credentials (``GIT_TERMINAL_PROMPT=0``) or read standard input.
* **Undecodable output.** Output is decoded as UTF-8 with replacement, so a
  stray byte becomes part of an error message instead of an exception of
  another type. Callers that need the exact bytes ask for them.

The variable list is git's own: git(1), "ENVIRONMENT VARIABLES"
(https://git-scm.com/docs/git#_environment_variables).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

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
)


class GitError(Exception):
    """A git command could not run, or exited non-zero."""


def git_env() -> dict[str, str]:
    """The process environment, minus repository redirections, never prompting."""
    env = {key: value for key, value in os.environ.items() if key not in _REDIRECTING}
    env = {
        key: value
        for key, value in env.items()
        if not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def run(cwd: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    """Run ``git <args>`` in ``cwd`` and return the finished process.

    Raises:
        GitError: git itself could not be started.
    """
    try:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=git_env(),
        )
    except OSError as error:
        raise GitError(f"cannot run git in {cwd}: {error}") from error


def text(data: bytes) -> str:
    """Decode git output for display; never raises."""
    return data.decode("utf-8", errors="replace").strip()


def git(cwd: Path, *args: str) -> str:
    """Run git and return its decoded, stripped standard output.

    Raises:
        GitError: git could not start or exited non-zero; the message holds
            its standard error.
    """
    done = run(cwd, *args)
    if done.returncode != 0:
        raise GitError(f"git {' '.join(args)} in {cwd} failed: {text(done.stderr)}")
    return text(done.stdout)


def try_git(cwd: Path, *args: str) -> str | None:
    """Like :func:`git`, but ``None`` when git exits non-zero."""
    done = run(cwd, *args)
    return text(done.stdout) if done.returncode == 0 else None
