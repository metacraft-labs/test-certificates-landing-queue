"""What the pre-push hook needs before it knows which Python it runs on.

The hook (``hooks/landing-pre-push-check``) starts under whatever
``python3`` the pusher's shell has. The queue itself needs Python 3.11,
but the hook must never refuse an ordinary push because the interpreter is
older. So this module is written in the Python 3.6 subset, imports nothing
newer, and holds what both paths share: reading the push, finding the
record store, naming the repository. On an older interpreter it also runs
the one check that is still safe to make (:func:`old_python_main`); on
3.11 or later :mod:`landing_queue.prepush` runs the full check.

**The push.** git runs a pre-push hook with the remote's name and url as
arguments and one line per pushed ref on standard input, ``<local ref>
<local id> <remote ref> <remote id>`` (githooks(5), "pre-push"). prek and
pre-commit instead run the hook with neither, and describe the push in
``PRE_COMMIT_*`` variables, for the first ref of the push only (measured
with prek 0.5.11). Both are read; under prek, the remaining refs of a push
of several are not checked, and the queue's collection still applies R1 to
whatever was pushed.

**The record store** is the clone named by ``LANDING_STORE``, or else a
``.repro/records`` in the checkout or a directory above it. Its branch is
``LANDING_STORE_BRANCH``, or else the clone's default (``origin/HEAD``).

**The repository's name** in the store is ``LANDING_REPO``, or else the
last component of the remote's url, without ``.git``.
"""

import os
import re
import subprocess
import sys

#: How long one git command of the hook may take, in seconds.
GIT_TIMEOUT = 60

#: The registered branch's entry and the plug-in, as the hook reads them.
PLUGIN_FILE = ".landing-queue.toml"

# A variable that makes the launcher take the pre-3.11 path on a newer
# interpreter, so that path is tested without an old Python installed.
TEST_VERSION_VARIABLE = "LANDING_QUEUE_TEST_PYTHON"

_ZERO = re.compile(r"0+")


def is_zero(object_id):
    """Whether ``object_id`` is git's all-zero id (no object)."""
    return bool(_ZERO.fullmatch(object_id or "0"))


def interpreter_version(environ):
    """The version the hook behaves as: the running interpreter's, or the
    test variable's (``3.10``)."""
    forced = environ.get(TEST_VERSION_VARIABLE, "")
    if re.fullmatch(r"\d+\.\d+", forced):
        major, minor = forced.split(".")
        return (int(major), int(minor))
    return tuple(sys.version_info[:2])


def read_push(argv, stdin_text, environ):
    """The remote and the pushed refs: ``(remote, url, refs)``, each ref a
    tuple ``(local_ref, local_id, remote_ref, remote_id)``.

    git's own protocol is used when it gave arguments; otherwise prek's
    variables, where the remote's id is unknown (``""``) and only one ref
    is described.
    """
    if len(argv) >= 2:
        refs = []
        for line in stdin_text.splitlines():
            parts = line.split()
            if len(parts) == 4:
                refs.append(tuple(parts))
        return argv[0], argv[1], refs
    remote_ref = environ.get("PRE_COMMIT_REMOTE_BRANCH", "")
    local_id = environ.get("PRE_COMMIT_TO_REF", "")
    remote = environ.get("PRE_COMMIT_REMOTE_NAME", "")
    url = environ.get("PRE_COMMIT_REMOTE_URL", "") or remote
    if not remote_ref or not local_id:
        return remote, url, []
    local_ref = environ.get("PRE_COMMIT_LOCAL_BRANCH", "")
    return remote, url, [(local_ref, local_id, remote_ref, "")]


def git_env():
    """The environment for git commands the hook runs in other
    repositories: without the variables git sets for the hook's own one."""
    env = dict(os.environ)
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_PREFIX", "GIT_COMMON_DIR"):
        env.pop(name, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def run_git(cwd, *args):
    """``(exit status, standard output)`` of a git command; never raises.

    A git that cannot start or runs past :data:`GIT_TIMEOUT` gives status
    ``-1``.
    """
    try:
        done = subprocess.run(["git"] + list(args), cwd=cwd, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=GIT_TIMEOUT, env=git_env())
    except (OSError, subprocess.SubprocessError, ValueError):
        return -1, ""
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


def find_store(checkout, environ):
    """The record store's clone, or ``None`` when there is none."""
    named = environ.get("LANDING_STORE", "")
    if named:
        named = os.path.expanduser(named)
        return named if os.path.isdir(os.path.join(named, ".git")) or \
            os.path.isfile(os.path.join(named, "HEAD")) else None
    here = os.path.realpath(checkout)
    while True:
        candidate = os.path.join(here, ".repro", "records")
        if os.path.isdir(candidate):
            return candidate
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


def store_branch(store, environ):
    """The store's branch, or ``None`` when it cannot be told."""
    named = environ.get("LANDING_STORE_BRANCH", "")
    if named:
        return named
    status, ref = run_git(store, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    if status != 0 or not ref.startswith("refs/remotes/origin/"):
        return None
    return ref[len("refs/remotes/origin/"):]


def repo_name(url, environ):
    """The repository's name in the store."""
    named = environ.get("LANDING_REPO", "")
    if named:
        return named
    last = re.split(r"[/:\\]", url.rstrip("/"))[-1]
    return last[:-4] if last.endswith(".git") else last


def plugin_landing_branch(checkout, commit):
    """The plug-in's ``landing_branch`` at ``commit``, read without a TOML
    parser (old interpreters have none), or ``None``."""
    status, text = run_git(checkout, "show", "{}:{}".format(commit, PLUGIN_FILE))
    if status != 0:
        return None
    match = re.search(r'^\s*landing_branch\s*=\s*"([^"\\]+)"\s*(#.*)?$', text, re.MULTILINE)
    return match.group(1) if match else None


def _branch(remote_ref):
    return remote_ref[len("refs/heads/"):] if remote_ref.startswith("refs/heads/") else None


def _registered_locally(store, branch_name, repo, environ):
    """Whether the store's clone, as last fetched, holds an active entry
    for the branch. Old interpreters only: no fetch, no TOML parser."""
    store_ref = store_branch(store, environ)
    if store_ref is None:
        return False
    status, text = run_git(store, "show", "refs/remotes/origin/{}:landing/{}/branches/{}.toml"
                           .format(store_ref, repo, branch_name))
    if status != 0:
        return False
    return not re.search(r'^\s*state\s*=\s*"closed"', text, re.MULTILINE)


def old_python_main(argv, stdin, environ, stderr=None):
    """The hook on an interpreter older than 3.11. Returns the exit status.

    R1 cannot be checked, so a push of a registered branch is refused with
    the remedy (the session's branch, which it opted into the queue). A
    push of the landing branch goes through with a one-line warning that
    the checks were skipped, and a push of any other branch is never
    refused or warned about. Registration is read from the store's clone
    as last fetched, without fetching.
    """
    stderr = stderr or sys.stderr
    text = "" if stdin is None or stdin.isatty() else stdin.read()
    remote, url, refs = read_push(argv, text, environ)
    checkout = os.getcwd()
    store = find_store(checkout, environ)
    repo = repo_name(url, environ)
    version = ".".join(str(part) for part in interpreter_version(environ))
    status = 0
    for _, local_id, remote_ref, _ in refs:
        name = _branch(remote_ref)
        if name is None or is_zero(local_id):
            continue
        if store is not None and _registered_locally(store, name, repo, environ):
            stderr.write("landing-queue: {} is a registered branch, and checking its push "
                         "needs Python 3.11 or later (this is {}): run from the dev shell\n"
                         .format(name, version))
            status = 1
            continue
        landing = plugin_landing_branch(checkout, local_id)
        if landing is not None and name == landing:
            stderr.write("landing-queue: the landing queue's checks were skipped: they need "
                         "Python 3.11 or later (this is {})\n".format(version))
    return status
