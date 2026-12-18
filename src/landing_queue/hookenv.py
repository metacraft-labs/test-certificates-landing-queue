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

**The record store** is the clone named by ``LANDING_STORE``, or else the
plug-in's ``store.search``, a relative path looked for in the checkout and
each directory above it. That plug-in is the landing branch's, as last
fetched, never a pushed commit's (:func:`trusted_store_search`). With
neither, there is no store. Its branch is
``LANDING_STORE_BRANCH``, or else the branch the clone's checkout tracks,
or else the clone's default (``origin/HEAD``).

**The repository's name** in the store is ``LANDING_REPO``, or else the
last component of the remote's url, without ``.git``. Only a push to the
project's own remote is judged (:func:`project_remote`).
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
    test variable's (``3.10``) when that is older. It can only lower the
    version, so it can never send an old interpreter down the new path."""
    running = tuple(sys.version_info[:2])
    forced = environ.get(TEST_VERSION_VARIABLE, "")
    if re.fullmatch(r"\d+\.\d+", forced):
        major, minor = forced.split(".")
        return min(running, (int(major), int(minor)))
    return running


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


def find_store(checkout, environ, search=None):
    """The record store's clone, or ``None`` when there is none.

    ``search`` is the plug-in's ``store.search``; without it only
    ``LANDING_STORE`` names a store."""
    named = environ.get("LANDING_STORE", "")
    if named:
        named = os.path.expanduser(named)
        # A clone (.git a directory), a linked worktree (.git a file), or
        # a bare clone.
        return named if os.path.exists(os.path.join(named, ".git")) or \
            os.path.isfile(os.path.join(named, "HEAD")) else None
    if not search:
        return None
    here = os.path.realpath(checkout)
    while True:
        candidate = os.path.join(here, *search.split("/"))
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
    # The branch the clone's checkout tracks: a deliberate choice (a clone
    # made with -b), which may differ from the store's default branch.
    status, upstream = run_git(store, "rev-parse", "--symbolic-full-name", "@{upstream}")
    if status == 0 and upstream.startswith("refs/remotes/origin/"):
        return upstream[len("refs/remotes/origin/"):]
    status, ref = run_git(store, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    if status == 0 and ref.startswith("refs/remotes/origin/"):
        return ref[len("refs/remotes/origin/"):]
    return None


def repo_name(url, environ):
    """The repository's name in the store."""
    named = environ.get("LANDING_REPO", "")
    if named:
        return named
    last = re.split(r"[/:\\]", url.rstrip("/"))[-1]
    return last[:-4] if last.endswith(".git") else last


def project_remote(checkout, remote, url, environ):
    """The project remote's name when a push to ``remote`` (a name or a
    url) at ``url`` goes to it, else ``None``.

    The project's remote is ``LANDING_REMOTE``, ``origin`` by default,
    matched by name or by any of its fetch and push urls. The registry
    describes the branches there, so a push to a fork is not judged.
    """
    name = environ.get("LANDING_REMOTE", "") or "origin"
    if remote == name:
        return name
    urls = set()
    for extra in ([], ["--push"]):
        status, out = run_git(checkout, *(["remote", "get-url", "--all"] + extra + ["--", name]))
        if status == 0:
            urls.update(line for line in out.splitlines() if line)
    return name if url in urls or remote in urls else None


def plugin_landing_branch(checkout, commit):
    """The plug-in's ``landing_branch`` at ``commit``, read without a TOML
    parser (old interpreters have none), or ``None``."""
    return _plugin_value(checkout, commit, "landing_branch")


def _plugin_value(checkout, revision, key, table=None):
    """A string key of the plug-in at ``revision``, read without a TOML
    parser, or ``None``. ``table`` names the table it is in; without one,
    the key is a top-level one, before any table."""
    status, text = run_git(checkout, "show", "{}:{}".format(revision, PLUGIN_FILE))
    if status != 0:
        return None
    if table is None:
        text = re.split(r"^\s*\[", text, maxsplit=1, flags=re.MULTILINE)[0]
    else:
        parts = re.split(r"^\s*\[\s*{}\s*\]\s*(?:#.*)?$".format(re.escape(table)), text,
                         maxsplit=1, flags=re.MULTILINE)
        if len(parts) < 2:
            return None
        text = re.split(r"^\s*\[", parts[1], maxsplit=1, flags=re.MULTILINE)[0]
    match = re.search(r"""^\s*{}\s*=\s*(?:"([^"\\]+)"|'([^']+)')\s*(#.*)?$""".format(re.escape(key)),
                      text, re.MULTILINE)
    return (match.group(1) or match.group(2)) if match else None


def trusted_store_search(checkout, remote, refs):
    """The plug-in's ``store.search`` as the landing branch has it, as last
    fetched from ``remote``, or ``None``.

    The same trust as the full hook's: a branch name, taken from the
    remote's default branch, the pushed branches, and each pushed commit's
    plug-in, counts only when ``refs/remotes/<remote>/<name>`` exists and
    its plug-in names that same branch; the value is read from that ref,
    never from a pushed commit, so a candidate cannot point the hook at a
    store of its choosing."""
    names = []
    default = _plugin_value(checkout, "refs/remotes/{}/HEAD".format(remote), "landing_branch")
    if default:
        names.append(default)
    for _, local_id, remote_ref, _ in refs:
        name = _branch(remote_ref)
        if name:
            names.append(name)
        if not is_zero(local_id):
            own = _plugin_value(checkout, local_id, "landing_branch")
            if own:
                names.append(own)
    seen = set()
    for name in names:
        if name in seen:
            continue
        seen.add(name)
        tip = "refs/remotes/{}/{}".format(remote, name)
        if _plugin_value(checkout, tip, "landing_branch") == name:
            search = _plugin_value(checkout, tip, "search", table="store")
            return search if search and _search_path_ok(search) else None
    return None


def _search_path_ok(value):
    """The plug-in loader's rule for ``store.search`` (its
    ``is_search_path``), restated for interpreters that cannot import it."""
    return all(re.fullmatch(r"[A-Za-z0-9._-]+", part) and part not in (".", "..")
               for part in value.split("/"))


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
    # Standard input holds the refs only in git's own protocol; prek gives
    # no arguments and leaves it alone, and reading it could block.
    text = stdin.read() if len(argv) >= 2 and stdin is not None else ""
    remote, url, refs = read_push(argv, text, environ)
    checkout = os.getcwd()
    remote_name = project_remote(checkout, remote or url, url or remote, environ)
    if remote_name is None:
        return 0
    store = find_store(checkout, environ, trusted_store_search(checkout, remote_name, refs))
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
