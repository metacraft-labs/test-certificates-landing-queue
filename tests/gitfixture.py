"""Real git repositories for the tests.

Every test here drives the real ``git`` binary against repositories created
in a temporary directory: a bare repository standing in for the remote, and
ordinary clones of it. Nothing about git is mocked, because the code under
test is a thin layer over git's own behaviour (refs, object presence,
checkouts) and a fake would only test the fake.

The environment is pinned so that the developer's own git configuration
(signing, hooks, default branch, aliases) cannot change a result.
"""

from __future__ import annotations

import atexit
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from landing_queue.gitcmd import git_env

# The tests' own global git configuration. Automatic gc and maintenance
# are off: git runs them detached after a commit or a fetch, and one still
# writing objects when a test removes its directory makes the cleanup fail
# (rmtree: "Directory not empty").
_GLOBAL_CONFIG = Path(tempfile.mkdtemp(prefix="landing-queue-gitconfig-")) / "gitconfig"
_GLOBAL_CONFIG.write_text("[gc]\n\tauto = 0\n\tautoDetach = false\n"
                          "[maintenance]\n\tauto = false\n")
atexit.register(shutil.rmtree, _GLOBAL_CONFIG.parent, True)

# Applied to every git process the tests start, and to the code under test,
# which inherits the process environment.
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": str(_GLOBAL_CONFIG),
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_TERMINAL_PROMPT": "0",
}


#: The gate user the tests judge writability for: a uid that owns none of
#: the scratch repositories, in no group, so it stands for a gate user
#: separate from the test user (who owns, and can write, all of them).
TEST_GATE_IDENTITY = (65534, ())


def pin_git_environment() -> None:
    """Make every git process in this test run ignore the user's config,
    and run no automatic gc."""
    os.environ.update(GIT_ENV)


def git(cwd: Path, *args: str) -> str:
    """Run git in ``cwd`` and return its stripped standard output."""
    if cwd is None:
        # subprocess would run git in the test process's own directory,
        # which is the project's real checkout: never touch that.
        raise ValueError("git() needs a directory to run in")
    # The same environment the code under test uses, so a test run from
    # inside a git hook (which sets GIT_DIR) still acts on ``cwd``.
    done = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        # No stdin: a git command that reads it (mktree, say) must see an
        # empty input, never wait on a terminal the test run happens to have.
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=git_env(),
    )
    return done.stdout.strip()


class Scratch:
    """A temporary directory holding a bare origin and its clones."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="landing-queue-test-")
        self.root = Path(self._tmp.name)

    def close(self) -> None:
        self._tmp.cleanup()

    def origin(self, name: str) -> Path:
        """Create a bare repository with one commit on ``main``."""
        bare = self.root / "origins" / f"{name}.git"
        bare.mkdir(parents=True)
        git(bare, "init", "--quiet", "--bare", "--initial-branch=main")
        seed = self.root / "seeds" / name
        seed.mkdir(parents=True)
        git(seed, "init", "--quiet", "--initial-branch=main")
        (seed / "README").write_text(f"{name}\n")
        git(seed, "add", "README")
        git(seed, "commit", "--quiet", "-m", "first")
        git(seed, "remote", "add", "origin", bare.resolve().as_uri())
        git(seed, "push", "--quiet", "origin", "main")
        return bare

    def seed(self, name: str) -> Path:
        """The working clone used to add commits to origin ``name``."""
        return self.root / "seeds" / name

    def commit_on_origin(self, name: str, filename: str, text: str) -> str:
        """Add a commit to origin ``name``'s ``main`` and return its id."""
        seed = self.seed(name)
        (seed / filename).write_text(text)
        git(seed, "add", filename)
        git(seed, "commit", "--quiet", "-m", f"change {filename}")
        git(seed, "push", "--quiet", "origin", "main")
        return git(seed, "rev-parse", "HEAD")

    def clone(self, name: str, dest: Path) -> Path:
        dest.parent.mkdir(parents=True, exist_ok=True)
        # A file:// URL, as the queue's local-configuration allow-list
        # requires of a remote (a deployment's is https://).
        url = (self.root / "origins" / f"{name}.git").resolve().as_uri()
        git(self.root, "clone", "--quiet", url, str(dest))
        return dest
