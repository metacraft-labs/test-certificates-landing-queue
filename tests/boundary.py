"""The two cross-repository checks of the licence and reuse boundary (T9).

This project is a clean-room implementation: it must carry no code from
agent-harbor's landing queue, which is AGPL, and reprobuild must carry no copy
of this project, which it uses only through its plug-in file. Neither
project's source can live here, so both checks take checkouts as arguments::

    python3 tests/boundary.py --reprobuild <checkout> --agent-harbor <checkout>

It prints the commits it compared and every finding. It exits 0 when there is
none, 1 when there is one, and 2 when it could not check (a checkout that is
not a git repository, or an agent-harbor file missing), never 0 for a check it
did not make.

A *passage* is :data:`PASSAGE_LINES` consecutive lines that are still alike
once whitespace, comments and blank lines are dropped. Only lines of at least
:data:`MIN_LINE` characters count, so ``return None`` and ``else:`` never make
code look copied. agent-harbor's files are compared passage by passage.
reprobuild's tracked tree is searched with ``git grep`` for this project's
distinctive lines (:data:`DISTINCTIVE_LINE` characters or more, imports
left out), and a file of it that holds :data:`PASSAGE_LINES` of one
shipped file's lines counts as a copy of that file.

The other projects are read at their ``HEAD`` commit, whatever their working
trees hold, and must be given as the top of their checkouts. This
project's shipped files are the ones git lists, read from the working tree;
the report says when that tree has uncommitted changes.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

#: Consecutive alike lines that make a passage.
PASSAGE_LINES = 6
#: The shortest line that counts, after normalisation.
MIN_LINE = 20
#: The shortest line searched for in reprobuild's tree. Import lines are
#: never searched: any Python file may share them.
DISTINCTIVE_LINE = 30

#: agent-harbor's queue, its hook and its unit (T9).
AGENT_HARBOR_FILES = ("scripts/land_queue.py", "scripts/hooks/clippy-push-gate.py",
                      "scripts/land-queue@.service")

#: Tracked files that are not shipped source.
NOT_SHIPPED = frozenset({".gitignore", "LICENSE", "NOTICE"})

GIT_TIMEOUT = 600


@dataclass(frozen=True)
class Passage:
    """A passage found in both: where it starts in ours and in theirs."""

    ours: tuple[str, int]
    theirs: tuple[str, int]
    lines: tuple[str, ...]


@dataclass(frozen=True)
class CopiedFile:
    """A file of the checkout that holds enough of one of our files."""

    ours: str
    theirs: str
    lines: int


def strip_comment(text: str) -> str:
    """``text`` without a trailing ``#`` comment: the first ``#`` outside a
    quoted string, so a comment may hold quotes and a string may hold
    ``#``."""
    quote = ""
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif quote:
            if char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#":
            return text[:index].rstrip()
    return text


def normalise(line: str) -> str | None:
    """A line as passages compare it, or ``None`` when it does not count."""
    text = strip_comment(line.strip())
    if not text:
        return None
    text = " ".join(text.split())
    return text if len(text) >= MIN_LINE else None


def _kept(text: str) -> list[tuple[int, str]]:
    kept = []
    for number, line in enumerate(text.splitlines(), 1):
        normal = normalise(line)
        if normal is not None:
            kept.append((number, normal))
    return kept


def passages(text: str) -> dict[tuple[str, ...], int]:
    """Each passage of ``text``, with the line its first line is on."""
    kept = _kept(text)
    found: dict[tuple[str, ...], int] = {}
    for start in range(len(kept) - PASSAGE_LINES + 1):
        window = tuple(normal for _, normal in kept[start:start + PASSAGE_LINES])
        found.setdefault(window, kept[start][0])
    return found


def shared_passages(ours: dict[str, str], theirs: dict[str, str]) -> list[Passage]:
    """The passages of ``theirs`` (path to text) that are also in ``ours``."""
    index: dict[tuple[str, ...], tuple[str, int]] = {}
    for path, text in sorted(ours.items()):
        for window, line in passages(text).items():
            index.setdefault(window, (path, line))
    found = []
    for path, text in sorted(theirs.items()):
        for window, line in sorted(passages(text).items(), key=lambda item: item[1]):
            if window in index:
                found.append(Passage(ours=index[window], theirs=(path, line), lines=window))
    return found


def _git(checkout: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(checkout), *args], capture_output=True,
                          timeout=GIT_TIMEOUT)


def files_in_checkout(ours: dict[str, str], checkout: Path) -> list[CopiedFile]:
    """The tracked files of ``checkout`` that hold :data:`PASSAGE_LINES` or
    more distinctive lines of one of ``ours``."""
    wanted: dict[str, set[str]] = {}
    # Each line is searched for as written (stripped of its indentation)
    # and normalised: a verbatim copy of an aligned line keeps its runs of
    # spaces, which the normalised form has lost.
    search: set[str] = set()
    for path, text in ours.items():
        for line in text.splitlines():
            normal = normalise(line)
            if normal is None or len(normal) < DISTINCTIVE_LINE or \
                    normal.startswith(("import ", "from ")):
                continue
            wanted.setdefault(normal, set()).add(path)
            search.update((normal, line.strip()))
    if not wanted:
        return []
    patterns = "\n".join(sorted(search)) + "\n"
    done = subprocess.run(["git", "-C", str(checkout), "grep", "-F", "-I", "--null",
                           "--no-color", "-H", "-f", "-", "HEAD"],
                          input=patterns.encode(), capture_output=True, timeout=GIT_TIMEOUT)
    # git grep exits 1 when nothing matches.
    if done.returncode not in (0, 1):
        raise RuntimeError(f"git grep failed in {checkout}: "
                           f"{done.stderr.decode(errors='replace').strip()}")
    held: dict[tuple[str, str], set[str]] = {}
    for record in done.stdout.decode("utf-8", "replace").splitlines():
        theirs, _, content = record.partition("\0")
        theirs = theirs[len("HEAD:"):] if theirs.startswith("HEAD:") else theirs
        normal = normalise(content)
        for path in wanted.get(normal or "", ()):
            held.setdefault((path, theirs), set()).add(normal or "")
    return [CopiedFile(ours=path, theirs=theirs, lines=len(lines))
            for (path, theirs), lines in sorted(held.items()) if len(lines) >= PASSAGE_LINES]


def shipped_files(project: Path) -> list[Path]:
    """This project's shipped files: everything git tracks but the tests,
    the licence files and ``.gitignore``."""
    done = _git(project, "ls-files", "-z")
    if done.returncode != 0:
        raise RuntimeError(f"git ls-files failed in {project}")
    names = [name for name in done.stdout.decode().split("\0") if name]
    return [project / name for name in sorted(names)
            if not name.startswith("tests/") and name not in NOT_SHIPPED]


def _head(checkout: Path) -> str | None:
    """The commit at ``checkout``'s ``HEAD``, or ``None`` unless
    ``checkout`` is the top of a git working tree with a commit: a
    subdirectory would be searched only in part."""
    top = _git(checkout, "rev-parse", "--show-toplevel")
    if top.returncode != 0 or Path(top.stdout.decode().strip()).resolve() != checkout.resolve():
        return None
    done = _git(checkout, "rev-parse", "--verify", "HEAD")
    return done.stdout.decode().strip() if done.returncode == 0 else None


def names_repository(checkout: Path, name: str) -> bool:
    """Whether one of ``checkout``'s remotes is a repository called
    ``name``: the last part of its url, without ``.git``. A checkout of the
    wrong project would otherwise pass for want of anything to find."""
    done = _git(checkout, "config", "--get-regexp", r"^remote\..*\.url$")
    for line in done.stdout.decode(errors="replace").splitlines():
        url = line.split(None, 1)[-1].strip().rstrip("/")
        last = re.split(r"[/:]", url)[-1]
        if (last[:-4] if last.endswith(".git") else last) == name:
            return True
    return False


def main(argv: Sequence[str], say: Callable[[str], None] = print,
         project: Path | None = None) -> int:
    """Run both checks; return the exit status described above."""
    parser = argparse.ArgumentParser(description="T9's cross-repository checks")
    parser.add_argument("--reprobuild", required=True, type=Path)
    parser.add_argument("--agent-harbor", required=True, type=Path)
    args = parser.parse_args(list(argv))
    project = project or Path(__file__).resolve().parent.parent

    heads = {}
    for name, checkout in (("this project", project), ("reprobuild", args.reprobuild),
                           ("agent-harbor", args.agent_harbor)):
        head = _head(checkout)
        if head is None:
            say(f"cannot check: {checkout} ({name}) is not the top of a git working tree "
                "with a commit")
            return 2
        heads[name] = head
        if name != "this project" and not names_repository(checkout, name):
            say(f"cannot check: no remote of {checkout} is a repository named {name}")
            return 2
        dirty = _git(checkout, "status", "--porcelain", "--untracked-files=no").stdout.strip()
        changed = " (read with uncommitted changes)" if name == "this project" and dirty else ""
        say(f"{name}: {checkout} at {head}{changed}")

    try:
        ours = {path.relative_to(project).as_posix(): path.read_text(errors="replace")
                for path in shipped_files(project)}
    except (RuntimeError, OSError) as error:
        say(f"cannot check: cannot read this project's shipped files: {error}")
        return 2
    if not ours:
        say("cannot check: git lists no shipped file in this project")
        return 2

    theirs = {}
    for relative in AGENT_HARBOR_FILES:
        done = _git(args.agent_harbor, "show", f"HEAD:{relative}")
        if done.returncode != 0:
            say(f"cannot check: agent-harbor has no {relative} at {heads['agent-harbor']}")
            return 2
        theirs[relative] = done.stdout.decode("utf-8", "replace")

    findings = 0
    for passage in shared_passages(ours, theirs):
        findings += 1
        say(f"copied passage: {passage.ours[0]}:{passage.ours[1]} is in agent-harbor "
            f"{passage.theirs[0]}:{passage.theirs[1]}: {passage.lines[0]}")
    try:
        copies = files_in_checkout(ours, args.reprobuild)
    except RuntimeError as error:
        say(f"cannot check: {error}")
        return 2
    for copy in copies:
        findings += 1
        say(f"copied file: reprobuild {copy.theirs} holds {copy.lines} lines of {copy.ours}")
    say(f"{findings} finding(s) over {len(ours)} shipped file(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
