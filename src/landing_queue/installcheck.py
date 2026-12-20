"""The install check (D1): the installed program is exactly a recorded
commit of its remote.

With the gate-user switch on, candidate code runs as the queue's own user
while the switch is off, so it could have changed the program the next
start loads, or the queue's checkouts it would be judged against. So, at
each start, root checks the install against a **fresh clone** of the
remote, never against a queue checkout. It does so in a oneshot unit of
its own that the queue's unit requires: no environment reaches it, where
as the queue unit's ``ExecStartPre=+`` it would get the queue's instance
file, whose variables (``LD_PRELOAD``) could run code as root. It also
checks that the queue's instance files are root's before systemd loads
them into the queue. The checkout is never trusted,
where replace refs, planted loose objects or alternates could make git
show a candidate's bytes:

* **The record**, beside the install, is root's (root:root 0644, a clean
  parent chain, read no-follow and inode-checked) and hashes to
  ``--install-record-sha256``. Exactly these lines, LF-ended, each once, no
  comments: ``commit=`` (40 lower-case hex digits), ``remote=`` (the
  canonical https url, ``https://<host>/<owner>/<repo>``: no user
  information, port, query, fragment or ``.git``), ``ref=``
  (``refs/heads/<name>`` or ``refs/tags/<name>``, no pattern), and only for
  a private remote ``credential=`` (an absolute path). No value may be
  shaped like a credential.
* **The credential**, when there is one, is a read-only token for that one
  repository, in a root:root 0600 file read the same way. It reaches git
  only through the environment (an ``http.extraHeader`` given by
  ``GIT_CONFIG_COUNT``/``KEY``/``VALUE``), never on a command line, in a
  log, or in a message. Without one the remote must be public.
* **The clone** is made in a fresh directory under a root-owned work root,
  by an absolute git, with nothing of anyone's configuration: an empty
  ``HOME`` and ``GNUPGHOME``, the system configuration off, an empty
  global one, and ``GIT_NO_REPLACE_OBJECTS=1``.
* **The comparison**: ``ls-remote`` must give exactly the recorded commit
  for the ref, and the install must hold exactly that commit's tree:
  every path with its mode and its content (a link's target), and nothing
  more, an empty directory or a stray build file included. The install's
  own ``.git`` is not part of it.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import hmac
import sys

# This module is one self-contained file of the standard library alone:
# root runs a store copy of it with python -I -S (no user site, no
# working directory, no PYTHON* variable, no site module and so no
# sitecustomize), so the check never loads code from the tree it checks. It
# therefore carries its own copies of the trusted read (landing_queue.trusted)
# and the credential shapes (landing_queue.pinnedconfig).

#: Values the record never holds (as landing_queue.pinnedconfig).
_CREDENTIAL_SHAPE = re.compile(
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]|github_pat_|x-access-token"
    r"|[A-Za-z][A-Za-z0-9+.-]*://[^/\s@]+@|authorization\s*:|\bbearer\s",
    re.IGNORECASE)
_MAX_BYTES = 64 * 1024

_KEYS = ("commit", "remote", "ref")
_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/-]+")
#: The longest one git command may take, in seconds: well inside the
#: unit's start timeout.
TIMEOUT = 90


class InstallCheckError(Exception):
    """The install is not the recorded commit, or cannot be checked."""


def _chain_problems(path: Path, owners: tuple[int, ...]) -> list[str]:
    """As landing_queue.trusted.parent_chain_problems: every directory above
    ``path`` is a real directory of a trusted owner that its group and
    others cannot write, unless it is sticky and the entry below it is a
    trusted owner's."""
    problems = []
    child = Path(os.path.abspath(path))
    for directory in child.parents:
        try:
            info = os.lstat(directory)
        except OSError as error:
            problems.append(f"cannot read {directory}: {error}")
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            problems.append(f"{directory} is not a real directory")
        elif info.st_uid not in owners:
            problems.append(f"{directory} is owned by uid {info.st_uid}, not a trusted owner")
        elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            sticky_safe = False
            if info.st_mode & stat.S_ISVTX:
                try:
                    sticky_safe = os.lstat(child).st_uid in owners
                except OSError:
                    sticky_safe = False
            if not sticky_safe:
                problems.append(f"{directory} is writable by its group or others")
        child = directory
    return problems


def _read_root_file(path: Path, sha256: str | None, *, owners: tuple[int, ...], group: int,
                    mode: int) -> bytes:
    """As landing_queue.trusted.read_pinned_file: a clean parent chain, a
    no-follow non-blocking open, a regular file of a trusted owner, the
    group and exactly the mode, the same inode afterwards, and (when given)
    the bytes hashing to ``sha256``.

    Raises:
        InstallCheckError: any check fails.
    """
    problems = _chain_problems(path, owners)
    if problems:
        raise InstallCheckError(f"{path}: " + "; ".join(problems))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise InstallCheckError(f"cannot open {path} without following a link: {error}") from error
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise InstallCheckError(f"{path} is not a regular file")
        if before.st_uid not in owners:
            raise InstallCheckError(f"{path} is owned by uid {before.st_uid}, not a trusted owner")
        if before.st_gid != group:
            raise InstallCheckError(f"{path} has group {before.st_gid}, not {group}")
        if stat.S_IMODE(before.st_mode) != mode:
            raise InstallCheckError(f"{path} has mode {stat.S_IMODE(before.st_mode):04o}, "
                                    f"not {mode:04o}")
        data = os.read(fd, _MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            raise InstallCheckError(f"{path} is larger than {_MAX_BYTES} bytes")
        after = os.fstat(fd)
        named = os.lstat(path)
    finally:
        os.close(fd)
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) \
            or (named.st_ino, named.st_dev) != (before.st_ino, before.st_dev):
        raise InstallCheckError(f"{path} changed while it was read")
    if sha256 is not None and not hmac.compare_digest(hashlib.sha256(data).hexdigest(),
                                                      sha256.lower()):
        raise InstallCheckError(f"{path} does not hash to its recorded sha256")
    return data


@dataclass(frozen=True)
class Record:
    commit: str
    remote: str
    ref: str
    credential: str | None


def parse_record(data: bytes, allow_file_remote: bool = False) -> Record:
    """The record, in its strict form.

    Raises:
        InstallCheckError: anything else; never echoing a value that looks
            like a credential.
    """
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise InstallCheckError("the install record is not ASCII") from error
    if "\r" in text or not text.endswith("\n"):
        raise InstallCheckError("the install record must be LF-ended lines")
    values: dict[str, str] = {}
    for line in text[:-1].split("\n"):
        key, equals, value = line.partition("=")
        if not equals or key not in (*_KEYS, "credential"):
            raise InstallCheckError("the install record holds a line that is not "
                                    "commit=, remote=, ref= or credential=")
        if key in values:
            raise InstallCheckError(f"the install record gives {key}= twice")
        if key != "credential" and _CREDENTIAL_SHAPE.search(value):
            raise InstallCheckError(f"the install record's {key}= looks like a credential")
        values[key] = value
    missing = [key for key in _KEYS if key not in values]
    if missing:
        raise InstallCheckError(f"the install record lacks {', '.join(missing)}=")
    if re.fullmatch(r"[0-9a-f]{40}", values["commit"]) is None:
        raise InstallCheckError("commit= must be 40 lower-case hex digits")
    parts = urlsplit(values["remote"])
    scheme_ok = parts.scheme == "https" or (allow_file_remote and parts.scheme == "file")
    if (not scheme_ok or parts.username is not None or "@" in parts.netloc
            or parts.query or parts.fragment or "?" in values["remote"]
            or "#" in values["remote"] or re.search(r"\s", values["remote"])
            or values["remote"].endswith("/") or (parts.scheme == "https" and not parts.netloc)):
        raise InstallCheckError("remote= must be an https url with no user information, "
                                "query or fragment")
    if parts.scheme == "https" and (parts.netloc != parts.netloc.lower() or parts.port is not None
                                    or values["remote"].endswith(".git")):
        # The canonical repository url: host in
        # lower case, no port, no .git suffix, no trailing slash.
        raise InstallCheckError("remote= must be the canonical repository url, "
                                "https://<host>/<owner>/<repo>")
    ref = values["ref"]
    if _REF.fullmatch(ref) is None or ".." in ref or "//" in ref or ref.endswith((".", "/")):
        raise InstallCheckError("ref= must be refs/heads/<name> or refs/tags/<name>")
    credential = values.get("credential")
    if credential is not None and not credential.startswith("/"):
        raise InstallCheckError("credential= must be an absolute path")
    return Record(values["commit"], values["remote"], ref, credential)


def _blob_id(data: bytes) -> str:
    """git's object id of a blob with ``data`` (sha1 object format)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def install_listing(install: Path) -> dict[str, tuple[str, str]]:
    """``path -> (mode, blob id)`` of everything in ``install`` but its own
    top-level ``.git``, as ``git ls-tree -r`` gives a tree; an empty
    directory, or anything that is neither a file nor a link, is listed as
    itself so that it never matches.

    Raises:
        InstallCheckError: it cannot be read.
    """
    listing: dict[str, tuple[str, str]] = {}
    root = Path(install)

    def walk(directory: Path, prefix: str) -> None:
        try:
            names = sorted(os.listdir(directory))
        except OSError as error:
            raise InstallCheckError(f"cannot list {directory}: {error}") from error
        if not names and prefix:
            listing[prefix.rstrip("/")] = ("dir", "empty")
        for name in names:
            if not prefix and name == ".git":
                continue
            path = directory / name
            relative = prefix + name
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                listing[relative] = ("120000", _blob_id(os.readlink(path).encode()))
            elif stat.S_ISDIR(info.st_mode):
                walk(path, relative + "/")
            elif stat.S_ISREG(info.st_mode):
                mode = "100755" if info.st_mode & stat.S_IXUSR else "100644"
                listing[relative] = (mode, _blob_id(path.read_bytes()))
            else:
                listing[relative] = ("special", "special")

    walk(root, "")
    return listing


def _require_root_owned(path: Path, what: str, owners: tuple[int, ...], *,
                        directory: bool) -> None:
    """Refuse ``path`` unless a trusted owner alone can change it: a real
    directory or regular file, a trusted owner's, with no group or other
    write, below a clean parent chain.

    Raises:
        InstallCheckError: naming ``what``.
    """
    problems = _chain_problems(path, owners)
    try:
        info = os.lstat(path)
    except OSError as error:
        raise InstallCheckError(f"{what} {path} cannot be read: {error}") from error
    kind_ok = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not kind_ok:
        problems.append(f"{path} is not a real {'directory' if directory else 'file'}")
    elif info.st_uid not in owners:
        problems.append(f"{path} is owned by uid {info.st_uid}")
    elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        problems.append(f"{path} is writable by its group or others")
    if problems:
        raise InstallCheckError(f"{what} can be changed by others: " + "; ".join(problems))


def ownership_problems(install: Path, owners: tuple[int, ...], group: int) -> list[str]:
    """What others could change in ``install`` (all but its top-level
    ``.git``): every entry, the top included, must be a trusted owner's, in
    ``group``, with no group or other write (a link's own mode aside), and
    every file must have exactly one link (a hard link elsewhere could be
    written through)."""
    problems: list[str] = []

    def judge(path: Path, info: os.stat_result) -> None:
        relative = os.path.relpath(path, install)
        if info.st_uid not in owners:
            problems.append(f"{relative} is owned by uid {info.st_uid}")
        if info.st_gid != group:
            problems.append(f"{relative} has group {info.st_gid}")
        if not stat.S_ISLNK(info.st_mode) and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            problems.append(f"{relative} is writable by its group or others")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            problems.append(f"{relative} has {info.st_nlink} links")

    def walk(directory: Path, top: bool) -> None:
        try:
            names = sorted(os.listdir(directory))
        except OSError as error:
            problems.append(f"cannot list {directory}: {error}")
            return
        for name in names:
            if top and name == ".git":
                continue
            path = directory / name
            info = os.lstat(path)
            judge(path, info)
            if stat.S_ISDIR(info.st_mode):
                walk(path, False)

    judge(Path(install), os.lstat(install))
    walk(Path(install), True)
    return problems


def _git_env(home: Path, global_config: Path, credential: bytes | None) -> dict[str, str]:
    env = {"HOME": str(home), "GNUPGHOME": str(home), "PATH": "/nonexistent",
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": str(global_config), "GIT_TERMINAL_PROMPT": "0",
           "GIT_ASKPASS": "/bin/false", "LC_ALL": "C"}
    if credential is not None:
        # Through the environment only: never on a command line or in a log.
        basic = base64.b64encode(b"x-access-token:" + credential).decode()
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader",
                    "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"})
    return env


def verify_install(install: Path, record_path: Path, record_sha256: str, work_root: Path,
                   git: Path, *, owners: tuple[int, ...] = (0,), group: int = 0,
                   allow_file_remote: bool = False,
                   instance_files: tuple[Path, ...] = ()) -> None:
    """Refuse unless ``install`` is exactly the recorded commit; see the
    module notes. ``owners`` and ``group`` are root's in a deployment;
    ``allow_file_remote`` is for tests only.

    Raises:
        InstallCheckError: naming what does not match, or what cannot be
            checked.
    """
    if not git.is_absolute():
        raise InstallCheckError("git must be named by an absolute path")
    # Root writes under the work root and runs this git: neither may be
    # anyone else's to change. Nor may the install, its parent directories
    # included: a directory above it that someone else can write would let
    # them swap the tree between this check and the queue's import, and an
    # install that is a link (never followed) could be re-pointed.
    # Named exactly as it is: an absolute, normalized path with no link on
    # the way. abspath would resolve "link/.." in text while the kernel
    # (and so the queue's import) follows the link.
    if not os.path.isabs(install) or os.path.normpath(install) != str(install) \
            or os.path.realpath(install) != str(install):
        raise InstallCheckError(f"the install {install} must be named by its real, absolute, "
                                "normalized path")
    _require_root_owned(Path(install), "the install", owners, directory=True)
    _require_root_owned(Path(work_root), "the work root", owners, directory=True)
    # The queue's instance files: systemd loads them into the queue's
    # process before the queue can check them, so root checks them first.
    for instance in instance_files:
        if not os.path.isabs(instance):
            raise InstallCheckError(f"the instance file {instance} must be an absolute path")
        _require_root_owned(Path(instance), "the instance file", owners, directory=False)
    _require_root_owned(Path(os.path.realpath(git)), "git", owners, directory=False)
    try:
        record = parse_record(_read_root_file(record_path, record_sha256, owners=owners,
                                              group=group, mode=0o644), allow_file_remote)
        credential = None
        if record.credential is not None:
            credential = _read_root_file(Path(record.credential), None, owners=owners,
                                         group=group, mode=0o600).strip()
    except InstallCheckError as error:
        raise InstallCheckError(f"the install record or its credential: {error}") from error
    scratch = Path(tempfile.mkdtemp(prefix="landing-queue-install-", dir=work_root))
    try:
        home = scratch / "home"
        home.mkdir()
        empty = scratch / "empty-gitconfig"
        empty.write_text("")
        env = _git_env(home, empty, credential)

        def run(*args: str, cwd: Path = scratch) -> str:
            done = subprocess.run([str(git), *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=TIMEOUT)
            if done.returncode != 0:
                # stderr only: it never holds the credential, which is in the
                # environment, not in an argument or a url.
                raise InstallCheckError(f"git {args[0]} failed: "
                                        f"{done.stderr.decode('utf-8', 'replace').strip()}")
            return done.stdout.decode("utf-8", "replace")

        tag = record.ref.startswith("refs/tags/")
        refs: dict[str, str] = {}
        for line in run("ls-remote", "--end-of-options", record.remote, record.ref,
                        f"{record.ref}^{{}}").splitlines():
            object_id, _, name = line.partition("\t")
            refs[name] = object_id
        if tag:
            # An annotated tag names a tag object; its commit is the peeled
            # entry.
            found = refs.get(f"{record.ref}^{{}}", refs.get(record.ref))
            if found != record.commit:
                raise InstallCheckError(f"ls-remote gives {found or 'nothing'} for "
                                        f"{record.ref}, not the recorded {record.commit}")
        elif record.ref not in refs:
            raise InstallCheckError(f"ls-remote gives nothing for {record.ref}")
        clone = scratch / "clone.git"
        run("init", "--quiet", "--bare", str(clone))
        run("fetch", "--quiet", "--no-tags", "--end-of-options", record.remote,
            f"{record.ref}:refs/install", cwd=clone)
        if not tag:
            # A branch moves on after each landing: the recorded commit must
            # be in it, not be its tip.
            contained = subprocess.run(
                [str(git), "merge-base", "--is-ancestor", record.commit, "refs/install"],
                cwd=clone, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=TIMEOUT)
            if contained.returncode != 0:
                raise InstallCheckError(f"{record.commit} is not in {record.ref}")
        tree: dict[str, tuple[str, str]] = {}
        for line in run("ls-tree", "-r", "-z", "--full-tree", record.commit,
                        cwd=clone).split("\0"):
            if not line:
                continue
            meta, _, path = line.partition("\t")
            mode, kind, object_id = meta.split()
            if kind != "blob":
                raise InstallCheckError(f"{path} is a {kind}, which the install cannot hold")
            tree[path] = (mode, object_id)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    owned = ownership_problems(install, owners, group)
    if owned:
        shown = "; ".join(owned[:10]) + (" and more" if len(owned) > 10 else "")
        raise InstallCheckError(f"the install can be changed by others: {shown}")
    have = install_listing(install)
    differences = sorted(path for path in set(tree) | set(have) if tree.get(path) != have.get(path))
    if differences:
        shown = ", ".join(differences[:10]) + (" and more" if len(differences) > 10 else "")
        raise InstallCheckError(f"the install differs from {record.commit[:12]} at: {shown}")


def main(argv: list[str] | None = None) -> int:
    """``installcheck.py verify-install --install DIR --record FILE
    --install-record-sha256 HEX --work-root DIR --git PATH [--instance-file FILE]...``:
    what root runs as the install-check unit's one command (``python -I -S``
    on a store copy of this file, in a unit no environment reaches). Exit 0
    when the install is the recorded commit, 1 with the reason otherwise;
    never a traceback."""
    import argparse

    parser = argparse.ArgumentParser(prog="installcheck.py")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify-install")
    for name in ("--install", "--record", "--work-root", "--git"):
        verify.add_argument(name, type=Path, required=True)
    verify.add_argument("--install-record-sha256", required=True)
    verify.add_argument("--instance-file", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    try:
        verify_install(args.install, args.record, args.install_record_sha256, args.work_root,
                       args.git, instance_files=tuple(args.instance_file))
    except (InstallCheckError, OSError, subprocess.SubprocessError) as error:
        print(f"landing-queue verify-install: {error}", file=sys.stderr)
        return 1
    print("landing-queue verify-install: the install is the recorded commit")
    return 0


__all__ = ["InstallCheckError", "Record", "install_listing", "main", "ownership_problems",
           "parse_record", "verify_install"]


if __name__ == "__main__":
    sys.exit(main())
