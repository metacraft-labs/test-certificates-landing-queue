"""The install check (D1): the installed program is exactly a recorded
commit of its remote.

With the gate-user switch on, candidate code runs as the queue's own user
while the switch is off, so it could have changed the program the next
start loads, or the queue's checkouts it would be judged against. So, at
each start, root (the unit's ``ExecStartPre=+``) checks the install
against a **fresh clone** of the remote, never against a queue checkout,
where replace refs, planted loose objects or alternates could make git
show a candidate's bytes:

* **The record**, beside the install, is root's (root:root 0644, a clean
  parent chain, read no-follow and inode-checked) and hashes to
  ``--install-record-sha256``. Exactly these lines, LF-ended, each once, no
  comments: ``commit=`` (40 lower-case hex digits), ``remote=`` (an https
  url with no user information, query or fragment), ``ref=``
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

from landing_queue.pinnedconfig import _CREDENTIAL_SHAPE
from landing_queue.trusted import TrustedFileError, read_pinned_file, read_trusted_file

_KEYS = ("commit", "remote", "ref")
_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/-]+")
#: The longest the clone and the listing may take, in seconds.
TIMEOUT = 600


class InstallCheckError(Exception):
    """The install is not the recorded commit, or cannot be checked."""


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
                   allow_file_remote: bool = False) -> None:
    """Refuse unless ``install`` is exactly the recorded commit; see the
    module notes. ``owners`` and ``group`` are root's in a deployment;
    ``allow_file_remote`` is for tests only.

    Raises:
        InstallCheckError: naming what does not match, or what cannot be
            checked.
    """
    if not git.is_absolute():
        raise InstallCheckError("git must be named by an absolute path")
    try:
        record = parse_record(read_pinned_file(record_path, record_sha256, owners=owners,
                                               group=group, mode=0o644), allow_file_remote)
        credential = None
        if record.credential is not None:
            credential = read_trusted_file(Path(record.credential), owners=owners,
                                           group=group, mode=0o600).strip()
    except TrustedFileError as error:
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

        listed = run("ls-remote", "--end-of-options", record.remote, record.ref).split()
        found = listed[0] if len(listed) >= 2 and listed[1] == record.ref else None
        if found != record.commit:
            raise InstallCheckError(f"ls-remote gives {found or 'nothing'} for {record.ref}, "
                                    f"not the recorded {record.commit}")
        clone = scratch / "clone.git"
        run("init", "--quiet", "--bare", str(clone))
        run("fetch", "--quiet", "--no-tags", "--end-of-options", record.remote,
            f"{record.ref}:refs/install", cwd=clone)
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
    have = install_listing(install)
    differences = sorted(path for path in set(tree) | set(have) if tree.get(path) != have.get(path))
    if differences:
        shown = ", ".join(differences[:10]) + (" and more" if len(differences) > 10 else "")
        raise InstallCheckError(f"the install differs from {record.commit[:12]} at: {shown}")


__all__ = ["InstallCheckError", "Record", "install_listing", "parse_record", "verify_install"]
