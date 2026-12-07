"""The queue's configuration in the record store: ``landing/<repo>/queue.toml``.

One file per repository, shared by the queue and every session's hook:

``mode``
    ``direct`` (the default, and the reading when the file is absent) or
    ``queue``. It only changes what the pre-push hook tells someone who
    pushes the landing branch directly: in ``queue`` mode the hook names
    the queue and suggests registering the branch instead. Nothing is
    refused for it; a direct push always goes through.

Keys this version does not know (the App's ids, written by its setup) are
kept as they are when ``mode`` is written. Each write is a compare-and-swap
on the store, as every store write is.
"""

from __future__ import annotations

import tomllib

from landing_queue.refnames import is_repo_name
from landing_queue.store import RecordStore
from landing_queue.tomltext import toml_key, toml_string, toml_value

#: The modes, the first being the default.
MODES = ("direct", "queue")


class QueueConfigError(Exception):
    """The configuration file is invalid, or a value is not acceptable."""


def config_path(repo: str) -> str:
    """The file's path in the store."""
    if not is_repo_name(repo):
        raise QueueConfigError(f"{repo!r} is not a repository name")
    return f"landing/{repo}/queue.toml"


def _parse(data: bytes | None, path: str) -> dict:
    if data is None:
        return {}
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise QueueConfigError(f"{path}: not valid TOML: {error}") from error
    mode = parsed.get("mode", MODES[0])
    if mode not in MODES:
        raise QueueConfigError(f"{path}: mode must be one of {', '.join(MODES)}, not {mode!r}")
    return parsed


def parse_mode(data: bytes | None, path: str) -> str:
    """The mode in a configuration file's content (``None``: no file).

    Raises:
        QueueConfigError: the file is invalid.
    """
    return _parse(data, path).get("mode", MODES[0])


def read_mode(store: RecordStore, repo: str) -> str:
    """The repository's mode, fetched now; ``direct`` when it has no file.

    Raises:
        QueueConfigError: the file is invalid.
        store.StoreError: the store cannot be read.
    """
    path = config_path(repo)
    return parse_mode(store.read(path), path)


def set_mode(store: RecordStore, repo: str, mode: str) -> None:
    """Write the repository's mode, keeping the file's other keys.

    Raises:
        QueueConfigError: ``mode`` is not one of :data:`MODES`, or the file
            is invalid.
        store.StoreError: the store cannot be written.
    """
    if mode not in MODES:
        raise QueueConfigError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    path = config_path(repo)

    def edit(old: bytes | None) -> bytes:
        values = _parse(old, path)
        values["mode"] = mode
        lines = [f"mode = {toml_string(mode)}"]
        lines += [f"{toml_key(key)} = {toml_value(value)}" for key, value in values.items()
                  if key != "mode"]
        return ("\n".join(lines) + "\n").encode("utf-8")

    store.update(path, edit, f"landing: {repo} mode {mode}")


__all__ = ["MODES", "QueueConfigError", "config_path", "parse_mode", "read_mode", "set_mode"]
