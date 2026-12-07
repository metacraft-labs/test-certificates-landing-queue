"""Writing TOML 1.0 (https://toml.io/en/v1.0.0) for the record store's files.

The standard library reads TOML (:mod:`tomllib`) but does not write it.
The queue's records are small and flat, so these few functions write
what :mod:`tomllib` reads back unchanged.
"""

from __future__ import annotations

from datetime import date, datetime, time, timezone
from typing import Any


def utc_timestamp(now: datetime) -> str:
    """A moment as the records write it: ISO 8601, in UTC, to the second."""
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def toml_string(value: str) -> str:
    """A TOML basic string, escaping what TOML requires."""
    out = []
    for char in value:
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\n":
            out.append("\\n")
        elif char == "\t":
            out.append("\\t")
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04X}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def toml_value(value: Any) -> str:
    """Any value :mod:`tomllib` returns, written back as TOML.

    Tables become inline tables, which keeps a key this version does not
    know on its own line, whatever its type.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return toml_string(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value:
            return "nan"
        if value in (float("inf"), float("-inf")):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{toml_key(k)} = {toml_value(v)}" for k, v in value.items()) + "}"
    raise ValueError(f"cannot write a value of type {type(value).__name__}")


def toml_key(key: str) -> str:
    bare = key and all(c.isascii() and (c.isalnum() or c in "_-") for c in key)
    return key if bare else toml_string(key)
