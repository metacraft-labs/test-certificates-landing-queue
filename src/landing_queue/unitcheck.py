"""Q7: the installed unit must be the program's template, drop-ins allowed.

agent-harbor's queue ran for days under a unit file someone had edited in
place, and nobody could tell which settings were in force. So, before it
starts (``ExecStartPre``), the queue compares the installed unit file with
``deploy/landing-queue@.service`` in the program checkout it runs, and
refuses to start when they differ. Host-specific settings go in drop-ins
(``<unit>.d/*.conf``), which systemd applies on top of the unit and which
the check leaves alone. The check is opt-in: it runs when the instance file
names the installed unit (``LANDING_UNIT_FILE``).

Line endings and trailing spaces are not differences; anything else is.
"""

from __future__ import annotations

from pathlib import Path


class UnitDrift(Exception):
    """The installed unit differs from the template, or cannot be read."""


def _lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise UnitDrift(f"cannot read {path}: {error}") from error
    return [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]


def check_unit(installed: Path, template: Path) -> None:
    """Refuse an installed unit that is not the template.

    Raises:
        UnitDrift: naming the first line that differs.
    """
    have, want = _lines(installed), _lines(template)
    while have and not have[-1]:
        have.pop()
    while want and not want[-1]:
        want.pop()
    if have == want:
        return
    for number, (got, expected) in enumerate(zip(have, want), start=1):
        if got != expected:
            raise UnitDrift(
                f"{installed} differs from {template} at line {number}: {got!r} where the "
                f"template has {expected!r}; reinstall the template, and put host settings "
                "in a drop-in")
    shorter, longer = (installed, template) if len(have) < len(want) else (template, installed)
    raise UnitDrift(f"{shorter} ends at line {min(len(have), len(want))}, where {longer} goes "
                    "on; reinstall the template, and put host settings in a drop-in")


__all__ = ["UnitDrift", "check_unit"]
