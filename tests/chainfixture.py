"""The queue push's chain copy with the deployment's values: the files
``pre-push``, ``pre-push.repro-managed`` and ``pre-push.repro-local``, the
managed one naming its build on one ``REPRO_INSTALLING_BUILD=`` line. The
queue's code names none of these: the root-pinned unit gives them
(``--chain-files``, ``--chain-build-file``, ``--chain-build-variable``),
and tests take them from here.

Tests that give a hooks directory or a chain copy to the queue write it
with :func:`write_chain_hooks`, so that every one of them meets the
digest's rules (``pushhooks.chain_digest``) and only the tests of those
rules break them.
"""

from __future__ import annotations

from pathlib import Path

from landing_queue import pushhooks

#: The three flags' values, as the deployment's unit gives them.
FILES = ("pre-push", "pre-push.repro-managed", "pre-push.repro-local")
BUILD_FILE = "pre-push.repro-managed"
VARIABLE = "REPRO_INSTALLING_BUILD"
SPEC = pushhooks.chain_spec(",".join(FILES), BUILD_FILE, VARIABLE)
#: The same as ``run`` flags, for a unit's command line.
FLAGS = (f" --chain-files {','.join(FILES)} --chain-build-file {BUILD_FILE}"
         f" --chain-build-variable {VARIABLE}")

#: A store path of the form the digest's build line takes; it need not
#: exist, since the digest reads only the managed file's text.
BUILD = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-reprobuild-0.2.38"

#: The managed stage the helper writes by default.
MANAGED = f"#!/bin/sh\n{VARIABLE}={BUILD}/bin/reprobuild\nexit 0\n"

#: The local stage the helper writes by default.
LOCAL = "#!/bin/sh\n# local\nexit 0\n"


def write_chain_hooks(directory: Path, pre_push: str = "#!/bin/sh\nexit 0\n",
                      managed: str = MANAGED, local: str = LOCAL) -> None:
    """Write the chain's three files into ``directory`` (mode 0755)."""
    for name, text in zip(FILES, (pre_push, managed, local)):
        (directory / name).write_text(text)
        (directory / name).chmod(0o755)
