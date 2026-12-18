"""The project plug-in: ``.landing-queue.toml`` on the landing branch.

A project tells the queue its own rules through this file: which branch it
lands on, where its record store is cloned from, and the commands that know
about its own files. The queue's code never names a project's paths or tools;
everything specific to one project arrives through here.

Two rules make the file safe to act on:

* **It is read from the landing tip, never from a candidate.** A candidate
  branch could otherwise weaken the checks that judge it. :func:`load_plugin`
  therefore resolves a revision to a commit and reads the file's blob from
  that commit's tree; it never looks at a working tree. A change to the plug-in
  lands through the queue like any other change, and takes effect from the
  next round.
* **Nothing is guessed.** An unknown key, a value of the wrong type or a
  missing required key is an error naming the key, so a typo cannot silently
  turn a rule off.

Its rules are settings and commands (argv lists), never code the queue
imports: a project in any language can plug in, and the queue never runs a
candidate's code in its own process.

**The trust boundary covers the settings, not the commands.** A command's
argv comes from the landing tip, but when it names a script in the tree
(``scripts/pins.py``), the version that runs is the one in the tree the
command runs on, which may hold a candidate's changes. That is accepted
because the gate runs candidate code anyway, and the queue treats such a
command's output as untrusted. No later check may rely on a command being
the landing tip's.

The file format is TOML 1.0 (https://toml.io/en/v1.0.0), parsed with the
standard library's :mod:`tomllib`.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from landing_queue import gitcmd
from landing_queue.checks import NAME_CHARS, CandidateCheck, is_check_name
from landing_queue.gate import GateSettings
from landing_queue.hold import HoldError, HoldSettings
from landing_queue.derived import DerivedSettings
from landing_queue.notices import PLACEHOLDERS, NotifySettings
from landing_queue.refnames import is_branch_name

#: The plug-in's path, relative to the root of the landing branch's tree.
PLUGIN_FILE = ".landing-queue.toml"

#: Every key the queue understands, as dotted paths. A table maps to the set
#: of keys it may hold. Keys that later parts of the queue add are listed
#: here as they are implemented, so an unknown key is always an error.
_SCHEMA: dict[str, frozenset[str] | None] = {
    "landing_branch": None,
    "batch_max": None,
    "store": frozenset({"hint", "search"}),
    "siblings": frozenset({"pins"}),
    "submodules": frozenset({"hosts"}),
    "hold": frozenset({"cap", "gap", "ttl", "renew", "refuse"}),
    "diagnostics": frozenset({"patterns"}),
    "notify": frozenset({"command", "timeout"}),
    "derived": frozenset({"paths", "regenerate", "inputs"}),
    "docs_lane": frozenset({"paths", "scope", "certificate"}),
    # Arrays of tables, validated in _repairs and _candidate_checks.
    "repair": None,
    "candidate_check": None,
    "gate": frozenset({
        "step", "wrap", "timeout", "certificate", "red_exit",
        "red_patterns", "infra_patterns", "transient_patterns", "verify", "audit_rate",
        "stall_alert",
    }),
}

# A duration written as a string: hours, minutes and seconds, in that order,
# each optional but at least one present ("90m", "1h30m", "45s").
_DURATION = re.compile(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?")


class PluginError(Exception):
    """The plug-in file is missing, unreadable or invalid."""


@dataclass(frozen=True)
class RepairRule:
    """One ``[[repair]]`` rule (Q12).

    Attributes:
        pattern: A regular expression over the output of a gate that did
            not land: the refusal it repairs.
        command: The argv that repairs it, run in the gate checkout at the
            landing tip.
    """

    pattern: str
    command: tuple[str, ...]


@dataclass(frozen=True)
class Plugin:
    """A validated plug-in.

    Attributes:
        landing_branch: The branch the queue lands on, as a short name
            (``agents``, not ``refs/heads/agents``).
        store_hint: Where a contributor clones the record store from. The
            push hook names it when it finds no store. ``None`` when the
            project gives none.
        store_search: A relative path where the push hook looks for the
            store's clone, in the checkout and each directory above it,
            when ``LANDING_STORE`` is unset. ``None``: only that variable
            names a store. The project sets it; this code names no such
            location of its own.
        sibling_pins: The argv of the command that prints the sibling
            checkouts the gate needs and the commits they are pinned at, or
            ``None`` when the project has no siblings. See
            :mod:`landing_queue.siblings` for its contract.
        submodule_hosts: Hosts a candidate's submodule urls may name,
            beyond the landing repository's own host (``submodules.hosts``).
            A submodule's first fetch into the queue's cache must finish
            within one fetch timeout (2 minutes; commits only), so a very
            large submodule's cache is warmed by hand once.
        batch_max: The most candidates merged into one batch (policy
            "Throughput"); 4 unless the project states its own.
        hold: The hold settings (``[hold]``): the policy's values unless
            the project states its own. See :mod:`landing_queue.hold`.
        diagnostics: Regular expressions over a red gate's log, each with
            a ``path`` group naming a failing file (``[diagnostics]
            patterns``), for attributing a red batch. See
            :mod:`landing_queue.attribution`.
        gate: The gate settings (``[gate]``). See :mod:`landing_queue.gate`.
            ``hold.cap`` is never shorter than ``gate.timeout``, so a
            hold cannot lapse while the first gate of a streak runs.
        repairs: The repair rules (``[[repair]]``), in the file's order:
            a gate that did not land and whose output a rule's pattern
            matches runs that rule's command once, then is gated again
            (Q12; :func:`landing.land`).
        derived: The derived paths and their regenerate command
            (``[derived]``). See :mod:`landing_queue.derived`.
        notify: How landing and bounce notices reach a session
            (``[notify]``), or ``None`` when the project sends none; the
            records are written either way. See :mod:`landing_queue.notices`.
        candidate_checks: The candidate checks (``[[candidate_check]]``),
            in the file's order (Q14). See :mod:`landing_queue.checks`.
        docs_lane: The docs lane (``[docs_lane]``). See
            :mod:`landing_queue.docslane`; :attr:`docs_lane_on` says
            whether it is on.
    """

    landing_branch: str
    store_hint: str | None
    sibling_pins: tuple[str, ...] | None
    hold: HoldSettings = field(default_factory=HoldSettings)
    batch_max: int = 4
    submodule_hosts: tuple[str, ...] = ()
    gate: GateSettings = field(default_factory=GateSettings)
    store_search: str | None = None
    diagnostics: tuple[str, ...] = ()
    notify: NotifySettings | None = None
    derived: DerivedSettings = field(default_factory=DerivedSettings)
    repairs: tuple[RepairRule, ...] = ()
    candidate_checks: tuple[CandidateCheck, ...] = ()
    docs_lane: DocsLaneSettings = field(default_factory=lambda: DocsLaneSettings())

    @property
    def docs_lane_on(self) -> bool:
        """Whether the docs lane runs: it names docs paths, the derived
        paths' inputs are declared (so a docs-only change provably leaves
        them as they are), and a verifier can judge its certificates."""
        return (bool(self.docs_lane.paths) and self.derived.inputs is not None
                and self.gate.verify is not None)


@dataclass(frozen=True)
class DocsLaneSettings:
    """The plug-in's ``[docs_lane]`` table.

    Attributes:
        paths: The docs paths: a candidate changing only these may take the
            lane. Exact paths; a directory ends with ``/``.
        scope: The scope of the docs certificates (Standard §3.2.1): the
            paths the ``docs`` check set reads, as the repository declares
            the scope (Tooling §3.1). A scoped certificate travels keyed by
            its scoped tree (Transport §3), which only the scope computes.
        certificate: The target a docs certificate names.
    """

    paths: tuple[str, ...] = ()
    scope: tuple[str, ...] = ()
    certificate: str = "docs"

    def covers(self, path: str) -> bool:
        """Whether ``path`` (a file path, relative to the top) is a docs
        path."""
        return any(path == entry if not entry.endswith("/") else path.startswith(entry)
                   for entry in self.paths)

    def in_scope(self, path: str) -> bool:
        """Whether ``path`` is within the docs certificates' scope: a scope
        path names a file, or the directory above it (Standard §3.2.1)."""
        return any(path == entry or path.startswith(entry + "/") for entry in self.scope)


def load_plugin(repo: Path, revision: str) -> Plugin:
    """Read and validate the plug-in at ``revision`` of the repository.

    Args:
        repo: The top of the repository's checkout.
        revision: The landing tip, as a commit id or a ref naming a commit.
            It is resolved to a commit first, and the file is read from that
            commit's tree as a regular file; the working tree is never
            consulted.

    Raises:
        PluginError: the revision names no commit, the file is missing, not
            a regular file, not UTF-8, or invalid. The message names the
            revision.
    """
    commit = _resolve_commit(repo, revision)
    try:
        listing = gitcmd.git(repo, "ls-tree", "-z", "--full-tree", commit, "--", PLUGIN_FILE)
    except gitcmd.GitError as error:
        raise PluginError(f"cannot read {PLUGIN_FILE} at {commit[:12]}: {error}") from error
    # NUL-separated "<mode> <type> <object>\t<path>" records. Exactly one,
    # for exactly our path: pathspec matching can be case-insensitive.
    records = [
        record for record in listing.split("\0") if record.split("\t", 1)[-1] == PLUGIN_FILE
    ]
    if len(records) != 1:
        raise PluginError(f"there is no {PLUGIN_FILE} at {commit[:12]}")
    # Only a regular file counts. A symlink would be read as its target's
    # name, and a tree is not a file at all.
    mode, kind, blob = records[0].split("\t", 1)[0].split()
    if kind != "blob" or mode not in ("100644", "100755"):
        raise PluginError(f"{PLUGIN_FILE} at {commit[:12]} is not a regular file (mode {mode})")
    done = gitcmd.run(repo, "cat-file", "blob", blob)
    if done.returncode != 0:
        raise PluginError(f"cannot read {PLUGIN_FILE} at {commit[:12]}: {gitcmd.text(done.stderr)}")
    try:
        # TOML documents are UTF-8 by definition (TOML 1.0, "Spec").
        return parse_plugin(done.stdout.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise PluginError(f"{PLUGIN_FILE} at {commit[:12]}: not UTF-8: {error}") from error
    except PluginError as error:
        raise PluginError(f"{PLUGIN_FILE} at {commit[:12]}: {error}") from error


def _resolve_commit(repo: Path, revision: str) -> str:
    """The full id of the commit ``revision`` names.

    ``--end-of-options`` keeps a revision that begins with ``-`` from being
    read as an option, and ``^{commit}`` refuses anything that is not a
    commit, such as ``HEAD:path``, which names a tree or a blob.
    """
    try:
        done = gitcmd.run(
            repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{revision}^{{commit}}"
        )
    except gitcmd.GitError as error:
        raise PluginError(str(error)) from error
    if done.returncode != 0:
        raise PluginError(f"{revision!r} does not name a commit")
    return gitcmd.text(done.stdout)


def parse_plugin(text: str) -> Plugin:
    """Validate the text of a plug-in file.

    Raises:
        PluginError: naming the first problem found.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise PluginError(f"not valid TOML: {error}") from error
    _reject_unknown_keys(data)

    landing_branch = data.get("landing_branch")
    if not isinstance(landing_branch, str) or not is_branch_name(landing_branch):
        raise PluginError(
            "landing_branch is required, and must be a short branch name such as \"agents\""
        )

    store = data.get("store", {})
    hint = store.get("hint")
    if hint is not None and (not isinstance(hint, str) or not hint):
        raise PluginError("store.hint must be a non-empty string")
    search = store.get("search")
    if search is not None and not is_search_path(search):
        raise PluginError(
            "store.search must be a relative path below the checkout's directories, "
            "such as \"state/records\", in letters, digits, '.', '_', '-' and '/'"
        )

    siblings = data.get("siblings", {})
    pins = siblings.get("pins")
    if pins is not None:
        pins = _command("siblings.pins", pins)

    batch_max = data.get("batch_max", 4)
    # bool is a subclass of int; true is not a count.
    if not isinstance(batch_max, int) or isinstance(batch_max, bool) or batch_max < 1:
        raise PluginError("batch_max must be a positive integer")

    hosts = data.get("submodules", {}).get("hosts", [])
    if not isinstance(hosts, list) or not all(
        isinstance(host, str) and host and not set(host) & set("/:@ ") for host in hosts
    ):
        raise PluginError("submodules.hosts must be a list of host names, such as \"github.com\"")

    hold = _hold_settings(data.get("hold", {}))
    gate = _gate_settings(data.get("gate", {}), hold.cap)
    if hold.cap < gate.timeout:
        raise PluginError(
            f"hold.cap ({hold.cap} s) is shorter than gate.timeout ({gate.timeout} s): "
            "the hold would lapse while a gate runs"
        )

    derived = _derived(data.get("derived", {}))
    return Plugin(
        diagnostics=_diagnostics(data.get("diagnostics", {})),
        notify=_notify(data.get("notify")),
        derived=derived,
        docs_lane=_docs_lane(data.get("docs_lane", {}), derived),
        repairs=_repairs(data.get("repair", [])),
        candidate_checks=_candidate_checks(data.get("candidate_check", [])),
        landing_branch=landing_branch,
        batch_max=batch_max,
        submodule_hosts=tuple(hosts),
        store_hint=hint,
        store_search=search,
        sibling_pins=pins,
        hold=hold,
        gate=gate,
    )


#: A ``store.search`` value: plain components joined by "/". The hook on old
#: interpreters reads it without a TOML parser, so nothing needs escaping.
_SEARCH_COMPONENT = re.compile(r"[A-Za-z0-9._-]+")


def is_search_path(value: object) -> bool:
    """Whether ``value`` is a ``store.search`` path: relative, and never
    leaving the directory it is looked for in."""
    if not isinstance(value, str) or not value:
        return False
    parts = value.split("/")
    return all(_SEARCH_COMPONENT.fullmatch(part) and part not in (".", "..")
               for part in parts)


def _diagnostics(table: dict[str, Any]) -> tuple[str, ...]:
    """The ``[diagnostics]`` patterns, each a regular expression with a
    ``path`` group."""
    patterns = table.get("patterns", [])
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p for p in patterns):
        raise PluginError("diagnostics.patterns must be a list of regular expressions")
    for pattern in patterns:
        try:
            compiled = re.compile(pattern, re.MULTILINE)
        except re.error as error:
            raise PluginError(f"diagnostics.patterns: {pattern!r} is not a regular expression: "
                              f"{error}")
        if "path" not in compiled.groupindex:
            raise PluginError(f"diagnostics.patterns: {pattern!r} needs a 'path' group")
    return tuple(patterns)


def _path_list(name: str, value: Any) -> tuple[str, ...]:
    """A list of exact paths: relative, normalised, no glob, no repeats; a
    directory ends with ``/``."""
    if not isinstance(value, list) or not all(isinstance(p, str) and p for p in value):
        raise PluginError(f"{name} must be a list of paths")
    for path in value:
        if set(path) & set("*?[]{}"):
            raise PluginError(f"{name}: {path!r} is a glob; list exact paths, or a whole "
                              "directory ending with '/'")
        parts = path.rstrip("/").split("/")
        if path.startswith("/") or "" in parts or any(p in (".", "..") for p in parts) \
                or "\\" in path:
            raise PluginError(f"{name}: {path!r} must be a relative path inside the tree, "
                              "with no '.', '..' or empty component")
    if len(set(value)) != len(value):
        raise PluginError(f"{name} names a path twice")
    for path in value:
        top = path.split("/", 1)[0]
        if top == ".git" or path in (PLUGIN_FILE, ".gitmodules"):
            raise PluginError(f"{name}: {path!r} cannot be listed: it is git's own, the "
                              "plug-in, or the submodule list")
    return tuple(value)


def _docs_lane(table: dict[str, Any], derived: DerivedSettings) -> DocsLaneSettings:
    """The ``[docs_lane]`` table. A docs path among the derived paths'
    inputs is refused: a docs-only change would then change what
    regeneration makes, which the lane never runs (§3.6)."""
    paths = _path_list("docs_lane.paths", table.get("paths", []))
    scope = _path_list("docs_lane.scope", table.get("scope", []))
    if any(path.endswith("/") for path in scope):
        raise PluginError("docs_lane.scope: a scope path names a file or a directory without a "
                          "trailing '/' (Standard §3.2.1)")
    if paths and not scope:
        raise PluginError("docs_lane.scope is required with docs_lane.paths: it is the docs "
                          "certificates' scope, which finds them")
    certificate = table.get("certificate", "docs")
    if not isinstance(certificate, str) or not certificate:
        raise PluginError("docs_lane.certificate must be a non-empty string")
    for path in paths:
        for generated in derived.paths:
            if _overlap(path, generated):
                raise PluginError(f"docs_lane.paths: {path!r} is among derived.paths "
                                  f"({generated!r}): regeneration would change it")
        for source in derived.inputs or ():
            if _overlap(path, source):
                raise PluginError(f"docs_lane.paths: {path!r} is among derived.inputs "
                                  f"({source!r}); a docs-only change would change what "
                                  "regeneration makes")
    return DocsLaneSettings(paths, tuple(sorted(scope)), certificate)


def _overlap(one: str, other: str) -> bool:
    """Whether two exact paths (a directory ending with ``/``) share a file."""
    def inside(path: str, entry: str) -> bool:
        return path == entry or (entry.endswith("/") and path.startswith(entry))
    return inside(one, other) or inside(other, one) or (
        one.endswith("/") and other.endswith("/") and (one.startswith(other)
                                                       or other.startswith(one)))


def _repairs(value: Any) -> tuple[RepairRule, ...]:
    """The ``[[repair]]`` array of tables, each a pattern and a command."""
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise PluginError("repair must be an array of tables ([[repair]])")
    rules = []
    for item in value:
        for key in item:
            if key not in ("pattern", "command"):
                raise PluginError(f"unknown key 'repair.{key}'")
        pattern = item.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise PluginError("repair.pattern must be a regular expression")
        try:
            re.compile(pattern, re.MULTILINE)
        except re.error as error:
            raise PluginError(f"repair.pattern: {pattern!r} is not a regular expression: "
                              f"{error}")
        if "command" not in item:
            raise PluginError("repair.command is required")
        rules.append(RepairRule(pattern, _command("repair.command", item["command"])))
    return tuple(rules)


def _candidate_checks(value: Any) -> tuple[CandidateCheck, ...]:
    """The ``[[candidate_check]]`` array of tables, each a name and a
    command (Q14; :mod:`landing_queue.checks`)."""
    from landing_queue.bounces import REASONS  # bounces imports the gate, as this does

    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise PluginError("candidate_check must be an array of tables ([[candidate_check]])")
    checks: list[CandidateCheck] = []
    for item in value:
        for key in item:
            if key not in ("name", "command"):
                raise PluginError(f"unknown key 'candidate_check.{key}'")
        name = item.get("name")
        if not isinstance(name, str) or not is_check_name(name):
            raise PluginError(
                f"candidate_check.name {name!r} must be lower-case words joined by hyphens, "
                f"at most {NAME_CHARS} characters: it is the reason its bounces give")
        if name in REASONS:
            raise PluginError(f"candidate_check.name {name!r} is one of the queue's own "
                              "bounce reasons")
        if any(check.name == name for check in checks):
            raise PluginError(f"candidate_check.name {name!r} is given twice")
        if "command" not in item:
            raise PluginError(f"candidate_check.command is required ({name})")
        # Only {base}, {snapshot} and {tree} are replaced; other braces
        # (awk's '{print}', say) are passed as written.
        command = _command(f"candidate_check.command ({name})", item["command"])
        checks.append(CandidateCheck(name, command))
    return tuple(checks)


def _derived(table: dict[str, Any]) -> DerivedSettings:
    """The ``[derived]`` table: paths and their regenerate command go
    together (stale derived paths would otherwise land unchecked)."""
    paths = _path_list("derived.paths", table["paths"]) if "paths" in table else ()
    regenerate = (_command("derived.regenerate", table["regenerate"])
                  if "regenerate" in table else None)
    # None: undeclared, which keeps the docs lane off (§3.6).
    inputs = _path_list("derived.inputs", table["inputs"]) if "inputs" in table else None
    if paths and regenerate is None:
        raise PluginError("derived.regenerate is required with derived.paths")
    if regenerate is not None and not paths:
        raise PluginError("derived.paths is required with derived.regenerate")
    return DerivedSettings(paths, regenerate, inputs)


def _notify(table: dict[str, Any] | None) -> NotifySettings | None:
    """The ``[notify]`` table: the command, whose arguments may hold the
    placeholders :data:`notices.PLACEHOLDERS`, and its time limit."""
    if table is None:
        return None
    if "command" not in table:
        raise PluginError("notify.command is required in a [notify] table")
    command = _command("notify.command", table["command"])
    # A placeholder is a name in braces; other braces are text (a JSON
    # argument, say). A misspelt name is refused rather than sent as text.
    for index, part in enumerate(command):
        for name in re.findall(r"\{([A-Za-z_]+)\}", part):
            if f"{{{name}}}" not in PLACEHOLDERS:
                raise PluginError(
                    f"notify.command: unknown placeholder '{{{name}}}' in {part!r}; "
                    f"the placeholders are {', '.join(PLACEHOLDERS)}")
            if index == 0:
                raise PluginError("notify.command: the program, its first element, must not "
                                  "hold a placeholder")
    timeout = parse_duration("notify.timeout", table.get("timeout", 120))
    if timeout < 1:
        raise PluginError("notify.timeout must be at least one second")
    return NotifySettings(command, timeout)


def _gate_settings(table: dict[str, Any], hold_cap: int) -> GateSettings:
    """The ``[gate]`` table, validated. Without a timeout, the gate gets
    the hold's cap: the longest gate the hold covers."""
    step = _command("gate.step", table["step"]) if "step" in table else None
    wrap = _command("gate.wrap", table["wrap"]) if "wrap" in table else ()
    timeout = (
        parse_duration("gate.timeout", table["timeout"]) if "timeout" in table
        else hold_cap
    )
    if timeout <= 0:
        raise PluginError("gate.timeout must be positive")
    certificate = table.get("certificate")
    if certificate is not None and (not isinstance(certificate, str) or not certificate):
        raise PluginError("gate.certificate must be a non-empty target name")
    if certificate is not None and step is None:
        raise PluginError("gate.certificate needs gate.step, the check that issues it")
    red_exit = table.get("red_exit", [])
    if not isinstance(red_exit, list) or not all(
        isinstance(code, int) and not isinstance(code, bool) and 1 <= code <= 128
        for code in red_exit
    ):
        raise PluginError("gate.red_exit must be a list of exit statuses from 1 to 128")
    patterns = {}
    for name in ("red_patterns", "infra_patterns", "transient_patterns"):
        value = table.get(name, [])
        if not isinstance(value, list) or not all(isinstance(p, str) and p for p in value):
            raise PluginError(f"gate.{name} must be a list of regular expressions")
        for pattern in value:
            try:
                re.compile(pattern, re.MULTILINE)
            except re.error as error:
                raise PluginError(f"gate.{name}: {pattern!r} is not a regular expression: {error}")
        patterns[name] = tuple(value)
    verify = _command("gate.verify", table["verify"]) if "verify" in table else None
    if verify is not None and certificate is None:
        raise PluginError("gate.verify needs gate.certificate, the target a covering "
                          "certificate names")
    audit_rate = table.get("audit_rate", 1.0)
    if isinstance(audit_rate, bool) or not isinstance(audit_rate, (int, float)) or \
            not 0 <= audit_rate <= 1:
        raise PluginError("gate.audit_rate must be a number from 0 to 1")
    stall_alert = None
    if "stall_alert" in table:
        stall_alert = parse_duration("gate.stall_alert", table["stall_alert"])
        # The alert reports a queue that lands nothing; a wait no longer
        # than one gate is the queue working (GateSettings.stall_limit).
        if stall_alert <= timeout:
            raise PluginError(
                f"gate.stall_alert ({stall_alert} s) must be longer than gate.timeout "
                f"({timeout} s): a candidate may wait one whole gate before a landing")
    return GateSettings(
        step=step, wrap=wrap, timeout=timeout, certificate=certificate,
        red_exit=frozenset(red_exit), **patterns, verify=verify, audit_rate=float(audit_rate),
        stall_alert=stall_alert,
    )


def _hold_settings(table: dict[str, Any]) -> HoldSettings:
    """The ``[hold]`` table over the policy's defaults, validated."""
    defaults = HoldSettings()
    refuse = table.get("refuse", defaults.refuse)
    if not isinstance(refuse, bool):
        raise PluginError("hold.refuse must be true or false")
    settings = HoldSettings(
        **{
            name: (
                parse_duration(f"hold.{name}", table[name])
                if name in table
                else getattr(defaults, name)
            )
            for name in ("cap", "gap", "ttl", "renew")
        },
        refuse=refuse,
    )
    try:
        settings.validate()
    except HoldError as error:
        raise PluginError(str(error)) from error
    return settings


def parse_duration(name: str, value: Any) -> int:
    """A duration setting in whole seconds.

    It is either a non-negative integer number of seconds, or a string of
    hours, minutes and seconds in that order, such as ``"90m"`` or
    ``"1h30m"``.

    Raises:
        PluginError: naming the setting, for anything else.
    """
    # bool is a subclass of int; true is not a duration.
    if isinstance(value, int) and not isinstance(value, bool):
        if value >= 0:
            return value
    elif isinstance(value, str) and value:
        match = _DURATION.fullmatch(value)
        if match is not None:
            hours, minutes, seconds = (int(part or 0) for part in match.groups())
            return hours * 3600 + minutes * 60 + seconds
    raise PluginError(
        f"{name} must be a duration: whole seconds, or a string such as \"90m\" or \"1h30m\""
    )


def _reject_unknown_keys(data: dict[str, Any]) -> None:
    for key, value in data.items():
        if key not in _SCHEMA:
            raise PluginError(f"unknown key '{key}'")
        allowed = _SCHEMA[key]
        if allowed is None:
            continue
        if not isinstance(value, dict):
            raise PluginError(f"'{key}' must be a table")
        for inner in value:
            if inner not in allowed:
                raise PluginError(f"unknown key '{key}.{inner}'")


def _command(name: str, value: Any) -> tuple[str, ...]:
    """Validate an argv list: non-empty, every element a non-empty string."""
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(part, str) and part for part in value)
    ):
        raise PluginError(f"{name} must be a command: a non-empty list of non-empty strings")
    return tuple(value)
