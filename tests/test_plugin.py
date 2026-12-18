"""The plug-in file: read from the landing tip, validated, never guessed.

Uses real git repositories (see ``gitfixture``); nothing is mocked.
"""

from __future__ import annotations

import os
import unittest

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.gate import GateSettings
from landing_queue.hold import HoldSettings
from landing_queue.plugin import (
    PLUGIN_FILE, Plugin, PluginError, load_plugin, parse_duration, parse_plugin,
)

MINIMAL = 'landing_branch = "agents"\n'

FULL = """\
landing_branch = "agents"

[store]
hint = "https://example.invalid/records.git"

[siblings]
pins = ["scripts/pins.sh", "--all"]
"""


class ParsePluginTest(unittest.TestCase):
    def test_minimal_file(self) -> None:
        plugin = parse_plugin(MINIMAL)
        self.assertEqual(plugin, Plugin(landing_branch="agents", store_hint=None, sibling_pins=None))

    def test_full_file(self) -> None:
        plugin = parse_plugin(FULL)
        self.assertEqual(plugin.landing_branch, "agents")
        self.assertEqual(plugin.store_hint, "https://example.invalid/records.git")
        self.assertEqual(plugin.sibling_pins, ("scripts/pins.sh", "--all"))

    def assertRefused(self, text: str, fragment: str) -> None:
        with self.assertRaises(PluginError) as caught:
            parse_plugin(text)
        self.assertIn(fragment, str(caught.exception))

    def test_not_toml(self) -> None:
        self.assertRefused("landing_branch = \n", "not valid TOML")

    def test_landing_branch_required(self) -> None:
        self.assertRefused("[store]\nhint = \"x\"\n", "landing_branch")

    def test_landing_branch_must_be_a_branch_name(self) -> None:
        for bad in (
            '""', '"has space"', '"a..b"', '"-dash"', '"refs/heads/agents"', "3",
            '"HEAD"', '"a.lock/b"', '"x.lock"', '"a/.hidden"',
        ):
            with self.subTest(bad=bad):
                self.assertRefused(f"landing_branch = {bad}\n", "landing_branch")

    def test_unknown_top_level_key(self) -> None:
        self.assertRefused(MINIMAL + "batch_size = 4\n", "unknown key 'batch_size'")

    def test_unknown_key_in_a_table(self) -> None:
        self.assertRefused(MINIMAL + "[store]\nhint = \"x\"\nmirror = \"y\"\n", "unknown key 'store.mirror'")

    def test_unknown_table(self) -> None:
        self.assertRefused(MINIMAL + "[gates]\nstep = [\"x\"]\n", "unknown key 'gates'")

    def test_table_given_as_a_value(self) -> None:
        self.assertRefused(MINIMAL + "store = \"x\"\n", "'store' must be a table")

    def test_store_hint_must_be_a_nonempty_string(self) -> None:
        for bad in ('""', "1", "[\"x\"]"):
            with self.subTest(bad=bad):
                self.assertRefused(MINIMAL + f"[store]\nhint = {bad}\n", "store.hint")

    def test_store_search_is_a_relative_path(self) -> None:
        plugin = parse_plugin(MINIMAL + '[store]\nsearch = ".repro/records"\n')
        self.assertEqual(plugin.store_search, ".repro/records")
        self.assertIsNone(parse_plugin(MINIMAL).store_search)
        literal = parse_plugin(MINIMAL + "[store]\nsearch = 'state/records'\n")
        self.assertEqual(literal.store_search, "state/records")

    def test_store_search_must_stay_below_where_it_is_looked_for(self) -> None:
        # The old interpreters' hook reads it without a TOML parser, so it
        # is kept to plain path characters too.
        for bad in ('""', "1", '"/abs/records"', '"../records"', '"a/../b"', '"./records"',
                    '"a//b"', '"records/"', '"with space"', '"back\\\\slash"'):
            with self.subTest(bad=bad):
                self.assertRefused(MINIMAL + f"[store]\nsearch = {bad}\n", "store.search")

    def test_pins_must_be_a_nonempty_command(self) -> None:
        for bad in ("[]", '"scripts/pins.sh"', '["ok", ""]', '["ok", 3]'):
            with self.subTest(bad=bad):
                self.assertRefused(MINIMAL + f"[siblings]\npins = {bad}\n", "siblings.pins")


    def test_batch_max_defaults_to_the_policy_value(self) -> None:
        self.assertEqual(parse_plugin(MINIMAL).batch_max, 4)
        self.assertEqual(parse_plugin(MINIMAL + "batch_max = 1\n").batch_max, 1)

    def test_batch_max_must_be_a_positive_integer(self) -> None:
        for bad in ("0", "-1", "true", "2.5", '"4"'):
            with self.subTest(bad=bad):
                self.assertRefused(MINIMAL + f"batch_max = {bad}\n", "batch_max")

    def test_submodule_hosts(self) -> None:
        self.assertEqual(parse_plugin(MINIMAL).submodule_hosts, ())
        plugin = parse_plugin(MINIMAL + '[submodules]\nhosts = ["github.com", "git.example"]\n')
        self.assertEqual(plugin.submodule_hosts, ("github.com", "git.example"))
        for bad in ('"github.com"', '[""]', '["https://github.com"]', '["a b"]', "[1]"):
            with self.subTest(bad=bad):
                self.assertRefused(MINIMAL + f"[submodules]\nhosts = {bad}\n", "submodules.hosts")

    def test_hold_defaults_to_the_policy_values(self) -> None:
        self.assertEqual(parse_plugin(MINIMAL).hold, HoldSettings())

    def test_hold_settings(self) -> None:
        plugin = parse_plugin(
            MINIMAL + '[hold]\ncap = "90m"\ngap = "30m"\nttl = "3m"\nrenew = 60\nrefuse = false\n'
        )
        self.assertEqual(plugin.hold, HoldSettings(cap=5400, gap=1800, ttl=180, renew=60, refuse=False))

    def test_a_partial_hold_table_keeps_the_other_defaults(self) -> None:
        plugin = parse_plugin(MINIMAL + '[hold]\ncap = "90m"\n')
        self.assertEqual(plugin.hold, HoldSettings(cap=5400))

    def test_hold_settings_are_validated(self) -> None:
        for body, fragment in (
            ('refuse = "no"', "hold.refuse"),
            ('cap = "soon"', "hold.cap"),
            ("gap = true", "hold.gap"),
            ('renew = "2m"', "renew"),
            ("color = 1", "unknown key 'hold.color'"),
        ):
            with self.subTest(body=body):
                self.assertRefused(MINIMAL + f"[hold]\n{body}\n", fragment)


class GateTableTest(unittest.TestCase):
    def assertRefused(self, text: str, fragment: str) -> None:
        with self.assertRaises(PluginError) as caught:
            parse_plugin(text)
        self.assertIn(fragment, str(caught.exception))

    def test_no_gate_table_is_the_push_alone_within_the_hold_cap(self) -> None:
        gate = parse_plugin(MINIMAL).gate
        self.assertEqual(gate, GateSettings())
        self.assertIsNone(gate.step)
        self.assertEqual(gate.timeout, HoldSettings().cap)

    def test_full_gate_table(self) -> None:
        plugin = parse_plugin(MINIMAL + """
[gate]
step = ["repro", "certify", "--check-set"]
wrap = ["heavy-slot", "--mem", "16", "--", "runquota", "run", "--"]
timeout = "90m"
certificate = "pre-commit"
red_exit = [2]
red_patterns = ['^(?P<hook>\\S+)\\.+Failed$']
infra_patterns = ['unsupported interface envelope version']
transient_patterns = ['HTTP 5\\d\\d']
[hold]
cap = "90m"
""")
        self.assertEqual(plugin.gate, GateSettings(
            step=("repro", "certify", "--check-set"),
            wrap=("heavy-slot", "--mem", "16", "--", "runquota", "run", "--"),
            timeout=5400, certificate="pre-commit", red_exit=frozenset({2}),
            red_patterns=(r"^(?P<hook>\S+)\.+Failed$",),
            infra_patterns=("unsupported interface envelope version",),
            transient_patterns=(r"HTTP 5\d\d",),
        ))

    def test_a_hold_cap_shorter_than_the_gate_is_refused(self) -> None:
        # Q3: the hold would lapse while the first gate of a streak runs.
        self.assertRefused(MINIMAL + '[gate]\ntimeout = "45m"\n', "hold.cap")
        self.assertRefused(MINIMAL + '[gate]\ntimeout = "90m"\n[hold]\ncap = "60m"\n',
                           "shorter than gate.timeout")
        parse_plugin(MINIMAL + '[gate]\ntimeout = "90m"\n[hold]\ncap = "90m"\n')

    def test_without_a_timeout_the_gate_follows_the_hold_cap(self) -> None:
        plugin = parse_plugin(MINIMAL + '[hold]\ncap = "10m"\n')
        self.assertEqual(plugin.gate.timeout, 600)

    def test_a_certificate_needs_a_step(self) -> None:
        self.assertRefused(MINIMAL + '[gate]\ncertificate = "pre-commit"\n', "needs gate.step")

    def test_gate_values_are_validated(self) -> None:
        for body, fragment in (
            ("step = []", "gate.step"),
            ('wrap = "heavy-slot"', "gate.wrap"),
            ("timeout = 0", "gate.timeout"),
            ('timeout = "soon"', "gate.timeout"),
            ('certificate = ""', "gate.certificate"),
            ("red_exit = [0]", "gate.red_exit"),
            ("red_exit = [true]", "gate.red_exit"),
            ("red_exit = 2", "gate.red_exit"),
            ("red_patterns = ['(']", "not a regular expression"),
            ("infra_patterns = 'x'", "gate.infra_patterns"),
            ("verify = ['x']", "gate.verify needs gate.certificate"),
            ("audit_rate = 2", "gate.audit_rate"),
            ("audit_rate = true", "gate.audit_rate"),
            ("audit_rate = '1'", "gate.audit_rate"),
        ):
            with self.subTest(body=body):
                self.assertRefused(MINIMAL + f"[gate]\n{body}\n", fragment)


class StallAlertTest(unittest.TestCase):
    """Q9's stalled alert waits longer than the queue's normal delays (policy
    §4): a candidate may wait one gate before its own, and a red batch costs
    two gates before anything lands."""

    def test_by_default_two_gates_and_half_an_hour_at_least_an_hour(self) -> None:
        # MINIMAL's gate follows its 30-minute hold cap: 2 x 30 + 30.
        self.assertEqual(parse_plugin(MINIMAL).gate.stall_limit(), 5400)
        short = parse_plugin(MINIMAL + '[gate]\ntimeout = "10m"\n')
        self.assertEqual(short.gate.stall_limit(), 3600)
        # A 45-minute gate: two hours by default. agent-harbor keeps its hour
        # by saying so, which is allowed because it exceeds the gate.
        agent_harbor = parse_plugin(MINIMAL + '[gate]\ntimeout = "45m"\n[hold]\ncap = "45m"\n')
        self.assertEqual(agent_harbor.gate.stall_limit(), 7200)
        explicit = parse_plugin(MINIMAL + '[gate]\ntimeout = "45m"\nstall_alert = "60m"\n'
                                '[hold]\ncap = "45m"\n')
        self.assertEqual(explicit.gate.stall_limit(), 3600)
        # reprobuild's 90-minute gate: a red batch is three hours with no
        # landing, so three and a half.
        reprobuild = parse_plugin(MINIMAL + '[gate]\ntimeout = "90m"\n[hold]\ncap = "90m"\n')
        self.assertEqual(reprobuild.gate.stall_limit(), 12600)

    def test_without_a_timeout_the_default_follows_the_hold_cap(self) -> None:
        # The gate's timeout is then the hold's cap, and so is the margin's base.
        plugin = parse_plugin(MINIMAL + '[hold]\ncap = "3h"\n')
        self.assertEqual(plugin.gate.stall_limit(), 2 * 3 * 3600 + 1800)

    def test_an_explicit_limit(self) -> None:
        plugin = parse_plugin(MINIMAL + '[gate]\ntimeout = "90m"\nstall_alert = "3h"\n'
                              '[hold]\ncap = "90m"\n')
        self.assertEqual(plugin.gate.stall_alert, 10800)
        self.assertEqual(plugin.gate.stall_limit(), 10800)

    def test_a_limit_within_one_gate_is_refused(self) -> None:
        for value, fragment in (('"90m"', "gate.stall_alert (5400 s) must be longer than "
                                 "gate.timeout"),
                                ('"60m"', "gate.stall_alert (3600 s) must be longer than "
                                 "gate.timeout"),
                                ("0", "gate.stall_alert"), ('"soon"', "gate.stall_alert")):
            with self.subTest(value=value), self.assertRaises(PluginError) as caught:
                parse_plugin(MINIMAL + f'[gate]\ntimeout = "90m"\nstall_alert = {value}\n'
                             '[hold]\ncap = "90m"\n')
            self.assertIn(fragment, str(caught.exception))


class DiagnosticsTableTest(unittest.TestCase):
    def test_no_patterns_by_default(self) -> None:
        self.assertEqual(parse_plugin(MINIMAL).diagnostics, ())

    def test_patterns(self) -> None:
        plugin = parse_plugin(MINIMAL + """
[diagnostics]
patterns = ['^(?P<path>[^\\s(]+\\.nim)\\(\\d+, \\d+\\) Error:',
            '^  File "(?P<path>[^"]+\\.py)", line \\d+']
""")
        self.assertEqual(len(plugin.diagnostics), 2)
        self.assertIn("(?P<path>", plugin.diagnostics[0])

    def test_patterns_are_validated(self) -> None:
        for body, fragment in (
            ("patterns = 'x'", "diagnostics.patterns"),
            ("patterns = ['(']", "not a regular expression"),
            ("patterns = ['no group']", "a 'path' group"),
            ("colour = 1", "unknown key 'diagnostics.colour'"),
        ):
            with self.subTest(body=body), self.assertRaises(PluginError) as caught:
                parse_plugin(MINIMAL + f"[diagnostics]\n{body}\n")
            self.assertIn(fragment, str(caught.exception))


class NotifyTableTest(unittest.TestCase):
    def test_no_notices_by_default(self) -> None:
        self.assertIsNone(parse_plugin(MINIMAL).notify)

    def test_command_and_timeout(self) -> None:
        plugin = parse_plugin(MINIMAL + """
[notify]
command = ["fleet-campaign", "send", "{host}", "{window}", "{message}"]
timeout = "30s"
""")
        self.assertEqual(plugin.notify.command,
                         ("fleet-campaign", "send", "{host}", "{window}", "{message}"))
        self.assertEqual(plugin.notify.timeout, 30)
        self.assertEqual(parse_plugin(MINIMAL + '[notify]\ncommand = ["n", "--to={to}"]\n')
                         .notify.timeout, 120)
        # Braces that name no placeholder are text, as in a JSON argument.
        json_arg = parse_plugin(MINIMAL + "[notify]\ncommand = ['n', '{\"text\": \"{message}\"}']\n")
        self.assertEqual(json_arg.notify.command[1], '{"text": "{message}"}')

    def test_notify_is_validated(self) -> None:
        for body, fragment in (
            ("command = []", "notify.command"),
            ("command = 'n'", "notify.command"),
            ("command = ['n', '{session}']", "unknown placeholder '{session}'"),
            ("command = ['{to}', 'x']", "must not hold a placeholder"),
            ("command = ['n', '{message}']\ntimeout = 0", "notify.timeout"),
            ("timeout = 5", "notify.command is required"),
            ("colour = 1", "unknown key 'notify.colour'"),
        ):
            with self.subTest(body=body), self.assertRaises(PluginError) as caught:
                parse_plugin(MINIMAL + f"[notify]\n{body}\n")
            self.assertIn(fragment, str(caught.exception))


class DerivedTableTest(unittest.TestCase):
    def test_no_derived_paths_by_default(self) -> None:
        derived = parse_plugin(MINIMAL).derived
        self.assertEqual((derived.paths, derived.regenerate, derived.inputs), ((), None, None))

    def test_paths_regenerate_and_inputs(self) -> None:
        plugin = parse_plugin(MINIMAL + """
[derived]
paths = ["repro_tests.nim", "scripts/counts.tsv", "generated/"]
regenerate = ["just", "regen"]
inputs = ["tests/"]
""")
        derived = plugin.derived
        self.assertEqual(derived.paths, ("repro_tests.nim", "scripts/counts.tsv", "generated/"))
        self.assertEqual(derived.regenerate, ("just", "regen"))
        self.assertEqual(derived.inputs, ("tests/",))
        self.assertTrue(derived.covers("scripts/counts.tsv"))
        self.assertTrue(derived.covers("generated/a/b.json"))
        self.assertFalse(derived.covers("scripts/counts.tsv.bak"))
        self.assertFalse(derived.covers("generated"))
        self.assertFalse(derived.covers("repro_tests.nim/x"))

    def test_derived_is_validated(self) -> None:
        for body, fragment in (
            ('paths = ["src/*.nim"]\nregenerate = ["g"]', "glob"),
            ('paths = ["a?.txt"]\nregenerate = ["g"]', "glob"),
            ('paths = ["[ab].txt"]\nregenerate = ["g"]', "glob"),
            ('paths = ["/abs"]\nregenerate = ["g"]', "relative"),
            ('paths = ["../up"]\nregenerate = ["g"]', "relative"),
            ('paths = ["a//b"]\nregenerate = ["g"]', "relative"),
            ('paths = [""]\nregenerate = ["g"]', "derived.paths"),
            ('paths = "x"\nregenerate = ["g"]', "derived.paths"),
            ('paths = ["x"]', "derived.regenerate is required"),
            ('regenerate = ["g"]', "derived.paths"),
            ('paths = ["x"]\nregenerate = []', "derived.regenerate"),
            ('paths = ["x", "x"]\nregenerate = ["g"]', "twice"),
            ('paths = ["x"]\nregenerate = ["g"]\ninputs = ["*.md"]', "glob"),
            ('paths = [".git/config"]\nregenerate = ["g"]', "cannot be listed"),
            ('paths = [".gitmodules"]\nregenerate = ["g"]', "cannot be listed"),
            ('paths = [".landing-queue.toml"]\nregenerate = ["g"]', "cannot be listed"),
            ('colour = 1', "unknown key 'derived.colour'"),
        ):
            with self.subTest(body=body), self.assertRaises(PluginError) as caught:
                parse_plugin(MINIMAL + f"[derived]\n{body}\n")
            self.assertIn(fragment, str(caught.exception))


class DocsLaneTableTest(unittest.TestCase):
    LANE = """
[gate]
verify = ["v", "{checkout}"]
certificate = "pre-commit"
step = ["check"]
[derived]
paths = ["index.txt"]
regenerate = ["g"]
inputs = ["src/"]
[docs_lane]
paths = ["docs/", "README.md"]
scope = ["docs", "README.md"]
"""

    def test_off_by_default(self) -> None:
        plugin = parse_plugin(MINIMAL)
        self.assertEqual((plugin.docs_lane.paths, plugin.docs_lane.certificate), ((), "docs"))
        self.assertFalse(plugin.docs_lane_on)

    def test_on_with_paths_declared_inputs_and_a_verifier(self) -> None:
        plugin = parse_plugin(MINIMAL + self.LANE)
        lane = plugin.docs_lane
        self.assertTrue(plugin.docs_lane_on)
        self.assertEqual((lane.paths, lane.scope), (("docs/", "README.md"),
                                                    ("README.md", "docs")))
        self.assertTrue(lane.covers("docs/a/b.md"))
        self.assertTrue(lane.covers("README.md"))
        self.assertFalse(lane.covers("docs"))
        self.assertFalse(lane.covers("src/x.py"))

    def test_the_scope_names_a_file_or_a_directory_never_a_prefix(self) -> None:
        lane = parse_plugin(MINIMAL + self.LANE).docs_lane
        self.assertTrue(lane.in_scope("docs/a.md"))
        self.assertTrue(lane.in_scope("README.md"))
        self.assertFalse(lane.in_scope("docs.md"))
        self.assertFalse(lane.in_scope("docsX/a.md"))
        self.assertFalse(lane.in_scope("README.md.bak"))

    def test_off_without_declared_inputs_or_a_verifier(self) -> None:
        without_inputs = self.LANE.replace('inputs = ["src/"]\n', "")
        self.assertFalse(parse_plugin(MINIMAL + without_inputs).docs_lane_on)
        empty_inputs = self.LANE.replace('inputs = ["src/"]', "inputs = []")
        self.assertTrue(parse_plugin(MINIMAL + empty_inputs).docs_lane_on,
                        "declared and empty is declared")
        without_verify = self.LANE.replace('verify = ["v", "{checkout}"]\n', "")
        self.assertFalse(parse_plugin(MINIMAL + without_verify).docs_lane_on)

    def test_a_docs_path_among_the_derived_inputs_is_refused(self) -> None:
        for inputs, docs in (('["docs/"]', '["docs/"]'), ('["docs/x.md"]', '["docs/"]'),
                             ('["docs/"]', '["docs/a.md"]'), ('["README.md"]', '["README.md"]'),
                             ('["d/"]', '["d/e/"]')):
            body = (MINIMAL + "[derived]\npaths = [\"i\"]\nregenerate = [\"g\"]\n"
                    f"inputs = {inputs}\n[docs_lane]\npaths = {docs}\nscope = [\"docs\"]\n")
            with self.subTest(inputs=inputs, docs=docs), self.assertRaises(PluginError) as caught:
                parse_plugin(body)
            self.assertIn("among derived.inputs", str(caught.exception))
        parse_plugin(MINIMAL + "[derived]\npaths = [\"i\"]\nregenerate = [\"g\"]\n"
                     "inputs = [\"docsx/\"]\n[docs_lane]\npaths = [\"docs/\"]\n"
                     "scope = [\"docs\"]\n")

    def test_a_docs_path_among_the_derived_paths_is_refused(self) -> None:
        body = (MINIMAL + "[derived]\npaths = [\"docs/index.md\"]\nregenerate = [\"g\"]\n"
                "inputs = []\n[docs_lane]\npaths = [\"docs/\"]\nscope = [\"docs\"]\n")
        with self.assertRaises(PluginError) as caught:
            parse_plugin(body)
        self.assertIn("among derived.paths", str(caught.exception))

    def test_docs_lane_is_validated(self) -> None:
        for body, fragment in (
            ('paths = ["docs/"]', "docs_lane.scope is required"),
            ('paths = ["docs/*.md"]\nscope = ["docs"]', "glob"),
            ('paths = ["docs/"]\nscope = ["docs/"]', "trailing"),
            ('paths = ["docs/"]\nscope = ["docs", "docs"]', "twice"),
            ('paths = ["docs/"]\nscope = ["docs"]\ncertificate = ""', "certificate"),
            ('paths = [".landing-queue.toml"]\nscope = ["docs"]', "cannot be listed"),
            ('colour = 1', "unknown key 'docs_lane.colour'"),
        ):
            with self.subTest(body=body), self.assertRaises(PluginError) as caught:
                parse_plugin(MINIMAL + f"[docs_lane]\n{body}\n")
            self.assertIn(fragment, str(caught.exception))


class RepairTableTest(unittest.TestCase):
    def test_no_repairs_by_default(self) -> None:
        self.assertEqual(parse_plugin(MINIMAL).repairs, ())

    def test_repair_rules_in_order(self) -> None:
        plugin = parse_plugin(MINIMAL + """
[[repair]]
pattern = "unsupported interface envelope version"
command = ["nix", "develop", "--command", "just", "build"]

[[repair]]
pattern = '^stale cache'
command = ["rm-cache"]
""")
        self.assertEqual([r.pattern for r in plugin.repairs],
                         ["unsupported interface envelope version", "^stale cache"])
        self.assertEqual(plugin.repairs[0].command, ("nix", "develop", "--command", "just", "build"))

    def test_repairs_are_validated(self) -> None:
        for body, fragment in (
            ('[[repair]]\npattern = "("\ncommand = ["x"]', "not a regular expression"),
            ('[[repair]]\npattern = ""\ncommand = ["x"]', "repair.pattern"),
            ('[[repair]]\ncommand = ["x"]', "repair.pattern"),
            ('[[repair]]\npattern = "p"', "repair.command"),
            ('[[repair]]\npattern = "p"\ncommand = []', "repair.command"),
            ('[[repair]]\npattern = "p"\ncommand = ["x"]\nwhen = 1', "unknown key 'repair.when'"),
            ('repair = {pattern = "p", command = ["x"]}', "an array of tables"),
        ):
            with self.subTest(body=body), self.assertRaises(PluginError) as caught:
                parse_plugin(MINIMAL + body + "\n")
            self.assertIn(fragment, str(caught.exception))


class DurationTest(unittest.TestCase):
    def test_accepted_forms(self) -> None:
        for value, seconds in ((90, 90), (0, 0), ("45s", 45), ("90m", 5400), ("2h", 7200),
                               ("1h30m", 5400), ("1m30s", 90)):
            with self.subTest(value=value):
                self.assertEqual(parse_duration("x", value), seconds)

    def test_refused_forms(self) -> None:
        for value in (-1, True, 1.5, "", "90", "m", "1x", "-5m", "1m1h", " 5m", "5m "):
            with self.subTest(value=value), self.assertRaises(PluginError) as caught:
                parse_duration("hold.cap", value)
            self.assertIn("hold.cap", str(caught.exception))


class LoadPluginTest(unittest.TestCase):
    """The queue reads the plug-in from the landing tip, never elsewhere."""

    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("project")
        self.repo = self.scratch.clone("project", self.scratch.root / "gate" / "project")

    def commit_plugin(self, text: str) -> str:
        (self.repo / PLUGIN_FILE).write_text(text)
        git(self.repo, "add", PLUGIN_FILE)
        git(self.repo, "commit", "--quiet", "-m", "plug-in")
        return git(self.repo, "rev-parse", "HEAD")

    def test_reads_the_named_commit_not_the_working_tree(self) -> None:
        tip = self.commit_plugin(MINIMAL)
        # A candidate's version of the file sits in the working tree; the
        # queue must not see it.
        (self.repo / PLUGIN_FILE).write_text(MINIMAL + "[siblings]\npins = [\"evil\"]\n")
        self.assertEqual(load_plugin(self.repo, tip).sibling_pins, None)

    def test_reads_the_landing_tip_not_a_candidate_branch(self) -> None:
        tip = self.commit_plugin(MINIMAL)
        git(self.repo, "switch", "--quiet", "-c", "candidate")
        self.commit_plugin(MINIMAL + "[siblings]\npins = [\"evil\"]\n")
        self.assertEqual(load_plugin(self.repo, tip).sibling_pins, None)

    def test_missing_file_is_an_error(self) -> None:
        tip = git(self.repo, "rev-parse", "HEAD")
        with self.assertRaises(PluginError) as caught:
            load_plugin(self.repo, tip)
        self.assertIn(PLUGIN_FILE, str(caught.exception))

    def test_unknown_revision_is_an_error(self) -> None:
        with self.assertRaises(PluginError):
            load_plugin(self.repo, "0" * 40)

    def test_a_revision_that_looks_like_an_option_is_not_one(self) -> None:
        self.commit_plugin(MINIMAL)
        target = self.scratch.root / "written"
        with self.assertRaises(PluginError):
            load_plugin(self.repo, f"--output={target}")
        self.assertEqual(list(self.scratch.root.glob("written*")), [])

    def test_a_revision_naming_a_tree_is_refused(self) -> None:
        self.commit_plugin(MINIMAL)
        (self.repo / "sub").mkdir()
        (self.repo / "sub" / PLUGIN_FILE).write_text(MINIMAL)
        git(self.repo, "add", "sub")
        git(self.repo, "commit", "--quiet", "-m", "sub")
        with self.assertRaises(PluginError) as caught:
            load_plugin(self.repo, "HEAD:sub")
        self.assertIn("does not name a commit", str(caught.exception))

    def test_a_symlinked_plugin_is_refused(self) -> None:
        (self.repo / "real.toml").write_text(MINIMAL)
        os.symlink("real.toml", self.repo / PLUGIN_FILE)
        git(self.repo, "add", "real.toml", PLUGIN_FILE)
        git(self.repo, "commit", "--quiet", "-m", "link")
        with self.assertRaises(PluginError) as caught:
            load_plugin(self.repo, "HEAD")
        self.assertIn("not a regular file", str(caught.exception))

    def test_a_directory_named_like_the_plugin_is_refused(self) -> None:
        (self.repo / PLUGIN_FILE).mkdir()
        (self.repo / PLUGIN_FILE / "x").write_text("x\n")
        git(self.repo, "add", PLUGIN_FILE)
        git(self.repo, "commit", "--quiet", "-m", "dir")
        with self.assertRaises(PluginError) as caught:
            load_plugin(self.repo, "HEAD")
        self.assertIn("not a regular file", str(caught.exception))

    def test_a_plugin_that_is_not_utf8_is_refused(self) -> None:
        (self.repo / PLUGIN_FILE).write_bytes(b'landing_branch = "\xff"\n')
        git(self.repo, "add", PLUGIN_FILE)
        git(self.repo, "commit", "--quiet", "-m", "bytes")
        with self.assertRaises(PluginError) as caught:
            load_plugin(self.repo, "HEAD")
        self.assertIn("not UTF-8", str(caught.exception))

    def test_an_inherited_git_dir_does_not_redirect_the_read(self) -> None:
        tip = self.commit_plugin(MINIMAL)
        other = self.scratch.clone("project", self.scratch.root / "other")
        os.environ["GIT_DIR"] = str(other / ".git")
        self.addCleanup(os.environ.pop, "GIT_DIR", None)
        self.assertEqual(load_plugin(self.repo, tip).landing_branch, "agents")

    def test_invalid_file_names_the_revision(self) -> None:
        tip = self.commit_plugin("landing_branch = 3\n")
        with self.assertRaises(PluginError) as caught:
            load_plugin(self.repo, tip)
        self.assertIn(tip[:12], str(caught.exception))


if __name__ == "__main__":
    unittest.main()
