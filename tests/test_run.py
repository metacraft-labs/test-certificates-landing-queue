"""The run loop, its state, alerts, status, metrics and unit (B8, Q7-Q10).

Every round runs for real: a bare origin with the fixture plug-in, a record
store, a gate checkout, and a gate step that is a small Python check (green
unless the tree holds a file named ``BAD``), run by the real GateRunner
under no wrap. Notices go through a real notify command that logs its
arguments (see test_bounces). Two stand-ins, each justified where it is
used: the queue's clock is passed in, so a test can move it forward an
hour instead of waiting one; and the systemd notification socket is a
datagram socket the test binds, as systemd would.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import unittest
from unittest import mock
from datetime import datetime, timezone
from pathlib import Path

import envcheck
from gitfixture import TEST_GATE_IDENTITY, Scratch, git, pin_git_environment

from landing_queue import report as report_module
from landing_queue import run as run_module
from landing_queue.bounces import read_records
from landing_queue.lease import LeaseLost, acquire
from landing_queue.processes import ProcessIdentity
from landing_queue.registry import close, entry, register
from landing_queue.run import ConfigError, InstanceConfig, Queue, _spoken_wait, sd_notify
from landing_queue.state import QueueState, StateError, load_state, save_state
from landing_queue.statusrec import format_status, read_status
from landing_queue.store import RecordStore, StoreError
from landing_queue.unitcheck import UnitDrift, check_unit

T0 = 1_800_000_000  # a fixed moment, for values that need no real clock


class Clock:
    """The queue's clock, moved by the test. It starts at the real time:
    R3 compares commits' real dates with it."""

    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


class LoopFixture(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.origin = self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.scratch.origin("records")
        self.records = self.scratch.clone("records", self.root / "records")
        self.store = RecordStore(self.records, branch="main")
        self.gate = self.scratch.clone("proj", self.root / "gate")
        self.sent = self.root / "sent.jsonl"
        notify = self.root / "notify.py"
        notify.write_text(
            "import json, sys\n"
            f"with open({str(self.sent)!r}, 'a') as out:\n"
            "    out.write(json.dumps(sys.argv[1:]) + '\\n')\n")
        self.steps = self.root / "steps.log"
        check = self.root / "check.py"
        check.write_text(textwrap.dedent(f"""\
            import os, sys
            open({str(self.steps)!r}, "a").write("step\\n")
            if os.path.exists("INFRA"):
                sys.exit(1)   # not a check-set verdict: no verdict
            sys.exit(2 if os.path.exists("BAD") else 0)
        """))
        self.plugin(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(check)])}
            red_exit = [2]
            [notify]
            command = {json.dumps([sys.executable, str(notify), "{to}", "{message}"])}
        """)
        self.clock = Clock()
        self.logged: list[str] = []
        self.env = {
            "LANDING_REPO": "proj",
            "LANDING_CHECKOUT": str(self.gate),
            "LANDING_STORE": str(self.records),
            "LANDING_STORE_BRANCH": "main",
            "LANDING_BRANCH": "main",
            "LANDING_INSTANCE": "gate@test",
            "LANDING_STATE_DIR": str(self.root / "state"),
            "LANDING_ALERT_TO": "owner:queue",
            "LANDING_METRICS_FILE": str(self.root / "metrics" / "landing.prom"),
        }

    def plugin(self, text: str) -> None:
        (self.seed / ".landing-queue.toml").write_text(textwrap.dedent(text))
        git(self.seed, "add", ".landing-queue.toml")
        git(self.seed, "commit", "--quiet", "-m", "plug-in")
        git(self.seed, "push", "--quiet", "origin", "main")

    def queue(self, **env: str) -> Queue:
        config = InstanceConfig.from_env({**self.env, **env})
        queue = Queue(config, clock=self.clock, log=self.logged.append, poll=0.05,
                      gate_identity=TEST_GATE_IDENTITY)
        self.addCleanup(queue.stop)
        return queue

    def queue_with(self, **changes) -> Queue:
        """A queue whose configuration carries ``changes``, as the unit's
        argv would give them (security flags never come from the
        environment)."""
        import dataclasses

        config = dataclasses.replace(InstanceConfig.from_env(self.env), **changes)
        queue = Queue(config, clock=self.clock, log=self.logged.append, poll=0.05,
                      gate_identity=TEST_GATE_IDENTITY)
        self.addCleanup(queue.stop)
        return queue

    def branch(self, name: str, files: dict[str, str] | None = None) -> str:
        git(self.seed, "switch", "--quiet", "-C", name, "main")
        for path, text in (files or {f"{name}.txt": name}).items():
            (self.seed / path).write_text(text + "\n")
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", name, session=f"host:{name}", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        return git(self.seed, "rev-parse", name)

    def deliveries(self) -> list[list[str]]:
        if not self.sent.exists():
            return []
        return [json.loads(line) for line in self.sent.read_text().splitlines()]

    def steps_run(self) -> int:
        return len(self.steps.read_text().splitlines()) if self.steps.exists() else 0

    def origin_main(self) -> str:
        return git(self.origin, "rev-parse", "main")


class ConfigTest(unittest.TestCase):
    def test_required_keys_and_defaults(self) -> None:
        env = {"LANDING_REPO": "proj", "LANDING_CHECKOUT": "/g", "LANDING_STORE": "/s",
               "LANDING_INSTANCE": "gate@h", "LANDING_STATE_DIR": "/st"}
        config = InstanceConfig.from_env(env)
        self.assertEqual((config.remote, config.interval, config.lease_ttl), ("origin", 60, 1800))
        self.assertIsNone(config.alert_to)
        for key in ("LANDING_REPO", "LANDING_CHECKOUT", "LANDING_STORE", "LANDING_INSTANCE",
                    "LANDING_STATE_DIR"):
            with self.subTest(missing=key), self.assertRaises(ConfigError) as caught:
                InstanceConfig.from_env({k: v for k, v in env.items() if k != key})
            self.assertIn(key, str(caught.exception))

    def test_values_are_validated(self) -> None:
        env = {"LANDING_REPO": "proj", "LANDING_CHECKOUT": "/g", "LANDING_STORE": "/s",
               "LANDING_INSTANCE": "gate@h", "LANDING_STATE_DIR": "/st"}
        for key, value in (("LANDING_REPO", "../x"), ("LANDING_INTERVAL", "0"),
                           ("LANDING_LEASE_TTL", "600"), ("LANDING_INTERVAL", "soon"),
                           ("LANDING_STORE_BRANCH", "-x"), ("LANDING_ROLE", "spare")):
            with self.subTest(key=key, value=value), self.assertRaises(ConfigError):
                InstanceConfig.from_env({**env, key: value})


class StateTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        import tempfile
        from landing_queue.gate import Strikes
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            path = Path(tmp) / "state.json"
            state = QueueState(
                previous={("a", "2026-12-08T00:00:00Z"): "1" * 40},
                arrivals={("a", "2" * 40): datetime(2026, 12, 8, tzinfo=timezone.utc)},
                postponed_since={("b", "3" * 40): T0},
                strikes=Strikes(2, {"4" * 40: 1}, {"5" * 40: 1}),
                unserved={("c", "6" * 40)},
                in_flight=[{"tip": "7" * 40, "base": "8" * 40}],
                last_landing_at=T0, restarts=[T0, T0 + 1], alerts={"stalled": T0},
                counters={"bounces_total{reason=\"red\"}": 3},
                repairs_tried={"unsupported interface envelope version": "9" * 40})
            save_state(path, state)
            self.assertEqual(load_state(path), state)
            self.assertEqual(load_state(Path(tmp) / "absent.json"), QueueState())
            path.write_text("{not json")
            with self.assertRaises(StateError):
                load_state(path)


class RoundTest(LoopFixture):
    def test_a_registered_branch_lands_and_is_recorded_and_announced(self) -> None:
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(report.landed, [("a", a)])
        main = self.origin_main()
        git(self.gate, "fetch", "--quiet", "origin")
        self.assertEqual(git(self.gate, "rev-parse", f"{main}^2"), a)
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, main))
        self.assertIn(["host:a"], [d[:1] for d in self.deliveries()])
        # The next round has nothing to do: no gate runs again.
        steps = self.steps_run()
        self.assertEqual(queue.round().landed, [])
        self.assertEqual(self.steps_run(), steps)

    def test_a_red_candidate_is_bounced_once(self) -> None:
        bad = self.branch("bad", {"BAD": "x"})
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(report.bounced, [("bad", bad, "red")])
        self.assertEqual([r.reason for r in read_records(self.store, "proj", "bad")], ["red"])
        steps = self.steps_run()
        queue.round()
        self.assertEqual(self.steps_run(), steps, "a bounced snapshot is not gated again")

    def test_state_survives_a_restart(self) -> None:
        self.branch("infra", {"INFRA": "x"})
        first = self.queue()
        first.start()
        first.round()  # no verdict alone: a strike, and it waits
        first.stop()
        state = load_state(Path(self.env["LANDING_STATE_DIR"]) / "state.json")
        self.assertEqual(len(state.strikes.no_verdict), 1)
        second = self.queue()
        second.start()
        self.assertEqual(second.state.strikes.no_verdict, state.strikes.no_verdict)

    def test_a_batch_found_landed_after_a_restart_is_recorded(self) -> None:
        a = self.branch("a")
        # A gate pushed a's batch, and the queue died before recording it.
        git(self.gate, "fetch", "--quiet", "origin")
        message = f"Merge branch 'a' into main\n\nSnapshot: {a}\nSession: host:a\n"
        tree = git(self.gate, "rev-parse", f"{a}^{{tree}}")
        tip = git(self.gate, "commit-tree", "-p", "origin/main", "-p", a, "-m", message, tree)
        base = git(self.gate, "rev-parse", "origin/main")
        git(self.gate, "push", "--quiet", "origin", f"{tip}:refs/heads/main")
        state_dir = Path(self.env["LANDING_STATE_DIR"])
        state_dir.mkdir(parents=True)
        save_state(state_dir / "state.json", QueueState(in_flight=[{"tip": tip, "base": base}]))
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.state.in_flight, [])
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, tip))
        steps = self.steps_run()
        queue.round()
        self.assertEqual(self.steps_run(), steps, "the landed snapshot is not gated again")

    def test_a_batch_in_flight_that_did_not_land_is_abandoned(self) -> None:
        a = self.branch("a")
        state_dir = Path(self.env["LANDING_STATE_DIR"])
        state_dir.mkdir(parents=True)
        save_state(state_dir / "state.json",
                   QueueState(in_flight=[{"tip": "9" * 40, "base": self.origin_main()}]))
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.state.in_flight, [])
        self.assertEqual(queue.round().landed, [("a", a)])

    def test_a_closing_tip_origin_no_longer_serves_is_handled_once(self) -> None:
        git(self.seed, "switch", "--quiet", "-C", "gone", "main")
        (self.seed / "gone.txt").write_text("x\n")
        git(self.seed, "add", "gone.txt")
        git(self.seed, "commit", "--quiet", "-m", "never pushed")
        never = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "gone", session="host:gone", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        close(self.store, "proj", "gone", never)
        queue = self.queue()
        queue.start()
        queue.round()
        reports = [d for d in self.deliveries() if d[0] == "host:gone"]
        self.assertEqual(len(reports), 1)
        self.assertIn("which origin no longer serves; nothing to land", reports[0][1])
        queue.round()
        self.assertEqual(len([d for d in self.deliveries() if d[0] == "host:gone"]), 1)

    def test_a_corrupt_state_file_is_set_aside_and_alerted(self) -> None:
        state_dir = Path(self.env["LANDING_STATE_DIR"])
        state_dir.mkdir(parents=True)
        (state_dir / "state.json").write_text("{broken")
        queue = self.queue()
        queue.start()
        self.assertEqual((queue.state.previous, queue.state.strikes.no_verdict,
                          queue.state.in_flight), ({}, {}, []))
        self.assertTrue(list(state_dir.glob("state.json.bad-*")))
        self.assertTrue(any("state" in d[1] for d in self.deliveries() if d[0] == "owner:queue"))


class AlertTest(LoopFixture):
    def owner_alerts(self) -> list[str]:
        return [d[1] for d in self.deliveries() if d[0] == "owner:queue"]

    def test_a_candidate_waiting_past_the_stall_limit_alerts_once_until_it_clears(
            self) -> None:
        self.branch("infra", {"INFRA": "x"})
        queue = self.queue()
        queue.start()
        queue.round()
        self.assertFalse(any("waited" in a for a in self.owner_alerts()))
        # The fixture's gate follows its 30-minute hold cap, so the limit is
        # two gates and half an hour: 90 minutes. An hour is not a stall.
        limit = queue.plugin.gate.stall_limit()
        self.assertEqual(limit, 5400)
        self.clock.now += 61 * 60
        queue.round()
        self.assertFalse(any("waited" in a for a in self.owner_alerts()))
        self.clock.now += limit - 61 * 60 + 60
        queue.round()
        self.clock.now += 60
        queue.round()
        self.assertEqual(len([a for a in self.owner_alerts() if "waited" in a]), 1)

    def test_more_than_three_restarts_in_an_hour_alert(self) -> None:
        start = self.clock.now
        for minute in range(4):
            self.clock.now = start + minute * 60
            queue = self.queue()
            queue.start()
            queue.stop()
        self.assertTrue(any("restarted 4 times" in a for a in self.owner_alerts()))

    def test_an_unreachable_forge_alerts_and_clears(self) -> None:
        queue = self.queue()
        queue.start()
        url = git(self.gate, "remote", "get-url", "origin")
        git(self.gate, "remote", "set-url", "origin", str(self.root / "missing.git"))
        queue.round()
        queue.round()
        self.assertEqual(len([a for a in self.owner_alerts() if "cannot reach" in a]), 1)
        git(self.gate, "remote", "set-url", "origin", url)
        queue.round()
        self.assertNotIn("forge", queue.state.alerts)

    def test_the_standby_alerts_on_a_stale_primary_and_does_not_gate(self) -> None:
        self.branch("a")
        other = ProcessIdentity(host="other", machine="f" * 32, pidns="4026531836", pid=1, start=1)
        acquire(self.store, "proj", "gate@primary", other, int(self.clock()), 1800)
        self.clock.now += 16 * 60
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertFalse(report.leased)
        self.assertEqual(self.steps_run(), 0)
        self.assertEqual(len([a for a in self.owner_alerts() if "heartbeat" in a]), 1)
        queue.round()
        self.assertEqual(len([a for a in self.owner_alerts() if "heartbeat" in a]), 1)

    def test_a_stale_lease_is_taken_over(self) -> None:
        a = self.branch("a")
        other = ProcessIdentity(host="other", machine="f" * 32, pidns="4026531836", pid=1, start=1)
        acquire(self.store, "proj", "gate@primary", other, int(self.clock()), 1800)
        self.clock.now += 31 * 60
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertTrue(report.leased)
        self.assertEqual(report.landed, [("a", a)])


class PostponementTest(unittest.TestCase):
    def test_a_snapshot_postponed_an_hour_is_bounced_or_alerted(self) -> None:
        from landing_queue.batch import Postponed
        from landing_queue.run import judge_postponed
        state = QueueState()
        items = [Postponed("s", "1" * 40, "remote down", "unreadable"),
                 Postponed("g", "2" * 40, "git failed", "git-failure"),
                 Postponed("q", "3" * 40, "relative url", "queue-config")]
        self.assertEqual(judge_postponed(state, items, T0), ([], []))
        bounce, alerts = judge_postponed(state, items, T0 + 3601)
        self.assertEqual([(p.branch, reason) for p, reason in bounce],
                         [("s", "submodule-unreadable"), ("g", "gate-error")])
        self.assertEqual(len(alerts), 1)
        self.assertIn("q", alerts[0])
        # A snapshot no longer requested is forgotten; one still requested
        # (left for a later batch this round) keeps its first postponement.
        state.arrivals[("q", "3" * 40)] = datetime.fromtimestamp(T0, timezone.utc)
        judge_postponed(state, [], T0 + 3700)
        self.assertEqual(list(state.postponed_since), [("q", "3" * 40)])

    def test_the_queue_config_alert_reads_the_same_each_round(self) -> None:
        from landing_queue.batch import Postponed
        from landing_queue.run import judge_postponed
        state = QueueState()
        item = [Postponed("q", "3" * 40, "relative url", "queue-config")]
        judge_postponed(state, item, T0)
        _, first = judge_postponed(state, item, T0 + 3601)
        _, second = judge_postponed(state, item, T0 + 3661)
        self.assertEqual(first, second)


class StatusTest(LoopFixture):
    def test_status_shows_the_waiting_candidates_the_gate_and_the_lease(self) -> None:
        self.branch("infra", {"INFRA": "x"})
        queue = self.queue()
        queue.start()
        queue.round()
        record = read_status(self.store, "proj")
        self.assertEqual(record["instance"], "gate@test")
        self.assertEqual([w["branch"] for w in record["waiting"]], ["infra"])
        self.clock.now += 300
        text = format_status(record, now=self.clock(), lease=queue.lease)
        self.assertIn("infra", text)
        self.assertIn("waiting 5 min", text)
        self.assertIn("lease: gate@test", text)
        self.assertIn("gate in progress: none", text)

    def test_status_names_a_gate_in_progress(self) -> None:
        record = {"instance": "gate@test", "host": "h", "written_at": T0, "phase": "gating",
                  "phase_since": T0, "gate": {"tip": "1" * 40, "base": "2" * 40,
                                               "candidates": ["a", "b"], "started_at": T0},
                  "waiting": [], "bounces": []}
        text = format_status(record, now=T0 + 120, lease=None)
        self.assertIn("gate in progress: a, b on 222222222222 (2 min)", text)

    def test_status_cli_round_trip(self) -> None:
        import io
        from contextlib import redirect_stdout
        from landing_queue.cli import main
        self.branch("a")
        queue = self.queue()
        queue.start()
        queue.round()
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["status", "--store", str(self.records), "--store-branch", "main",
                         "--repo", "proj"])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("gate@test", out.getvalue())


class MetricsTest(LoopFixture):
    def test_the_textfile_holds_the_policy_set(self) -> None:
        self.branch("a")
        self.branch("bad", {"BAD": "x"})
        queue = self.queue()
        queue.start()
        queue.round()
        queue.round()
        text = Path(self.env["LANDING_METRICS_FILE"]).read_text()
        for name in ("landing_queue_depth", "landing_oldest_candidate_age_seconds",
                     "landing_last_landed_age_seconds", "landing_gate_duration_seconds",
                     'landing_bounces_total{repo="proj",reason="red"} 1',
                     "landing_lease_reclaims_total", "landing_gate_unleased_total"):
            self.assertIn(name, text)


class UnitCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        self.addCleanup(__import__("shutil").rmtree, self.tmp)
        self.template = Path(__file__).resolve().parent.parent / "deploy" / "landing-queue@.service"

    def test_the_installed_unit_must_match_the_template(self) -> None:
        installed = self.tmp / "landing-queue@.service"
        installed.write_text(self.template.read_text())
        check_unit(installed, self.template)
        (self.tmp / "landing-queue@.service.d").mkdir()
        (self.tmp / "landing-queue@.service.d" / "memory.conf").write_text(
            "[Service]\nMemoryMax=20G\n")
        check_unit(installed, self.template)  # drop-ins are allowed
        installed.write_text(self.template.read_text().replace("Restart=always", "Restart=no"))
        with self.assertRaises(UnitDrift) as caught:
            check_unit(installed, self.template)
        self.assertIn("Restart", str(caught.exception))

    def test_the_template_runs_the_program_checkout_on_the_target(self) -> None:
        text = self.template.read_text()
        for part in ("Type=notify", "WatchdogSec=15min", "${LANDING_PROGRAM}",
                     "check-unit", "EnvironmentFile="):
            self.assertIn(part, text)
        settings = [line for line in text.splitlines() if not line.startswith("#")]
        self.assertFalse([line for line in settings if line.startswith("MemoryHigh")])


class NotifyTest(unittest.TestCase):
    def test_sd_notify_sends_to_the_socket_systemd_names(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            path = os.path.join(tmp, "notify")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            server.bind(path)
            self.addCleanup(server.close)
            self.assertTrue(sd_notify("WATCHDOG=1", {"NOTIFY_SOCKET": path}))
            self.assertEqual(server.recv(100), b"WATCHDOG=1")
        self.assertFalse(sd_notify("READY=1", {}))


class NeverStuckTest(LoopFixture):
    """The separate review's findings, one test each. Where a test stands
    in for a failure no real input causes on demand (a kill between a
    landing and its record, a store that fails one call), it replaces that
    one function for that call, and says so."""

    def owner_alerts(self) -> list[str]:
        return [d[1] for d in self.deliveries() if d[0] == "owner:queue"]

    def test_a_kill_after_the_push_and_before_the_record_loses_nothing(self) -> None:
        # Stand-in: report_round raises as a SIGTERM there would.
        from unittest import mock
        from landing_queue import run as run_module
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        with mock.patch.object(run_module, "report_round", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                queue.round()
        saved = load_state(Path(self.env["LANDING_STATE_DIR"]) / "state.json")
        self.assertEqual([b["tip"] for b in saved.in_flight], [self.origin_main()])
        queue.stop()
        again = self.queue()
        again.start()
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, self.origin_main()))
        self.assertEqual(again.state.in_flight, [])
        self.assertIn(["host:a"], [d[:1] for d in self.deliveries()])

    def test_a_landing_whose_record_failed_is_recorded_next_round(self) -> None:
        # Stand-in: the registry write fails once, as a store outage would.
        from unittest import mock
        from landing_queue import report as report_module
        from landing_queue.store import StoreError
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        real = report_module.record_landing
        calls = []

        def flaky(*args, **kwargs):
            calls.append(args)
            if len(calls) == 1:
                raise StoreError("the store is down")
            return real(*args, **kwargs)

        with mock.patch.object(report_module, "record_landing", flaky):
            first = queue.round()
            self.assertEqual(first.landed, [])
            self.assertEqual(len(queue.state.in_flight), 1)
            self.assertNotIn(("a", entry(self.store, "proj", "a").registered_at),
                             queue.state.previous)
            queue.round()
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, self.origin_main()))
        self.assertEqual(queue.state.in_flight, [])

    def test_a_carried_candidate_of_a_batch_in_flight_is_recorded(self) -> None:
        small = self.branch("small")
        git(self.seed, "switch", "--quiet", "-C", "big", small)
        (self.seed / "big.txt").write_text("big\n")
        git(self.seed, "add", "big.txt")
        git(self.seed, "commit", "--quiet", "-m", "big")
        git(self.seed, "push", "--quiet", "origin", "big")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "big", session="host:big", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        big = git(self.seed, "rev-parse", "big")
        git(self.gate, "fetch", "--quiet", "origin")
        base = git(self.gate, "rev-parse", "origin/main")
        message = f"Merge branch 'big' into main\n\nSnapshot: {big}\n"
        tip = git(self.gate, "commit-tree", "-p", base, "-p", big, "-m", message,
                  git(self.gate, "rev-parse", f"{big}^{{tree}}"))
        git(self.gate, "push", "--quiet", "origin", f"{tip}:refs/heads/main")
        state_dir = Path(self.env["LANDING_STATE_DIR"])
        state_dir.mkdir(parents=True)
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        save_state(state_dir / "state.json", QueueState(
            in_flight=[{"tip": tip, "base": base}],
            arrivals={("big", big): now, ("small", small): now}))
        queue = self.queue()
        queue.start()
        self.assertEqual(entry(self.store, "proj", "small").last_landed, (small, tip))
        self.assertEqual(entry(self.store, "proj", "big").last_landed, (big, tip))

    def test_a_batch_in_flight_not_on_the_first_parent_history_is_abandoned(self) -> None:
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        queue.round()  # a lands; its snapshot is a second parent, not first-parent
        queue.state.in_flight = [{"tip": a, "base": git(self.gate, "rev-parse", f"{a}^")}]
        queue.round()
        self.assertEqual(queue.state.in_flight, [])
        self.assertTrue(any("did not land" in line for line in self.logged))

    def test_the_lease_alert_clears(self) -> None:
        queue = self.queue()
        queue.start()
        url = git(self.records, "remote", "get-url", "origin")
        queue.lease = None
        git(self.records, "remote", "set-url", "origin", str(self.root / "missing.git"))
        queue.round()
        self.assertIn("lease", queue.state.alerts)
        git(self.records, "remote", "set-url", "origin", url)
        queue.round()
        self.assertNotIn("lease", queue.state.alerts)

    def test_a_failed_renewal_alerts_and_a_good_one_clears_it(self) -> None:
        queue = self.queue()
        queue.start()
        url = git(self.records, "remote", "get-url", "origin")
        git(self.records, "remote", "set-url", "origin", str(self.root / "missing.git"))
        self.clock.now += queue.config.renew_every + 1
        queue.round()
        self.assertIn("lease", queue.state.alerts)
        self.assertIsNotNone(queue.lease, "a renewal that failed keeps the lease it had")
        git(self.records, "remote", "set-url", "origin", url)
        self.clock.now += queue.config.renew_every + 1
        queue.round()
        self.assertNotIn("lease", queue.state.alerts)

    def test_a_batch_is_saved_in_flight_before_its_gate_runs(self) -> None:
        # Stand-in: the gate is wrapped to read the state file as a kill
        # during the gate would leave it.
        from unittest import mock
        from landing_queue.gate import GateRunner
        self.branch("a")
        queue = self.queue()
        queue.start()
        seen = []
        real = GateRunner.run

        def run(runner, tip, base):
            saved = load_state(Path(self.env["LANDING_STATE_DIR"]) / "state.json")
            seen.append([b["tip"] for b in saved.in_flight])
            return real(runner, tip, base)

        with mock.patch.object(GateRunner, "run", run):
            queue.round()
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(seen[0]), 1, "the batch is in the saved state during its gate")

    def test_a_failed_round_alert_clears_on_a_good_round(self) -> None:
        from unittest import mock
        queue = self.queue()
        queue.start()
        with mock.patch.object(queue, "_round", side_effect=RuntimeError("boom")):
            queue.round()
        self.assertIn("failed:RuntimeError", queue.state.alerts)
        queue.round()
        self.assertNotIn("failed:RuntimeError", queue.state.alerts)

    def test_the_restart_alert_clears_once_the_hour_passes(self) -> None:
        start = self.clock.now
        for minute in range(4):
            self.clock.now = start + minute * 60
            queue = self.queue()
            queue.start()
            if minute < 3:
                queue.stop()
        self.assertIn("restarts", queue.state.alerts)
        self.clock.now = start + 3700
        queue.round()
        self.assertNotIn("restarts", queue.state.alerts)

    def test_a_round_line_alert_clears_when_it_does_not_recur(self) -> None:
        self.branch("infra", {"INFRA": "x"})
        queue = self.queue()
        queue.start()
        queue.round()
        self.assertTrue(any(key.startswith("round:") for key in queue.state.alerts))
        git(self.seed, "switch", "--quiet", "infra")
        git(self.seed, "rm", "--quiet", "INFRA")
        git(self.seed, "commit", "--quiet", "-m", "fixed")
        git(self.seed, "push", "--quiet", "origin", "infra")
        git(self.seed, "switch", "--quiet", "main")
        queue.round()
        self.assertFalse(any(key.startswith("round:") for key in queue.state.alerts))

    def test_an_undelivered_alert_is_tried_again(self) -> None:
        from dataclasses import replace
        from landing_queue.notices import NotifySettings
        queue = self.queue()
        queue.start()
        working = queue.plugin
        queue.plugin = replace(working, notify=NotifySettings(("false",), 5))
        queue._alert("x", "something")
        self.assertNotIn("x", queue.state.alerts, "not delivered: not raised")
        queue.plugin = working
        queue._alert("x", "something")
        self.assertIn("x", queue.state.alerts)

    def test_an_alert_before_any_plugin_is_read_waits_for_one(self) -> None:
        queue = self.queue()
        queue.start()
        queue.plugin = queue._read_plugin = None
        queue._alert("y", "early")
        self.assertNotIn("y", queue.state.alerts)

    def test_a_metrics_file_that_cannot_be_written_alerts_and_does_not_stop(self) -> None:
        blocker = self.root / "blocker"
        blocker.write_text("a file where a directory should be")
        queue = self.queue(LANDING_METRICS_FILE=str(blocker / "landing.prom"))
        queue.start()
        report = queue.round()
        self.assertTrue(report.leased)
        self.assertIn("metrics", queue.state.alerts)

    def test_metrics_are_written_when_the_forge_is_unreachable(self) -> None:
        queue = self.queue()
        queue.start()
        git(self.gate, "remote", "set-url", "origin", str(self.root / "missing.git"))
        metrics = Path(self.env["LANDING_METRICS_FILE"])
        if metrics.exists():
            metrics.unlink()
        queue.round()
        self.assertIn("landing_queue_depth", metrics.read_text())

    def test_a_plugin_naming_another_landing_branch_stops_the_round(self) -> None:
        self.branch("a")
        queue = self.queue(LANDING_BRANCH="agents")
        git(self.seed, "push", "--quiet", "origin", "main:agents")
        queue.start()
        queue.round()
        self.assertIn("plugin-branch", queue.state.alerts)
        self.assertEqual(self.steps_run(), 0)

    def test_tick_renews_the_lease_when_due(self) -> None:
        queue = self.queue()
        queue.start()
        before = queue.lease.expires_at
        self.clock.now += queue.config.renew_every + 1
        queue.tick()
        self.assertGreater(queue.lease.expires_at, before)

    def test_a_stall_after_a_recent_landing_does_not_alert(self) -> None:
        queue = self.queue()
        queue.start()
        now = int(self.clock())
        arrived = datetime.fromtimestamp(now - 7200, timezone.utc)
        queue._waiting = [("x", "1" * 40, arrived)]
        queue._not_waiting_on_us = set()
        queue.state.last_landing_at = now - 600
        queue._check_stall(now)
        self.assertNotIn("stalled", queue.state.alerts)
        # The fixture's gate follows the 30-minute hold cap: 2 x 30 + 30.
        queue.state.last_landing_at = now - 5500
        queue._check_stall(now)
        self.assertIn("stalled", queue.state.alerts)

    def test_the_stall_limit_follows_a_long_gate(self) -> None:
        # reprobuild's 90-minute gate: a red batch is two or three gates with
        # no landing, so three hours is no stall; three and a half is.
        self.plugin(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(self.root / "check.py")])}
            red_exit = [2]
            timeout = "90m"
            [hold]
            cap = "90m"
        """)
        queue = self.queue()
        queue.start()
        now = int(self.clock())
        queue._waiting = [("x", "1" * 40, datetime.fromtimestamp(now - 5 * 3600, timezone.utc))]
        queue._not_waiting_on_us = set()
        queue.state.last_landing_at = now - 200 * 60
        queue._check_stall(now)
        self.assertNotIn("stalled", queue.state.alerts)
        queue.state.last_landing_at = now - 211 * 60
        queue._check_stall(now)
        self.assertIn("stalled", queue.state.alerts)
        self.assertTrue(any("ALERT" in line and "waited 210 minutes or more" in line
                            for line in self.logged), self.logged)

    def test_an_explicit_stall_limit_is_the_loop_s(self) -> None:
        self.plugin(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(self.root / "check.py")])}
            red_exit = [2]
            timeout = "45m"
            stall_alert = "50m"
            [hold]
            cap = "45m"
        """)
        queue = self.queue()
        queue.start()
        now = int(self.clock())
        queue._waiting = [("x", "1" * 40, datetime.fromtimestamp(now - 3 * 3600, timezone.utc))]
        queue._not_waiting_on_us = set()
        queue.state.last_landing_at = now - 49 * 60
        queue._check_stall(now)
        self.assertNotIn("stalled", queue.state.alerts)
        queue.state.last_landing_at = now - 51 * 60
        queue._check_stall(now)
        self.assertIn("stalled", queue.state.alerts)
        self.assertTrue(any("waited 50 minutes or more" in line for line in self.logged))

    def test_the_alert_says_the_wait(self) -> None:
        for seconds, spoken in ((60, "a minute"), (119, "a minute"), (90, "a minute"),
                                (4500, "75 minutes"), (3600, "an hour"), (3661, "61 minutes"), (3659, "an hour"),
                                (7200, "2 hours"), (30, "a minute")):
            with self.subTest(seconds=seconds):
                self.assertEqual(_spoken_wait(seconds), spoken)

    def test_postponed_and_deferred_candidates_do_not_count_as_stalled(self) -> None:
        queue = self.queue()
        queue.start()
        now = int(self.clock())
        queue._waiting = [("x", "1" * 40, datetime.fromtimestamp(now - 7200, timezone.utc))]
        queue._not_waiting_on_us = {("x", "1" * 40)}
        queue._check_stall(now)
        self.assertNotIn("stalled", queue.state.alerts)

    def test_a_closing_tip_not_served_counts_as_handled(self) -> None:
        git(self.seed, "switch", "--quiet", "-C", "gone", "main")
        (self.seed / "gone.txt").write_text("x\n")
        git(self.seed, "add", "gone.txt")
        git(self.seed, "commit", "--quiet", "-m", "never pushed")
        never = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "gone", session="host:gone", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        close(self.store, "proj", "gone", never)
        queue = self.queue()
        queue.start()
        queue.round()
        registered = entry(self.store, "proj", "gone").registered_at
        self.assertEqual(queue.state.previous.get(("gone", registered)), never)


class StandbyTest(LoopFixture):
    def primary(self) -> Queue:
        return self.queue(LANDING_INSTANCE="gate@primary",
                          LANDING_STATE_DIR=str(self.root / "state-primary"))

    def standby(self) -> Queue:
        return self.queue(LANDING_INSTANCE="gate@standby", LANDING_ROLE="standby",
                          LANDING_STATE_DIR=str(self.root / "state-standby"))

    def test_a_standby_leaves_a_released_lease_to_the_primary_for_a_ttl(self) -> None:
        primary = self.primary()
        primary.start()
        primary.stop()  # releases the lease, as on a restart
        standby = self.standby()
        standby.start()
        self.assertIsNone(standby.lease)
        self.clock.now += 600
        self.assertFalse(standby.round().leased)
        self.clock.now += 1300
        self.assertTrue(standby.round().leased)

    def test_the_standby_hands_the_lease_back_to_a_waiting_primary(self) -> None:
        other = ProcessIdentity(host="other", machine="f" * 32, pidns="4026531836", pid=1, start=1)
        acquire(self.store, "proj", "gate@old", other, int(self.clock()), 1800)
        self.clock.now += 1900
        standby = self.standby()
        standby.start()
        self.assertIsNotNone(standby.lease, "the standby takes over an expired lease")
        primary = self.primary()
        primary.start()
        self.assertIsNone(primary.lease)
        self.clock.now += 60
        self.assertFalse(standby.round().leased, "the standby hands the lease back")
        self.clock.now += 60
        self.assertTrue(primary.round().leased)

    def test_the_holder_s_own_heartbeat_is_read_whatever_its_ttl(self) -> None:
        other = ProcessIdentity(host="other", machine="f" * 32, pidns="4026531836", pid=1, start=1)
        acquire(self.store, "proj", "gate@primary", other, int(self.clock()), 7200)
        self.clock.now += 16 * 60
        standby = self.standby()
        standby.start()
        self.assertIn("primary-stale", standby.state.alerts)

    def test_an_agent_harbor_lease_s_heartbeat_is_read(self) -> None:
        # agent-harbor's lease: a commit with no lease file, the holder and
        # heartbeat in its message. Ten minutes old, it is live (900 s), and
        # not stale: no takeover and no alert. Read with the standby's own
        # ttl instead, the heartbeat would look 25 minutes old.
        now = int(self.clock())
        empty = git(self.records, "hash-object", "-t", "tree", "--stdin", "-w")
        commit = git(self.records, "commit-tree", empty, "-m",
                     f"agent-harbor lease\n\nholder=bare-4:123\nheartbeat={now}")
        git(self.records, "push", "--quiet", "origin", f"{commit}:refs/landing/proj/lease")
        self.clock.now += 10 * 60
        standby = self.standby()
        standby.start()
        self.assertIsNone(standby.lease)
        self.assertNotIn("primary-stale", standby.state.alerts)


class StatusWritesTest(LoopFixture):
    def test_an_idle_queue_does_not_rewrite_its_status_every_round(self) -> None:
        # Stand-in: write_status is counted, to see how often it is called.
        from unittest import mock
        from landing_queue import run as run_module
        queue = self.queue()
        queue.start()
        writes = []
        real = run_module.write_status
        with mock.patch.object(run_module, "write_status",
                               lambda *a, **k: (writes.append(1), real(*a, **k))):
            queue.round()
            first = len(writes)
            self.clock.now += 60
            queue.round()
            self.assertEqual(len(writes), first, "nothing changed: nothing written")
            self.clock.now += 700
            queue.round()
            self.assertGreater(len(writes), first, "refreshed after ten minutes")


class LandQueue3ReproTest(LoopFixture):
    """an external reviewer's repros of its review of B8 at 7a43d4f, each failing
    there. Stand-ins as in NeverStuckTest: one function replaced for the
    calls a real outage would fail."""

    def landed_notices(self, to: str) -> list[str]:
        return [d[1] for d in self.deliveries() if d[0] == to and " landed on " in d[1]]

    def in_flight_after_a_kill(self) -> str:
        """Land ``a`` and kill the queue between the push and the record."""
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        with mock.patch.object(run_module, "report_round", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                queue.round()
        queue.stop()
        saved = load_state(Path(self.env["LANDING_STATE_DIR"]) / "state.json")
        self.assertEqual([b["tip"] for b in saved.in_flight], [self.origin_main()])
        return a

    def test_A_a_settle_that_fails_once_does_not_lose_the_landing(self) -> None:
        # The store (or the forge) fails for the settle at start and the
        # settle at the round's start, and is back for the round itself.
        a = self.in_flight_after_a_kill()
        real = run_module.registry_entries
        calls = []

        def flaky(*args, **kwargs):
            calls.append(1)
            if len(calls) <= 2:
                raise StoreError("the store is down")
            return real(*args, **kwargs)

        again = self.queue()
        with mock.patch.object(run_module, "registry_entries", flaky):
            again.start()
            again.round()
        again.round()
        again.round()
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, self.origin_main()),
                         f"in_flight={again.state.in_flight} log={self.logged[-6:]}")
        self.assertEqual(len(self.landed_notices("host:a")), 1)

    def test_B_one_failed_record_does_not_announce_the_others_again(self) -> None:
        self.branch("a")
        self.branch("b")
        queue = self.queue()
        queue.start()
        real = report_module.record_landing
        failed_once = []

        def flaky(store, repo, branch, *rest, **kwargs):
            if branch == "b" and not failed_once:
                failed_once.append(1)
                raise StoreError("the store is down")
            return real(store, repo, branch, *rest, **kwargs)

        with mock.patch.object(report_module, "record_landing", flaky):
            queue.round()
            queue.round()
        self.assertTrue(failed_once)
        self.assertEqual(len(self.landed_notices("host:a")), 1, self.deliveries())

    def test_C_a_record_that_always_fails_does_not_renotify_every_round(self) -> None:
        self.branch("a")
        self.branch("b")
        queue = self.queue()
        queue.start()
        real = report_module.record_landing

        def broken_b(store, repo, branch, *rest, **kwargs):
            if branch == "b":
                raise report_module.RegistryError("proj b is not registered")
            return real(store, repo, branch, *rest, **kwargs)

        with mock.patch.object(report_module, "record_landing", broken_b):
            for _ in range(4):
                queue.round()
        self.assertLessEqual(len(self.landed_notices("host:a")), 1,
                             f"{len(self.landed_notices('host:a'))} landed notices to a; "
                             f"in_flight={queue.state.in_flight}")

    def test_D_a_lost_lease_is_not_renewed_on_every_poll_of_a_gate(self) -> None:
        self.plugin(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, "-c", "import time; time.sleep(3)"])}
            red_exit = [2]
        """)
        self.branch("a")
        queue = self.queue()
        queue.start()
        # The queue's clock runs 1000 times faster than real time, so a
        # renewal falls due during the 3 s gate (renew_every is 600 s).
        start, base = time.monotonic(), self.clock.now
        queue._clock = lambda: base + (time.monotonic() - start) * 1000
        attempts = []

        def lost(*args, **kwargs):
            attempts.append(1)
            raise LeaseLost("gate@test no longer holds the proj lease")

        queue._renewed_at = base  # just renewed
        with mock.patch.object(run_module, "renew", lost):
            queue.round()
        self.assertLessEqual(len(attempts), 3, f"{len(attempts)} renewals in one 3 s gate")


class LandQueue3ProbeTest(LoopFixture):
    """Tests for the probes an external review found uncaught."""

    def test_a_settle_whose_record_fails_twice_keeps_the_batch(self) -> None:
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        real = report_module.record_landing
        failures = []

        def flaky(*args, **kwargs):
            if len(failures) < 2:
                failures.append(1)
                raise StoreError("the store is down")
            return real(*args, **kwargs)

        with mock.patch.object(report_module, "record_landing", flaky):
            queue.round()
            queue.round()
            self.assertEqual(len(queue.state.in_flight), 1, "still in flight after two failures")
            queue.round()
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, self.origin_main()))
        self.assertEqual(queue.state.in_flight, [])

    def test_a_record_failing_for_good_is_dropped_with_one_alert(self) -> None:
        self.branch("a")
        queue = self.queue()
        queue.start()

        def broken(*args, **kwargs):
            raise StoreError("the store refuses this entry")

        with mock.patch.object(report_module, "record_landing", broken):
            for _ in range(7):
                queue.round()
        self.assertEqual(queue.state.in_flight, [])
        dropped = [d[1] for d in self.deliveries()
                   if d[0] == "owner:queue" and "could not be recorded in" in d[1]]
        self.assertEqual(len(dropped), 1)

    def test_an_invalid_plugin_keeps_the_last_valid_one(self) -> None:
        a = self.branch("a")
        queue = self.queue()
        queue.start()
        queue.round()  # reads the valid plug-in, and lands a
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.scratch.commit_on_origin("proj", ".landing-queue.toml", "not = [valid\n")
        b = self.branch("b")
        report = queue.round()
        self.assertIn("plugin", queue.state.alerts)
        self.assertEqual(report.landed, [("b", b)])
        self.assertTrue(a)

    def test_a_lease_without_renewed_at_reads_its_heartbeat_from_the_expiry(self) -> None:
        other = ProcessIdentity(host="other", machine="f" * 32, pidns="4026531836", pid=1, start=1)
        acquire(self.store, "proj", "gate@primary", other, int(self.clock()), 1800)
        self.store.update_ref_file(
            "refs/landing/proj/lease", "lease.toml",
            lambda old, message: b"\n".join(line for line in old.split(b"\n")
                                            if not line.startswith(b"renewed_at")),
            "an older lease file")
        self.clock.now += 16 * 60
        standby = self.queue(LANDING_INSTANCE="gate@standby", LANDING_ROLE="standby",
                             LANDING_STATE_DIR=str(self.root / "state-standby"))
        standby.start()
        self.assertIn("primary-stale", standby.state.alerts)

    def test_a_stale_waiting_note_does_not_take_the_lease_back(self) -> None:
        other = ProcessIdentity(host="other", machine="f" * 32, pidns="4026531836", pid=1, start=1)
        acquire(self.store, "proj", "gate@old", other, int(self.clock()), 1800)
        self.store.update_ref_file("refs/landing/proj/waiting", "waiting.toml",
                                   lambda old, message: f'instance = "gate@primary"\nat = '
                                   f'{int(self.clock())}\n'.encode(), "an old note")
        self.clock.now += 1900
        standby = self.queue(LANDING_INSTANCE="gate@standby", LANDING_ROLE="standby",
                             LANDING_STATE_DIR=str(self.root / "state-standby"))
        standby.start()
        self.assertIsNotNone(standby.lease)
        self.clock.now += 60
        self.assertTrue(standby.round().leased, "a dead primary's old note is ignored")

    def test_a_snapshot_the_base_already_held_is_not_counted_as_carried(self) -> None:
        # old reached main outside the queue (a direct push), so its entry
        # holds no landing; a's batch, built on that base, must not record
        # old as landed by a's merge.
        old = self.branch("old")
        git(self.seed, "push", "--quiet", "origin", f"{old}:refs/heads/main")
        git(self.seed, "fetch", "--quiet", "origin")
        a = self.branch("a")
        git(self.gate, "fetch", "--quiet", "origin")
        base = git(self.gate, "rev-parse", "origin/main")
        message = f"Merge branch 'a' into main\n\nSnapshot: {a}\n"
        tip = git(self.gate, "commit-tree", "-p", base, "-p", a, "-m", message,
                  git(self.gate, "rev-parse", f"{a}^{{tree}}"))
        git(self.gate, "push", "--quiet", "origin", f"{tip}:refs/heads/main")
        queue = self.queue()
        queue.start()
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        queue.state.in_flight = [{"tip": tip, "base": base}]
        queue.state.arrivals = {("a", a): now, ("old", old): now}
        queue._settle_in_flight(int(self.clock()))
        self.assertIsNone(entry(self.store, "proj", "old").last_landed)
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, tip))

    def test_holds_a_killed_run_left_are_released_by_the_first_runner(self) -> None:
        base = git(self.gate, "rev-parse", "origin/main")
        stale = f"refs/landing/hold/gate-test/{int(self.clock()) - 100}-{int(self.clock()) + 100}"
        git(self.gate, "push", "--quiet", "origin", f"{base}:{stale}")
        self.branch("a")
        queue = self.queue()
        queue.start()
        queue.round()
        self.assertNotIn(stale, git(self.origin, "for-each-ref", "refs/landing/hold/"))

    def test_private_store_refs_a_killed_run_left_are_pruned(self) -> None:
        stale = (f"refs/landing-queue/store/unknown-unknown-1-1-{int(time.time()) - 3 * 86400}"
                 f"-{'0' * 32}")
        git(self.records, "update-ref", stale, git(self.records, "rev-parse", "HEAD"))
        queue = self.queue()
        queue.start()
        self.assertEqual(git(self.records, "for-each-ref", stale), "")

    def test_a_restart_keeps_the_status_record_s_recent_landings(self) -> None:
        self.branch("a")
        first = self.queue()
        first.start()
        first.round()
        first.stop()
        self.branch("b", {"BAD": "x"})
        second = self.queue()
        second.start()
        second.round()
        record = read_status(self.store, "proj")
        self.assertEqual([item["branch"] for item in record["landed"]], ["a"])
        self.assertEqual([item["branch"] for item in record["bounces"]], ["b"])

    def test_a_takeover_records_the_batches_the_last_holder_had_in_flight(self) -> None:
        # The primary pushed a's batch and died before recording it; the
        # standby takes over and records it from the status record.
        a = self.branch("a")
        primary = self.queue(LANDING_INSTANCE="gate@primary",
                             LANDING_STATE_DIR=str(self.root / "state-primary"))
        primary.start()
        with mock.patch.object(run_module, "report_round", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                primary.round()
        tip = self.origin_main()
        self.assertIn(tip, [b["tip"] for b in read_status(self.store, "proj")["in_flight"]])
        self.clock.now += 1900  # its lease expires
        standby = self.queue(LANDING_INSTANCE="gate@standby", LANDING_ROLE="standby",
                             LANDING_STATE_DIR=str(self.root / "state-standby"))
        standby.start()
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, tip))

    def test_a_retried_settle_keeps_the_newer_landing(self) -> None:
        a1 = self.branch("a")
        self.branch("b")
        queue = self.queue()
        queue.start()
        real = report_module.record_landing

        def broken_b(store, repo, branch, *rest, **kwargs):
            if branch == "b":
                raise report_module.RegistryError("proj b cannot be written")
            return real(store, repo, branch, *rest, **kwargs)

        with mock.patch.object(report_module, "record_landing", broken_b):
            queue.round()  # a and b land; b's record fails: the batch stays in flight
            self.assertEqual(entry(self.store, "proj", "a").last_landed[0], a1)
            # a pushes a new snapshot, which lands in the next round.
            git(self.seed, "switch", "--quiet", "a")
            git(self.seed, "fetch", "--quiet", "origin")
            git(self.seed, "merge", "--quiet", "--no-edit", "origin/main")
            (self.seed / "a2.txt").write_text("a2\n")
            git(self.seed, "add", "a2.txt")
            git(self.seed, "commit", "--quiet", "-m", "a2")
            git(self.seed, "push", "--quiet", "origin", "a")
            git(self.seed, "switch", "--quiet", "main")
            a2 = git(self.seed, "rev-parse", "a")
            queue.round()
            self.assertEqual(entry(self.store, "proj", "a").last_landed[0], a2,
                             "\n".join(self.logged[-25:]) + repr(self.deliveries()))
            queue.round()  # the settle retries the first batch
        self.assertEqual(entry(self.store, "proj", "a").last_landed[0], a2,
                         "the retried settle recorded a's older landing over its newer one")
        notices = [d[1] for d in self.deliveries() if d[0] == "host:a" and " landed on " in d[1]]
        self.assertEqual(len(notices), 2, notices)


class AbstractSocketTest(unittest.TestCase):
    def test_sd_notify_reaches_an_abstract_socket(self) -> None:
        name = f"landing-queue-test-{os.getpid()}-{time.monotonic_ns()}"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        server.bind("\0" + name)
        self.addCleanup(server.close)
        self.assertTrue(sd_notify("READY=1", {"NOTIFY_SOCKET": "@" + name}))
        self.assertEqual(server.recv(100), b"READY=1")


class UnitWhitespaceTest(unittest.TestCase):
    def test_trailing_spaces_and_line_endings_are_not_differences(self) -> None:
        import tempfile
        template = Path(__file__).resolve().parent.parent / "deploy" / "landing-queue@.service"
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            installed = Path(tmp) / "unit"
            installed.write_text("\r\n".join(line + "  " for line in
                                              template.read_text().split("\n")))
            check_unit(installed, template)


if __name__ == "__main__":
    unittest.main()


class StartCheckTest(LoopFixture):
    """The queue refuses to start on a gate remote that breaks the remote
    rule: relative submodule urls inherit its scheme, so a break there
    would otherwise surface only at batch time."""

    def test_a_non_conforming_remote_refuses_the_start(self) -> None:
        for url in ("ssh://h.example/org/proj.git", "git://h.example/org/proj.git",
                    "https://user:pw@h.example/org/proj.git"):
            with self.subTest(url=url):
                git(self.gate, "remote", "set-url", "origin", url)
                with self.assertRaises(ConfigError) as caught:
                    self.queue().start()
                self.assertIn("remote", str(caught.exception))
                self.assertNotIn("pw", str(caught.exception))


class FileRemoteStartTest(LoopFixture):
    """A file:// gate remote is allowed (the operator chose it), but only
    out of the gate user's reach, judged without following links."""

    def test_a_gate_writable_remote_refuses_the_start(self) -> None:
        moved = self.root / "open" / "proj.git"
        moved.parent.mkdir()
        os.rename(self.origin, moved)
        moved.parent.chmod(0o777)
        git(self.gate, "remote", "set-url", "origin", moved.as_uri())
        with self.assertRaises(ConfigError) as caught:
            self.queue().start()
        self.assertIn("writable by the gate user", str(caught.exception))

    def test_a_remote_through_a_link_refuses_the_start(self) -> None:
        link = self.root / "via-link"
        link.symlink_to(self.origin.parent)
        git(self.gate, "remote", "set-url", "origin", (link / self.origin.name).as_uri())
        with self.assertRaises(ConfigError) as caught:
            self.queue().start()
        self.assertIn("symbolic link", str(caught.exception))


class QueueConfigPostponementLogTest(LoopFixture):
    """A relative submodule url under the file:// gate remote, while
    submodule file urls are off (the queue never turns them on), is the
    queue's own configuration: postponed, and logged the round it starts
    with the conflict named."""

    def test_the_round_logs_the_conflict(self) -> None:
        sub = self.scratch.origin("sub")
        published = git(self.scratch.seed("sub"), "rev-parse", "main")
        git(self.seed, "switch", "--quiet", "-C", "rel", "main")
        (self.seed / ".gitmodules").write_text(
            '[submodule "sub"]\n\tpath = sub\n\turl = ../sub.git\n')
        git(self.seed, "add", ".gitmodules")
        git(self.seed, "update-index", "--add", "--cacheinfo", f"160000,{published},sub")
        git(self.seed, "commit", "--quiet", "-m", "relative submodule")
        git(self.seed, "push", "--quiet", "--force", "origin", "rel")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "rel", session="host:rel", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))
        self.assertTrue(sub.exists())
        queue = self.queue()
        queue.start()
        logged = len(self.logged)
        queue.round()
        lines = [line for line in self.logged[logged:]
                 if "postponed by the queue's own configuration" in line]
        self.assertEqual(len(lines), 1, self.logged[logged:])
        self.assertIn("submodule file urls are off", lines[0])
        self.assertIn("rel at", lines[0])
        # And the land status says what the queue waits on.
        self.assertTrue(any("submodule file urls are off" in notice
                            for notice in queue._status["queue_config"]), queue._status)
        # Once, the round it starts: the next round, still postponed, logs
        # nothing new (the hour's alert follows if it does not clear).
        self.clock.now += 60
        logged = len(self.logged)
        queue.round()
        self.assertFalse(any("postponed by the queue's own configuration" in line
                             for line in self.logged[logged:]), self.logged[logged:])


class HooksCheckSwitchTest(LoopFixture):
    """Without a managed-hooks manifest the hooks check is off, and the
    queue says so at start and in its status; a bad manifest refuses."""

    def test_off_is_announced_at_start_and_in_status(self) -> None:
        queue = self.queue()
        queue.start()
        self.assertTrue(any("hooks-directory check is OFF" in line for line in self.logged),
                        self.logged)
        self.assertIn("OFF", queue._status["hooks_check"])

    def test_a_manifest_turns_it_on_and_reaches_the_step(self) -> None:
        manifest = self.root / "managed-hooks"
        manifest.write_text("product pre-push " + "a" * 64 + "\n")
        queue = self.queue_with(managed_hooks=manifest)
        queue.start()
        self.assertEqual(queue._status["hooks_check"], f"on: {manifest}")
        self.assertFalse(any("check is OFF" in line for line in self.logged))
        self.assertEqual(queue.store.managed_hooks, queue.manifest)
        # Both fetches into the gate checkout carry it.
        self.assertIs(queue._fetch_tips.keywords["managed_hooks"], queue.manifest)
        self.assertIs(queue._fetch_commits.keywords["managed_hooks"], queue.manifest)
        from landing_queue.plugin import load_plugin
        git(self.gate, "fetch", "--quiet", "origin")
        plugin = load_plugin(self.gate, git(self.gate, "rev-parse", "origin/main"))
        runner = queue._runner(plugin)
        runner._scratch = self.root / "scratch"  # set by a run; the argv names it
        argv = runner._step_argv("a" * 40, "b" * 40, "u", self.root / "s", self.root / "l")
        self.assertEqual(argv[argv.index("--managed-hooks") + 1], str(manifest))
        # And the step names the queue's store to its push (always).
        self.assertEqual(argv[argv.index("--store") + 1], str(queue.config.store))

    def test_a_round_fetches_no_tip_into_a_checkout_failing_the_manifest(self) -> None:
        # The manifest lists a hook the gate checkout does not have, so the
        # round's fetch refuses before any candidate tip reaches it.
        from landing_queue.collect import TIPS_NAMESPACE

        import hashlib

        self.branch("a")
        # The store's clone passes (its hooks, as they are), so only the
        # gate checkout fails: a check that refused at the store first
        # would leave the round's fetch untested.
        hooks = Path(git(self.records, "rev-parse", "--path-format=absolute", "--git-path",
                         "hooks"))
        lines = [f"store {path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
                 for path in sorted(hooks.iterdir())
                 if path.is_file() and os.access(path, os.X_OK)]
        manifest = self.root / "managed-hooks"
        manifest.write_text("".join(lines) + "product pre-push " + "a" * 64 + "\n")
        queue = self.queue_with(managed_hooks=manifest)
        queue.start()
        before = self.origin_main()
        logged = len(self.logged)
        queue.round()
        self.assertEqual(self.origin_main(), before)
        refs = git(self.gate, "for-each-ref", "--format=%(refname)", TIPS_NAMESPACE)
        self.assertEqual(refs, "")
        self.assertTrue(any("gate checkout is not as the queue left it" in line
                            for line in self.logged[logged:]), self.logged[logged:])

    def test_a_malformed_manifest_refuses(self) -> None:
        manifest = self.root / "managed-hooks"
        manifest.write_text("product evil-hook " + "a" * 64 + "\n")
        with self.assertRaises(ConfigError):
            self.queue_with(managed_hooks=manifest)


class HoldPushNamesTheStoreTest(LoopFixture):
    """The queue's hold keeper names the queue's store on its pushes.

    gitcmd.run in the hold module is wrapped by a spy (the one mock here):
    the hold's hooks are a verified copy the test does not replace, so the
    environment is observed at the call instead.
    """

    def test_the_hold_push_carries_landing_store(self) -> None:
        from unittest import mock

        from landing_queue import gitcmd, hold

        envs = []
        real = gitcmd.run

        def spy(cwd, *args, **kwargs):
            if "push" in args:
                envs.append(dict(kwargs.get("extra_env") or {}))
            return real(cwd, *args, **kwargs)

        self.branch("a")
        queue = self.queue()
        queue.start()
        with mock.patch.object(hold.gitcmd, "run", spy):
            queue.round()
        self.assertTrue(envs, "no hold push was seen")
        for env in envs:
            envcheck.assert_variable(self, env, "LANDING_STORE", str(queue.config.store))


PINNED = """[user]
\tname = Landing Queue
\temail = queue@example.invalid
\tsigningkey = /var/lib/landing-queue/.ssh/signing/id_ed25519
[commit]
\tgpgsign = true
[gpg]
\tformat = ssh
[gpg "ssh"]
\tprogram = /nix/store/0123456789abcdfghijklmnpqrsvwxyz-openssh-9.9/bin/ssh-keygen
"""


#: The root install check a switch-on unit runs before the queue.
PINNED_PYTHON = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-python3-3.12.8/bin/python3"
#: The root install check's argv, as a switch-on unit must run it.
GOOD_PRE_ARGV = [PINNED_PYTHON, "-I", "-S", "/var/lib/landing-queue-root/installcheck.py",
                 "verify-install", "--install-record-sha256", "e" * 64]


def systemd_pre(*entries: tuple[str, list[str], list[str]]) -> str:
    """systemd's bus view of ExecStartPreEx (busctl --json=short), one
    ``(path, argv, flags)`` per entry."""
    return json.dumps({"type": "a(sasasttttuii)",
                       "data": [[path, argv, flags, 0, 0, 0, 0, 0, 0, 0]
                                for path, argv, flags in entries]})


#: systemd's view of a good root install check.
GOOD_SYSTEMD_PRE = systemd_pre((PINNED_PYTHON, GOOD_PRE_ARGV, ["privileged"]))
#: systemd's view of a unit that loads no instance file.
NO_ENVIRONMENT_FILES = json.dumps({"type": "a(sb)", "data": []})
#: The queue's own unit, and the root unit that checks its install.
OWN_UNIT = "landing-queue@gate.service"
CHECK_UNIT = "landing-queue-install-check@gate.service"
#: The install check's store copy, as the root unit runs it.
STORE_CHECK = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-landing-queue/installcheck.py"
#: How a switch-on unit starts the queue.
RUN_ARGV = [PINNED_PYTHON, "-s", "-P", "-m", "landing_queue.cli", "run"]
#: The queue unit's commands other than ExecStart=, as systemd's bus names them.
OTHER_COMMANDS = ("ExecConditionEx", "ExecStartPreEx", "ExecStartPostEx", "ExecReloadEx",
                  "ExecStopEx", "ExecStopPostEx")
#: The template check, as the switch-on drop-in gives it again.
CHECK_UNIT_ARGV = [PINNED_PYTHON, "-s", "-P", "-m", "landing_queue.cli", "check-unit",
                   "--template", "/var/lib/landing-queue-root/install/deploy/landing-queue@.service"]


def check_argv(install, instance_files=()) -> list[str]:
    """The install check's argv, as the root unit must run it."""
    argv = [PINNED_PYTHON, "-I", "-S", STORE_CHECK, "verify-install", "--install", str(install),
            "--record", "/etc/landing-queue/install.record",
            "--install-record-sha256", "e" * 64, "--work-root", "/var/lib/landing-queue-root/work",
            "--git", "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-git-2.47/bin/git"]
    for path in instance_files:
        argv += ["--instance-file", str(path)]
    return argv


class FakeSystemd:
    """systemd's bus view of a switch-on deployment (busctl --json=short):
    the queue's unit, and the root unit that checks its install, as they
    must be; a test changes one property through ``set``."""

    def __init__(self, queue, fragment: Path) -> None:
        self.queue = queue
        #: The install the check unit names; None: the queue's own.
        self.install: Path | None = None
        self.fragment = fragment
        self.instance_files: list[Path] = []
        self.overrides: dict[tuple[str, str], str] = {}
        self.asked: list[tuple[str, str, str]] = []

    @staticmethod
    def entries(*entries) -> tuple[str, list]:
        return "a(sasasttttuii)", [[path, argv, flags, 0, 0, 0, 0, 0, 0, 0]
                                   for path, argv, flags in entries]

    def table(self) -> dict:
        check = check_argv(self.install or self.queue.install_dir, self.instance_files)
        return {
            (OWN_UNIT, "EnvironmentFiles"): ("a(sb)", [[str(p), False]
                                                       for p in self.instance_files]),
            **{(OWN_UNIT, prop): self.entries() for prop in OTHER_COMMANDS},
            (OWN_UNIT, "WorkingDirectory"): ("s", "/"),
            # The queue's previous stop, and its main process's start.
            (OWN_UNIT, "InactiveEnterTimestampMonotonic"): ("t", 1_000),
            (OWN_UNIT, "ActiveExitTimestampMonotonic"): ("t", 900),
            (OWN_UNIT, "ExecMainStartTimestampMonotonic"): ("t", 5_000),
            # The check's last run: after that stop, done before the start.
            (CHECK_UNIT, "ConditionResult"): ("b", True),
            (CHECK_UNIT, "Result"): ("s", "success"),
            (CHECK_UNIT, "ExecMainCode"): ("i", 1),
            (CHECK_UNIT, "ExecMainStatus"): ("i", 0),
            (CHECK_UNIT, "ExecMainStartTimestampMonotonic"): ("t", 2_000),
            (CHECK_UNIT, "ExecMainExitTimestampMonotonic"): ("t", 3_000),
            (OWN_UNIT, "Requires"): ("as", ["sysinit.target", CHECK_UNIT]),
            (OWN_UNIT, "After"): ("as", ["network.target", CHECK_UNIT]),
            (OWN_UNIT, "ExecStartEx"): self.entries((PINNED_PYTHON, [*RUN_ARGV, "--once"], [])),
            (CHECK_UNIT, "LoadState"): ("s", "loaded"),
            (CHECK_UNIT, "FragmentPath"): ("s", str(self.fragment)),
            (CHECK_UNIT, "DropInPaths"): ("as", []),
            (CHECK_UNIT, "Type"): ("s", "oneshot"),
            (CHECK_UNIT, "RemainAfterExit"): ("b", False),
            (CHECK_UNIT, "User"): ("s", ""),
            (CHECK_UNIT, "Group"): ("s", ""),
            (CHECK_UNIT, "DynamicUser"): ("b", False),
            (CHECK_UNIT, "EnvironmentFiles"): ("a(sb)", []),
            (CHECK_UNIT, "Environment"): ("as", []),
            (CHECK_UNIT, "PassEnvironment"): ("as", []),
            (CHECK_UNIT, "ExecStartPreEx"): self.entries(),
            (CHECK_UNIT, "ExecStartPostEx"): self.entries(),
            (CHECK_UNIT, "ExecStopEx"): self.entries(),
            (CHECK_UNIT, "ExecStopPostEx"): self.entries(),
            (CHECK_UNIT, "ExecStartEx"): self.entries((PINNED_PYTHON, check, [])),
        }

    def get(self, unit: str, interface: str, prop: str) -> str:
        self.asked.append((unit, interface, prop))
        if (unit, prop) in self.overrides:
            return self.overrides[(unit, prop)]
        signature, data = self.table()[(unit, prop)]
        return json.dumps({"type": signature, "data": data})

    def set(self, unit: str, prop: str, signature: str, data) -> None:
        self.overrides[(unit, prop)] = json.dumps({"type": signature, "data": data})


def wire_systemd(queue, pinned_dir: Path) -> FakeSystemd:
    """Give a switch-on queue its systemd: a good root install-check unit
    (its file the test's own, standing in for root's) that runs the
    install check this install carries."""
    import dataclasses

    fragment = pinned_dir / "landing-queue-install-check@.service"
    fragment.write_text("[Service]\nType=oneshot\n")
    fragment.chmod(0o644)
    fake = FakeSystemd(queue, fragment)
    queue.systemd_get = fake.get
    queue.own_unit = lambda: OWN_UNIT
    queue.safe_path = True
    source = queue.install_check_source
    queue.read_install_check = (lambda path: source.read_bytes() if str(path) == STORE_CHECK
                                else b"another program")
    queue.config = dataclasses.replace(queue.config, install_check_unit=CHECK_UNIT)
    queue.fake_systemd = fake
    return fake


VERIFY_INSTALL_PRE = ("ExecStartPre=+" + PINNED_PYTHON + " -I -S /var/lib/landing-queue-root/"
                      "installcheck.py verify-install --install-record-sha256 " + "e" * 64 + "\n")


class PinnedGitConfigStartTest(LoopFixture):
    """--pinned-git-config is read at start as a trusted file and checked
    against its key list. The test user stands in for root as the owner,
    and the group lookup is given (the queue user as its sole member),
    since tests cannot make root-owned files or groups."""

    def setUp(self) -> None:
        super().setUp()
        import grp
        import hashlib
        import pwd

        from landing_queue import gitcmd

        # A pinned queue pins this process's git; never past the test.
        self.addCleanup(gitcmd.unpin_global)
        self.me = pwd.getpwuid(os.getuid()).pw_name
        self.pinned_dir = self.root / "pinned"
        self.pinned_dir.mkdir(mode=0o755)
        self.pinned = self.pinned_dir / "gitconfig"
        # A throwaway signing key and the real ssh-keygen, by its store path.
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        self.key = keys / "queue"
        keygen = os.path.realpath(shutil.which("ssh-keygen"))
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        self.key_sha = hashlib.sha256(
            Path(f"{self.key}.pub").read_bytes().split()[1]).hexdigest()
        self.pinned_text = (PINNED.replace("/var/lib/landing-queue/.ssh/signing/id_ed25519",
                                           str(self.key))
                            .replace("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-openssh-9.9"
                                     "/bin/ssh-keygen", keygen))
        self.pinned.write_text(self.pinned_text)
        self.pinned.chmod(0o644)
        self.digest = hashlib.sha256(self.pinned_text.encode()).hexdigest()
        self.members = {self.me}

    def pinned_queue(self, path=None, digest=None) -> Queue:
        import dataclasses

        queue = self.queue()
        # The switch on needs its installed unit: one giving these flags.
        unit = self.pinned_dir / "installed-landing-queue@.service"
        unit.write_text("[Service]\n"
                        "ExecStart=/usr/bin/env /p/python -m landing_queue.cli run "
                        f"--pinned-git-config {path or self.pinned} "
                        f"--pinned-git-config-sha256 {digest or self.digest} "
                        f"--signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}\n")
        unit.chmod(0o644)
        queue.config = dataclasses.replace(
            queue.config, pinned_git_config=path or self.pinned,
            pinned_git_config_sha256=digest or self.digest, signing_key_sha256=self.key_sha,
            unit_file=unit)
        queue.trusted_owners = (0, os.getuid())
        queue.trusted_group = os.getgid()
        # The switch's parts are tested before the queue-side push exists.
        queue.switch_on_supported = True
        # As a unit runs it (python -s): the test runner itself loads the
        # user site, which a switch-on queue refuses.
        queue.user_site_enabled = False
        # The access probe, through the root runner: every path closed.
        queue.gate_probe = lambda: (probe_verdict("passed"), "")
        queue.gate_canary = lambda: (probe_verdict("passed", "canary"), "")
        # The queue push's hooks, real but for sudo (test_pushhooks).
        from test_pushhooks import push_hooks_running

        queue.push_hooks = push_hooks_running(self.root, "cat >/dev/null\nexit 0\n")
        # A clean install of the test's own, so the test never depends on
        # the modes of the checkout it runs from.
        install = self.root / "clean-install"
        install.mkdir(exist_ok=True)
        queue.install_dir = install
        # What systemd would do: the good root install-check unit, no
        # instance file.
        wire_systemd(queue, self.pinned_dir)
        return queue

    def test_the_pinned_config_passes(self) -> None:
        queue = self.pinned_queue()
        queue.start()
        self.assertEqual(queue.pinned_settings["gpg.format"], "ssh")

    def test_the_signer_is_built_only_with_the_pin(self) -> None:
        off = self.queue()
        off.start()
        self.assertIsNone(off.signer)
        self.assertIsNone(off.store.signer)
        on = self.pinned_queue()
        on.start()
        self.assertEqual(on.signer.key, self.key)
        self.assertIs(on.store.signer, on.signer)

    def test_the_signer_reaches_the_step_and_the_batch(self) -> None:
        # land is wrapped by a spy (the one mock here) to see the signer it
        # is given; the signing itself is tested with real git elsewhere.
        from unittest import mock

        from landing_queue import run as run_module
        from landing_queue.plugin import load_plugin

        queue = self.pinned_queue()
        queue.start()
        git(self.gate, "fetch", "--quiet", "origin")
        runner = queue._runner(load_plugin(self.gate, git(self.gate, "rev-parse", "origin/main")))
        runner._scratch = self.root / "scratch"
        argv = runner._step_argv("a" * 40, "b" * 40, "u", self.root / "s", self.root / "l")
        self.assertEqual(argv[argv.index("--signing-key") + 1], str(self.key))
        self.assertEqual(argv[argv.index("--signing-key-sha256") + 1], self.key_sha)
        seen = []
        real = run_module.land

        def spy(*args, **kwargs):
            seen.append(kwargs.get("signer"))
            return real(*args, **kwargs)

        self.branch("a")
        with mock.patch.object(run_module, "land", spy):
            queue.round()
        self.assertTrue(seen)
        self.assertTrue(all(signer is queue.signer for signer in seen))

    def built_push_hooks_queue(self, digest: str | None = "f" * 64,
                               chain: dict | None = None, unit_chain: str | None = None
                               ) -> Queue:
        """A switch-on queue that builds its push hooks from run's flags:
        the runner's launcher and exchange, and --managed-hook-sha256. The
        system's sh and env are the test host's."""
        import dataclasses

        queue = self.pinned_queue()
        queue.push_hooks = None
        exchange = self.root / "exchange"
        for name, mode in (("chain", 0o750), ("queue-hooks", 0o700)):
            (exchange / name).mkdir(parents=True, exist_ok=True)
            (exchange / name).chmod(mode)
        from chainfixture import BUILD_FILE, FILES, FLAGS, VARIABLE

        if chain is None:
            chain = {"chain_files": ",".join(FILES), "chain_build_file": BUILD_FILE,
                     "chain_build_variable": VARIABLE}
        queue.config = dataclasses.replace(
            queue.config, gate_runner=Path("/var/lib/landing-queue-root/bin/gaterun"),
            gate_exchange=exchange, managed_hook_sha256=digest, **chain)
        # The installed unit gives the same flags.
        unit = queue.config.unit_file
        flags = f" --gate-runner /var/lib/landing-queue-root/bin/gaterun --gate-exchange {exchange}"
        if digest is not None:
            flags += f" --managed-hook-sha256 {digest}"
        flags += FLAGS if unit_chain is None else unit_chain
        unit.write_text(unit.read_text().rstrip("\n") + flags + "\n")
        queue.system_sh = Path(shutil.which("sh"))
        queue.system_env = Path(shutil.which("env"))
        queue.sudo_path = lambda: Path("/run/wrappers/bin/sudo")
        return queue

    def test_the_switch_on_needs_the_chain_copy_s_pin(self) -> None:
        for digest in (None, "F" * 64, "f" * 63, "not hex"):
            with self.subTest(digest=digest):
                queue = self.built_push_hooks_queue(digest)
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                self.assertIn("--managed-hook-sha256", str(caught.exception))
                self.assertIsNone(queue.push_hooks)

    def test_the_switch_on_needs_each_chain_flag(self) -> None:
        # Missing on both the command line and the unit: the drift check
        # passes (both None), and building the push hooks refuses.
        from chainfixture import BUILD_FILE, FILES, VARIABLE

        full = {"chain_files": ",".join(FILES), "chain_build_file": BUILD_FILE,
                "chain_build_variable": VARIABLE}
        for key, flag in (("chain_files", "--chain-files"),
                          ("chain_build_file", "--chain-build-file"),
                          ("chain_build_variable", "--chain-build-variable")):
            with self.subTest(flag=flag):
                chain = {**full, key: None}
                unit_chain = "".join(f" --{name.replace('_', '-')} {value}"
                                     for name, value in chain.items() if value is not None)
                queue = self.built_push_hooks_queue(chain=chain, unit_chain=unit_chain)
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                self.assertIn(f"{flag} is not given", str(caught.exception))
                self.assertIsNone(queue.push_hooks)

    def test_an_empty_chain_list_refuses_the_start(self) -> None:
        from chainfixture import BUILD_FILE, VARIABLE

        chain = {"chain_files": "", "chain_build_file": BUILD_FILE,
                 "chain_build_variable": VARIABLE}
        queue = self.built_push_hooks_queue(
            chain=chain, unit_chain=f" --chain-files '' --chain-build-file {BUILD_FILE}"
                                    f" --chain-build-variable {VARIABLE}")
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("--chain-files", str(caught.exception))

    def test_each_chain_flag_is_compared_with_the_unit_s(self) -> None:
        # In PINNED_FLAGS: a running value other than the unit's refuses.
        from chainfixture import FLAGS

        for flag in ("--chain-files", "--chain-build-file", "--chain-build-variable"):
            with self.subTest(flag=flag):
                self.assertIn(flag, Queue.PINNED_FLAGS)
                words = FLAGS.split()
                at = words.index(flag)
                words[at + 1] = words[at + 1] + "x"
                queue = self.built_push_hooks_queue(unit_chain=" " + " ".join(words))
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                self.assertIn(f"{flag} is", str(caught.exception))
                self.assertIn("in the installed unit", str(caught.exception))

    def test_a_chain_flag_twice_on_the_unit_s_run_line_refuses(self) -> None:
        from chainfixture import FLAGS

        for flag in ("--chain-files", "--chain-build-file", "--chain-build-variable"):
            with self.subTest(flag=flag):
                words = FLAGS.split()
                at = words.index(flag)
                queue = self.built_push_hooks_queue(
                    unit_chain=" " + " ".join(words + words[at:at + 2]))
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                self.assertIn(f"{flag} is given more than once", str(caught.exception))

    def test_the_push_hooks_are_built_from_run_s_flags(self) -> None:
        queue = self.built_push_hooks_queue()
        queue.start()
        hooks = queue.push_hooks
        exchange = self.root / "exchange"
        self.assertEqual((hooks.chain, hooks.wrappers), (exchange / "chain",
                                                         exchange / "queue-hooks"))
        self.assertEqual(hooks.chain_sha256, "f" * 64)
        self.assertEqual(hooks.caller.launcher, Path("/var/lib/landing-queue-root/bin/gaterun"))
        self.assertEqual(hooks.caller.state_dir, queue.config.state_dir)
        self.assertEqual(hooks.sudo, Path("/run/wrappers/bin/sudo"))
        from chainfixture import SPEC

        self.assertEqual(hooks.spec, SPEC)

    def test_push_hook_directories_not_as_the_operator_made_them_refuse_the_start(self) -> None:
        for name, mode in (("chain", 0o770), ("queue-hooks", 0o750)):
            with self.subTest(directory=name):
                queue = self.built_push_hooks_queue()
                (self.root / "exchange" / name).chmod(mode)
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                self.assertIn(name, str(caught.exception))
                (self.root / "exchange" / name).chmod(0o750 if name == "chain" else 0o700)

    def test_a_wrapper_env_outside_the_store_refuses_the_start(self) -> None:
        queue = self.built_push_hooks_queue()
        queue.system_env = self.root / "env"
        (self.root / "env").write_text("#!/bin/sh\n")
        queue.require_store_env = True
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("/nix/store", str(caught.exception))

    def test_the_chain_copy_is_made_from_the_hold_repository_s_hooks(self) -> None:
        from landing_queue import pushhooks
        from landing_queue.plugin import load_plugin

        hooks_dir = Path(git(self.gate, "rev-parse", "--git-path", "hooks"))
        hooks_dir = hooks_dir if hooks_dir.is_absolute() else self.gate / hooks_dir
        hooks_dir.mkdir(exist_ok=True)
        from chainfixture import write_chain_hooks

        write_chain_hooks(hooks_dir, "#!/bin/sh\n# the checkout's pre-push\nexit 0\n")
        queue = self.pinned_queue()
        queue.start()
        chain = queue.push_hooks.chain
        (chain / "pre-push.stale").write_text("#!/bin/sh\n")
        git(self.gate, "fetch", "--quiet", "origin")
        queue._runner(load_plugin(self.gate, git(self.gate, "rev-parse", "origin/main")))
        from chainfixture import FILES, SPEC

        self.assertEqual(sorted(os.listdir(chain)), sorted(FILES))
        self.assertIn("the checkout's pre-push", (chain / "pre-push").read_text())
        # Its digest is what the operator pins; until it is, pushes refuse.
        self.assertNotEqual(pushhooks.chain_digest(chain, SPEC), queue.push_hooks.chain_sha256)
        self.assertIs(queue.runner.push_hooks, queue.push_hooks)

    def test_a_stopped_push_raises_an_alert(self) -> None:
        queue = self.pinned_queue()
        queue.start()
        queue.round()
        self.assertNotIn("push-hooks", queue.state.alerts)
        queue.push_hooks.halt = "abc landed, but the runner did not judge its hook passed"
        queue.round()
        self.assertIn("push-hooks", queue.state.alerts)

    def test_the_pin_without_the_key_sha_refuses(self) -> None:
        import dataclasses

        queue = self.pinned_queue()
        queue.config = dataclasses.replace(queue.config, signing_key_sha256=None)
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("--signing-key-sha256", str(caught.exception))

    def test_a_key_that_is_not_the_pinned_one_refuses(self) -> None:
        import dataclasses

        queue = self.pinned_queue()
        queue.config = dataclasses.replace(queue.config, signing_key_sha256="0" * 64)
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("signing key", str(caught.exception))

    def test_a_wrong_digest_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            self.pinned_queue(digest="0" * 64).start()
        self.assertIn("sha256", str(caught.exception))

    def test_a_symlinked_config_refuses(self) -> None:
        link = self.pinned_dir / "link"
        link.symlink_to(self.pinned)
        with self.assertRaises(ConfigError):
            self.pinned_queue(path=link).start()

    def test_another_group_or_mode_refuses(self) -> None:
        # Root's group and 0644, as the design fixes it: no group of its own.
        queue = self.pinned_queue()
        queue.trusted_group = os.getgid() + 1
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("group", str(caught.exception))
        self.pinned.chmod(0o640)
        with self.assertRaises(ConfigError) as caught:
            self.pinned_queue().start()
        self.assertIn("mode", str(caught.exception))

    def test_a_key_outside_the_list_refuses(self) -> None:
        import hashlib

        text = self.pinned_text + "[core]\n\tfsmonitor = /bin/true\n"
        self.pinned.chmod(0o644)
        self.pinned.write_text(text)
        with self.assertRaises(ConfigError) as caught:
            self.pinned_queue(digest=hashlib.sha256(text.encode()).hexdigest()).start()
        self.assertIn("core.fsmonitor", str(caught.exception))


class RunFlagsTest(unittest.TestCase):
    """The pin comes only from the unit's argv, both flags together."""

    def test_both_flags_parse(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--pinned-git-config", "/etc/q/gitconfig",
                                         "--pinned-git-config-sha256", "a" * 64])
        self.assertEqual(args.pinned_git_config, Path("/etc/q/gitconfig"))
        self.assertEqual(args.pinned_git_config_sha256, "a" * 64)

    def test_one_without_the_other_is_refused(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--pinned-git-config", "/etc/q/gitconfig"])
        with self.assertRaises(cli.CliError):
            cli._pinned(args)

    def test_run_puts_the_argv_pin_on_the_config(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--pinned-git-config", "/etc/q/gitconfig",
                                         "--pinned-git-config-sha256", "a" * 64])
        config = cli.run_config(args, self.env_minimal())
        self.assertEqual((config.pinned_git_config, config.pinned_git_config_sha256),
                         (Path("/etc/q/gitconfig"), "a" * 64))

    def test_the_environment_refuses_it(self) -> None:
        # Never read from the environment, and never ignored there either.
        with self.assertRaises(ConfigError):
            InstanceConfig.from_env({**self.env_minimal(),
                                     "LANDING_PINNED_GIT_CONFIG": "/etc/q/gitconfig"})

    def env_minimal(self) -> dict[str, str]:
        return {"LANDING_CHECKOUT": "/c", "LANDING_STORE": "/s", "LANDING_STATE_DIR": "/d",
                "LANDING_REPO": "proj", "LANDING_INSTANCE": "gate@t"}


class FlagDriftTest(PinnedGitConfigStartTest):
    """The running pin must be the one the installed unit gives: a drifted
    install cannot run quietly without the check it should have."""

    def unit(self, flags: str, install_check: bool | None = None) -> Path:
        unit = self.pinned_dir / "landing-queue@gate.service"
        # A switch-on unit (one giving the pin, here or in a drop-in) runs the
        # root install check.
        # A switch-on unit's install check is a unit of its own (systemd's
        # view gives it); one here is for the switch-off refusal.
        pre = VERIFY_INSTALL_PRE if install_check else ""
        unit.write_text("[Service]\n" + pre + "ExecStart=/usr/bin/env PYTHONPATH=/p/src "
                        f"/p/python -m landing_queue.cli run {flags}\n")
        unit.chmod(0o644)
        return unit

    def drift_queue(self, unit: Path) -> Queue:
        import dataclasses

        queue = self.pinned_queue()
        queue.config = dataclasses.replace(queue.config, unit_file=unit)
        return queue

    def test_matching_flags_pass(self) -> None:
        unit = self.unit(f"--pinned-git-config {self.pinned} "
                         f"--pinned-git-config-sha256 {self.digest} --signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}")
        self.drift_queue(unit).start()

    def test_a_different_digest_in_the_unit_refuses(self) -> None:
        unit = self.unit(f"--pinned-git-config {self.pinned} --pinned-git-config-sha256 {'b' * 64}")
        with self.assertRaises(ConfigError) as caught:
            self.drift_queue(unit).start()
        self.assertIn("--pinned-git-config-sha256", str(caught.exception))

    def test_a_unit_without_the_pin_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            self.drift_queue(self.unit("")).start()
        self.assertIn("--pinned-git-config", str(caught.exception))

    def test_a_pin_in_the_unit_but_not_running_refuses(self) -> None:
        import dataclasses

        unit = self.unit(f"--pinned-git-config {self.pinned} "
                         f"--pinned-git-config-sha256 {self.digest} --signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}")
        queue = self.drift_queue(unit)
        # Running with no pin at all (no pin, no key sha), so the refusal can
        # only be the drift between the unit and the running flags.
        queue.config = dataclasses.replace(queue.config, pinned_git_config=None,
                                           pinned_git_config_sha256=None,
                                           signing_key_sha256=None)
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("in the installed unit", str(caught.exception))

    def test_a_writable_unit_file_refuses(self) -> None:
        unit = self.unit(f"--pinned-git-config {self.pinned} "
                         f"--pinned-git-config-sha256 {self.digest} --signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}")
        unit.chmod(0o666)
        with self.assertRaises(ConfigError) as caught:
            self.drift_queue(unit).start()
        self.assertIn("writable", str(caught.exception))


class SecurityFlagSourceTest(LoopFixture):
    """Security flags come only from the unit's argv: one found in the
    instance file or the environment refuses the start, never ignored."""

    def test_each_security_flag_in_the_environment_refuses(self) -> None:
        for name in ("LANDING_MANAGED_HOOKS", "LANDING_PINNED_GIT_CONFIG",
                     "LANDING_PINNED_GIT_CONFIG_SHA256", "LANDING_SIGNING_KEY_SHA256"):
            with self.subTest(variable=name), self.assertRaises(ConfigError) as caught:
                InstanceConfig.from_env({**self.env, name: "/etc/q/x"})
            self.assertIn(name, str(caught.exception))

    def test_each_gate_switch_flag_in_the_environment_refuses(self) -> None:
        names = ("LANDING_GATE_USER", "LANDING_GATE_RUNNER", "LANDING_GATE_EXCHANGE",
                 "LANDING_GATE_RUN_CONFIG", "LANDING_GATE_RUN_CONFIG_SHA256",
                 "LAND_QUEUE_GATE_USER", "LAND_QUEUE_GATE_ROOT", "LAND_QUEUE_EXCHANGE")
        for name in names:
            with self.subTest(variable=name), self.assertRaises(ConfigError) as caught:
                InstanceConfig.from_env({**self.env, name: "/etc/q/x"})
            self.assertIn(name, str(caught.exception))
        # The list is exact: the acceptance tests' variable reaches the
        # queues they start and must not refuse them.
        InstanceConfig.from_env({**self.env, "LAND_QUEUE_GATE_USER_ACCEPTANCE": "lq-gate"})

    def test_managed_hooks_comes_from_run_s_argv(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--managed-hooks", "/etc/q/hooks"])
        self.assertEqual(cli.run_config(args, self.env).managed_hooks, Path("/etc/q/hooks"))


class ManagedHooksDriftTest(FlagDriftTest):
    """--managed-hooks is drift-checked against the installed unit like the
    pin flags."""

    def hooks_queue(self, unit: Path) -> Queue:
        import dataclasses

        manifest = self.pinned_dir / "managed-hooks"
        manifest.write_text("product pre-push " + "a" * 64 + "\n")
        self.manifest = manifest
        queue = self.queue_with(managed_hooks=manifest, unit_file=unit)
        queue.config = dataclasses.replace(queue.config, pinned_git_config=self.pinned,
                                           pinned_git_config_sha256=self.digest,
                                           signing_key_sha256=self.key_sha)
        queue.trusted_owners = (0, os.getuid())
        queue.trusted_group = os.getgid()
        # The switch's parts are tested before the queue-side push exists.
        queue.switch_on_supported = True
        # As a unit runs it (python -s): the test runner itself loads the
        # user site, which a switch-on queue refuses.
        queue.user_site_enabled = False
        # The access probe, through the root runner: every path closed.
        queue.gate_probe = lambda: (probe_verdict("passed"), "")
        queue.gate_canary = lambda: (probe_verdict("passed", "canary"), "")
        # The queue push's hooks, real but for sudo (test_pushhooks).
        from test_pushhooks import push_hooks_running

        queue.push_hooks = push_hooks_running(self.root, "cat >/dev/null\nexit 0\n")
        # A clean install of the test's own, so the test never depends on
        # the modes of the checkout it runs from.
        install = self.root / "clean-install"
        install.mkdir(exist_ok=True)
        queue.install_dir = install
        # What systemd would do: the good root install-check unit, no
        # instance file.
        wire_systemd(queue, self.pinned_dir)
        return queue

    def pin_flags(self) -> str:
        return (f"--pinned-git-config {self.pinned} --pinned-git-config-sha256 {self.digest} "
                f"--signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}")

    def test_a_unit_without_managed_hooks_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            self.hooks_queue(self.unit(self.pin_flags())).start()
        self.assertIn("--managed-hooks", str(caught.exception))

    def test_a_different_manifest_in_the_unit_refuses(self) -> None:
        unit = self.unit(self.pin_flags() + " --managed-hooks /etc/q/other")
        with self.assertRaises(ConfigError) as caught:
            self.hooks_queue(unit).start()
        self.assertIn("--managed-hooks", str(caught.exception))

    def test_the_same_manifest_passes(self) -> None:
        unit = self.unit(self.pin_flags() + f" --managed-hooks {self.pinned_dir / 'managed-hooks'}")
        self.hooks_queue(unit).start()


class GateUserTest(LoopFixture):
    """run --gate-user <name>: the gate user's identity, by name, which the
    file:// reach checks judge against once the switch is on; off by
    default, and refused with the switch off, where gate code still runs
    as the queue user."""

    def test_off_by_default(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run"])
        self.assertIsNone(cli.run_config(args, self.env).gate_user)
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.gate_identity, TEST_GATE_IDENTITY)

    def test_run_takes_the_gate_user_from_argv(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--gate-user", "lq-gate"])
        self.assertEqual(cli.run_config(args, self.env).gate_user, "lq-gate")
        # Never from the environment, which a hand-started session sets:
        # there, either name refuses the start.
        args = cli._parser().parse_args(["run"])
        for name in ("LAND_QUEUE_GATE_USER", "LANDING_GATE_USER"):
            with self.subTest(variable=name):
                with self.assertRaises(cli.CliError) as caught:
                    cli.run_config(args, {**self.env, name: "lq-gate"})
                self.assertIn(name, str(caught.exception))

    def test_the_gate_user_needs_the_switch_on(self) -> None:
        # With the switch off, gate code runs as the queue user: judging a
        # file:// remote by another user would pass one the queue user, and
        # so the code it runs, can write. The origin here is this test's
        # (the queue user's) own, so a foreign gate identity would pass it.
        manifest = self.root / "managed-hooks"
        manifest.write_text("product pre-push " + "a" * 64 + "\n")
        queue = self.queue_with(gate_user="lq-gate", managed_hooks=manifest)
        # An identity unlike the one the queue was built with, so that
        # taking it before refusing would show.
        queue.user_lookup = lambda user: (65533, 65533, (4242,))
        self.assertNotEqual((65533, (4242,)), TEST_GATE_IDENTITY)
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("--gate-user", str(caught.exception))
        self.assertIn("--pinned-git-config", str(caught.exception))
        # The reach checks keep the identity the queue was built with.
        self.assertEqual(queue.gate_identity, TEST_GATE_IDENTITY)
        # Control: the same queue without --gate-user starts.
        self.queue_with(managed_hooks=manifest).start()

    def test_the_real_lookup_gives_uid_and_groups(self) -> None:
        import pwd

        from landing_queue import run as run_module

        entry = pwd.getpwuid(os.getuid())
        uid, gid, groups = run_module.gate_user_identity(entry.pw_name)
        self.assertEqual(uid, entry.pw_uid)
        self.assertEqual(gid, entry.pw_gid)
        self.assertIn(entry.pw_gid, groups)
        self.assertEqual(set(groups), set(os.getgrouplist(entry.pw_name, entry.pw_gid)))
        missing = "lq-no-such-user-" + "x" * 8
        with self.assertRaises(KeyError):
            run_module.gate_user_identity(missing)

    def test_the_real_group_lookup_gives_the_gid(self) -> None:
        import grp

        from landing_queue import run as run_module

        entry = grp.getgrgid(os.getgid())
        self.assertEqual(run_module.group_id(entry.gr_name), entry.gr_gid)
        with self.assertRaises(KeyError):
            run_module.group_id("lq-no-such-group-" + "x" * 8)



class GateUserDriftTest(ManagedHooksDriftTest):
    """With the switch on: --gate-user is drift-checked against the
    installed unit, needs the hooks check, must be the account of the root
    runner's configuration file (--gate-run-config), and makes the gate
    user the identity the file:// reach checks judge against."""

    GATE_ID = 65534

    def setUp(self) -> None:
        super().setUp()
        self.write_gate_run()

    def write_gate_run(self, **changes) -> None:
        """The root runner's configuration, as infra would install it (mode
        0444, in the pinned directory), naming lq-gate and this test's
        exchange; ``changes`` override its keys."""
        from test_gaterun import config_text

        values = {"gate_user": "lq-gate", "gate_group": "lq-gate", "gate_uid": self.GATE_ID,
                  "gate_gid": self.GATE_ID, "queue_uid": os.geteuid(),
                  "exchange": str(self.root / "exchange")}
        values.update(changes)
        self.gate_run = self.pinned_dir / "gate-run.toml"
        if self.gate_run.exists():
            self.gate_run.chmod(0o644)
        data = config_text(self.root, **values).encode()
        self.gate_run.write_bytes(data)
        self.gate_run.chmod(0o444)
        import hashlib

        self.gate_run_sha = hashlib.sha256(data).hexdigest()

    def gate_flags(self) -> str:
        return self.pin_flags() + f" --managed-hooks {self.pinned_dir / 'managed-hooks'}"

    def tie_flags(self) -> str:
        return (f" --gate-exchange {self.root / 'exchange'} --gate-run-config {self.gate_run}"
                f" --gate-run-config-sha256 {self.gate_run_sha}")

    def gate_user_queue(self, unit: Path, identity: tuple[int, tuple[int, ...]] = (65534, ()),
                        name: str = "lq-gate", gid: int = 65534,
                        groups: dict[str, int] | None = None) -> Queue:
        import dataclasses

        queue = self.hooks_queue(unit)
        queue.config = dataclasses.replace(queue.config, gate_user=name,
                                           gate_exchange=self.root / "exchange",
                                           gate_run_config=self.gate_run,
                                           gate_run_config_sha256=self.gate_run_sha)
        self.looked_up: list[str] = []
        known_groups = {"lq-gate": self.GATE_ID} if groups is None else groups

        def lookup(user: str) -> tuple[int, int, tuple[int, ...]]:
            self.looked_up.append(user)
            if user != "lq-gate":
                raise KeyError(user)
            return identity[0], gid, identity[1]

        queue.user_lookup = lookup
        queue.group_lookup = lambda group: known_groups[group]
        return queue

    def gate_unit(self, name: str = "lq-gate") -> Path:
        return self.unit(self.gate_flags() + f" --gate-user {name}" + self.tie_flags())

    def refusal(self, queue: Queue) -> str:
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        return str(caught.exception)

    def test_a_unit_without_the_gate_user_refuses(self) -> None:
        said = self.refusal(self.gate_user_queue(self.unit(self.gate_flags() + self.tie_flags())))
        self.assertIn("--gate-user", said)

    def test_another_gate_user_in_the_unit_refuses(self) -> None:
        said = self.refusal(self.gate_user_queue(self.gate_unit("other")))
        self.assertIn("--gate-user", said)

    def test_the_same_gate_user_passes(self) -> None:
        self.gate_user_queue(self.gate_unit()).start()

    def test_the_gate_user_needs_the_hooks_check(self) -> None:
        # A hook planted while the check was off would keep running as the
        # queue user after the switch.
        import dataclasses

        queue = self.gate_user_queue(self.gate_unit())
        queue.config = dataclasses.replace(queue.config, managed_hooks=None)
        said = self.refusal(queue)
        self.assertIn("--managed-hooks", said)
        self.assertIn("--gate-user", said)

    def test_the_remote_is_judged_against_the_gate_user(self) -> None:
        # The origin is this test's (the queue user's): out of a foreign
        # gate user's reach, so the start passes.
        queue = self.gate_user_queue(self.gate_unit())
        queue.start()
        self.assertEqual(queue.gate_identity, (65534, ()))
        self.assertEqual(self.looked_up, ["lq-gate"])
        # A gate user who can write the origin through a group refuses the
        # start, whatever identity the queue was built with.
        os.chown(self.origin, -1, os.getgid())
        self.origin.chmod(0o775)
        said = self.refusal(self.gate_user_queue(self.gate_unit(), (65534, (os.getgid(),))))
        self.assertIn("writable by the gate user", said)
        # Its groups count: without the group, the same uid passes.
        self.gate_user_queue(self.gate_unit()).start()

    def test_an_unknown_root_or_own_gate_user_refuses(self) -> None:
        for name, identity, said in (
            ("nobody-here", (65534, ()), "no user"),
            ("lq-gate", (0, ()), "root"),
            ("lq-gate", (os.geteuid(), ()), "the queue's own"),
        ):
            with self.subTest(said=said):
                self.write_gate_run(gate_user=name)
                queue = self.gate_user_queue(self.gate_unit(name), identity, name)
                refused = self.refusal(queue)
                self.assertIn(said, refused)
                self.assertIn("--gate-user", refused)

    # The tie to the root runner's configuration (Spec: a refusal per key,
    # naming the key and both values; a control with all of them equal).

    def test_the_tie_control_starts_and_judges_by_the_file_s_uid(self) -> None:
        queue = self.gate_user_queue(self.gate_unit(), (self.GATE_ID, (self.GATE_ID, 4242)))
        queue.start()
        self.assertEqual(queue.gate_identity, (self.GATE_ID, (self.GATE_ID, 4242)))

    def test_a_gate_user_other_than_the_file_s_refuses(self) -> None:
        self.write_gate_run(gate_user="lq-other")
        said = self.refusal(self.gate_user_queue(self.gate_unit()))
        for part in ("gate_user", "'lq-gate'", "'lq-other'", "--gate-user"):
            self.assertIn(part, said)

    def test_an_account_with_another_uid_refuses(self) -> None:
        said = self.refusal(self.gate_user_queue(self.gate_unit(), (65533, ())))
        for part in ("gate_uid", "65533", str(self.GATE_ID)):
            self.assertIn(part, said)

    def test_an_account_with_another_primary_gid_refuses(self) -> None:
        said = self.refusal(self.gate_user_queue(self.gate_unit(), gid=4242))
        for part in ("gate_gid", "primary gid 4242", str(self.GATE_ID)):
            self.assertIn(part, said)

    def test_a_gate_group_with_another_gid_refuses(self) -> None:
        said = self.refusal(self.gate_user_queue(self.gate_unit(), groups={"lq-gate": 4242}))
        for part in ("gate_group", "gid 4242", str(self.GATE_ID)):
            self.assertIn(part, said)
        said = self.refusal(self.gate_user_queue(self.gate_unit(), groups={}))
        self.assertIn("names no group", said)

    def test_another_queue_uid_refuses(self) -> None:
        self.write_gate_run(queue_uid=os.geteuid() + 1)
        said = self.refusal(self.gate_user_queue(self.gate_unit()))
        for part in ("queue_uid", str(os.geteuid() + 1), str(os.geteuid())):
            self.assertIn(part, said)

    def test_another_exchange_refuses(self) -> None:
        other = str(self.root / "other-exchange")
        self.write_gate_run(exchange=other)
        said = self.refusal(self.gate_user_queue(self.gate_unit()))
        for part in ("exchange", other, str(self.root / "exchange"), "--gate-exchange"):
            self.assertIn(part, said)

    def test_a_file_that_does_not_hash_to_its_pin_refuses(self) -> None:
        import dataclasses

        pinned = self.gate_run_sha
        self.write_gate_run(gate_timeout_seconds=601)
        self.gate_run_sha = pinned
        said = self.refusal(self.gate_user_queue(self.gate_unit()))
        self.assertIn("--gate-run-config", said)
        self.assertIn("sha256", said)
        # And with no pin at all.
        queue = self.gate_user_queue(self.unit(
            self.gate_flags() + " --gate-user lq-gate"
            + f" --gate-exchange {self.root / 'exchange'} --gate-run-config {self.gate_run}"))
        queue.config = dataclasses.replace(queue.config, gate_run_config_sha256=None)
        self.assertIn("sha256", self.refusal(queue))

    def test_a_group_writable_or_linked_file_refuses(self) -> None:
        self.gate_run.chmod(0o464)
        said = self.refusal(self.gate_user_queue(self.gate_unit()))
        self.assertIn("mode", said)
        self.gate_run.chmod(0o444)
        link = self.pinned_dir / "gate-run-link.toml"
        link.symlink_to(self.gate_run)
        real = self.gate_run
        self.gate_run = link
        said = self.refusal(self.gate_user_queue(self.gate_unit()))
        self.assertIn("link", said)
        self.gate_run = real

    def test_the_gate_user_without_the_runner_s_file_refuses(self) -> None:
        import dataclasses

        queue = self.gate_user_queue(self.unit(
            self.gate_flags() + " --gate-user lq-gate" + f" --gate-exchange {self.root / 'exchange'}"))
        queue.config = dataclasses.replace(queue.config, gate_run_config=None,
                                           gate_run_config_sha256=None)
        said = self.refusal(queue)
        self.assertIn("--gate-user", said)
        self.assertIn("--gate-run-config", said)

    def test_run_takes_the_runner_s_file_from_argv_only(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--gate-run-config", str(self.gate_run),
                                         "--gate-run-config-sha256", self.gate_run_sha])
        config = cli.run_config(args, self.env)
        self.assertEqual(config.gate_run_config, self.gate_run)
        self.assertEqual(config.gate_run_config_sha256, self.gate_run_sha)
        unit = self.unit(self.gate_flags() + " --gate-user lq-gate"
                         + f" --gate-exchange {self.root / 'exchange'}")
        said = self.refusal(self.gate_user_queue(unit))
        self.assertIn("--gate-run-config", said)


class SigningKeyDriftTest(FlagDriftTest):
    def test_a_unit_without_the_key_sha_refuses(self) -> None:
        unit = self.unit(f"--pinned-git-config {self.pinned} "
                         f"--pinned-git-config-sha256 {self.digest}")
        with self.assertRaises(ConfigError) as caught:
            self.drift_queue(unit).start()
        self.assertIn("--signing-key-sha256", str(caught.exception))

    def test_run_takes_the_key_sha_from_argv(self) -> None:
        from landing_queue import cli

        args = cli._parser().parse_args(["run", "--signing-key-sha256", "c" * 64])
        self.assertEqual(cli.run_config(args, self.env).signing_key_sha256, "c" * 64)


class UnitShapesTest(FlagDriftTest):
    """The drift check across deployment shapes: a user unit with the
    switch off, a drop-in carrying the flags, a unit under a sticky store
    directory, the script form of the command, and a unit that does not run
    the queue at all."""

    def full_flags(self) -> str:
        return (f"--pinned-git-config {self.pinned} --pinned-git-config-sha256 {self.digest} "
                f"--signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}")

    def off_queue(self, unit: Path) -> Queue:
        queue = self.queue_with(unit_file=unit)
        queue.trusted_owners = (0,)  # as deployed: only root is trusted
        return queue

    def test_a_user_unit_with_the_switch_off_starts(self) -> None:
        self.off_queue(self.unit("")).start()

    def test_a_user_unit_with_the_pin_while_running_without_it_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            self.off_queue(self.unit(self.full_flags())).start()
        self.assertIn("--pinned-git-config", str(caught.exception))

    def test_a_drop_in_carries_the_flags(self) -> None:
        unit = self.unit("", install_check=True)
        dropins = Path(f"{unit}.d")
        dropins.mkdir()
        (dropins / "flags.conf").write_text(
            "[Service]\nExecStart=\nExecStart=/usr/bin/env /p/python -m landing_queue.cli run "
            f"{self.full_flags()}\n")
        self.drift_queue(unit).start()
        (dropins / "flags.conf").write_text(
            "[Service]\nExecStart=\nExecStart=/usr/bin/env /p/python -m landing_queue.cli run "
            f"--pinned-git-config {self.pinned} --pinned-git-config-sha256 {'b' * 64} "
            f"--signing-key-sha256 {self.key_sha} --install-check-unit {CHECK_UNIT}\n")
        with self.assertRaises(ConfigError) as caught:
            self.drift_queue(unit).start()
        self.assertIn("--pinned-git-config-sha256", str(caught.exception))

    def test_a_unit_under_a_sticky_store_directory_passes(self) -> None:
        store = self.pinned_dir / "store"
        store.mkdir()
        entry = store / "abc-landing-queue-unit"
        entry.mkdir()
        unit = entry / "landing-queue@.service"
        unit.write_text("[Service]\nExecStart=/usr/bin/env /p/python "
                        f"-m landing_queue.cli run {self.full_flags()}\n")
        unit.chmod(0o444)
        store.chmod(0o1775)
        self.drift_queue(unit).start()

    def test_the_script_form_is_parsed(self) -> None:
        unit = self.pinned_dir / "landing-queue@.service"
        unit.write_text("[Service]\nExecStart=/nix/store/x-q/bin/"
                        f"landing-queue run {self.full_flags()}\n")
        self.drift_queue(unit).start()
        with self.assertRaises(ConfigError):
            self.off_queue(unit).start()

    def test_a_unit_that_does_not_run_the_queue_refuses(self) -> None:
        unit = self.pinned_dir / "landing-queue@.service"
        unit.write_text("[Service]\nExecStart=/bin/true\n")
        with self.assertRaises(ConfigError) as caught:
            self.off_queue(unit).start()
        self.assertIn("does not run the queue's run command", str(caught.exception))

    def test_a_drop_in_that_only_resets_the_command_refuses(self) -> None:
        unit = self.unit("")
        dropins = Path(f"{unit}.d")
        dropins.mkdir()
        (dropins / "reset.conf").write_text("[Service]\nExecStart=\n")
        with self.assertRaises(ConfigError) as caught:
            self.off_queue(unit).start()
        self.assertIn("does not run the queue's run command", str(caught.exception))

    def test_a_linked_drop_in_directory_refuses(self) -> None:
        unit = self.unit("")
        real = self.pinned_dir / "real-dropins"
        real.mkdir()
        Path(f"{unit}.d").symlink_to(real)
        with self.assertRaises(ConfigError) as caught:
            self.off_queue(unit).start()
        self.assertIn(".d", str(caught.exception))

    def test_a_continued_command_line_is_joined(self) -> None:
        unit = self.unit("", install_check=True)
        dropins = Path(f"{unit}.d")
        dropins.mkdir()
        flags = self.full_flags().replace(" --", " \\\n    --")
        (dropins / "flags.conf").write_text(
            "[Service]\nExecStart=\nExecStart=/usr/bin/env /p/python -m landing_queue.cli "
            f"run \\\n    {flags}\n")
        self.drift_queue(unit).start()

    def test_a_comment_ending_in_a_backslash_hides_no_setting(self) -> None:
        # systemd drops a comment before joining lines (systemd.syntax(7)), so
        # the reset after it applies and the unit runs no queue command.
        unit = self.unit("", install_check=True)
        dropins = Path(f"{unit}.d")
        dropins.mkdir()
        (dropins / "flags.conf").write_text(
            "[Service]\nExecStart=\nExecStart=/usr/bin/env /p/python -m landing_queue.cli "
            f"run {self.full_flags()}\n# a note \\\nExecStart=\n")
        with self.assertRaises(ConfigError) as caught:
            self.drift_queue(unit).start()
        self.assertIn("does not run the queue's run command", str(caught.exception))


class OpenPgpFormTest(PinnedGitConfigStartTest):
    def test_the_openpgp_form_refuses_this_queue_s_start(self) -> None:
        import hashlib

        text = self.pinned_text.replace(f"\tsigningkey = {self.key}\n",
                                        "\tsigningkey = " + "A" * 40 + "\n")
        start = text.index('[gpg]\n\tformat = ssh')
        gpg = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-gnupg-2.4.7/bin/gpg"
        text = text[:start] + f"[gpg]\n\tprogram = {gpg}\n"
        self.pinned.write_text(text)
        queue = self.pinned_queue(digest=hashlib.sha256(text.encode()).hexdigest())
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("SSH", str(caught.exception))


class PinnedGitRunsTest(PinnedGitConfigStartTest):
    """With the switch on, the queue's git reads the pinned file and stops
    when it changes; signed commits carry the pinned identity."""

    def test_the_queue_s_git_reads_the_pin_and_stops_when_it_changes(self) -> None:
        from landing_queue import gitcmd

        self.addCleanup(gitcmd.unpin_global)
        queue = self.pinned_queue()
        queue.start()
        envcheck.assert_variable(self, os.environ, "GIT_CONFIG_GLOBAL", str(self.pinned))
        self.assertEqual(gitcmd.git(self.gate, "config", "--global", "user.name"),
                         "Landing Queue")
        self.assertEqual(queue.signer.name, "Landing Queue")
        self.pinned.write_text(self.pinned_text + "# changed\n")
        with self.assertRaises(gitcmd.GitError) as caught:
            gitcmd.run(self.gate, "status")
        self.assertIn("changed", str(caught.exception))

    def test_the_gate_step_never_sees_the_pinned_configuration(self) -> None:
        # gate_step_env is wrapped by a spy (the one mock here) to see the
        # environment the step is launched with during a real round.
        from unittest import mock

        from landing_queue import gate as gate_module

        seen = []
        real = gate_module.gate_step_env

        def spy(env, global_config, **kwargs):
            result = real(env, global_config, **kwargs)
            seen.append(result)
            return result

        queue = self.pinned_queue()
        queue.start()
        self.branch("a")
        with mock.patch.object(gate_module, "gate_step_env", spy):
            queue.round()
        self.assertTrue(seen, "no gate step was launched")
        for env in seen:
            envcheck.assert_variable_not(self, env, "GIT_CONFIG_GLOBAL", str(self.pinned))
            envcheck.assert_lacks(self, env, "GIT_CONFIG_PARAMETERS")
            # The switch on: the design's full list, a fixed PATH and the
            # attempt's own home.
            envcheck.assert_variable(self, env, "PATH", gate_module.GATE_PATH)
            envcheck.assert_variable_not(self, env, "HOME", os.environ.get("HOME"))



def probe_verdict(outcome: str, kind: str = "probe"):
    from landing_queue import gatecall

    return gatecall.Verdict(outcome, kind, 0 if outcome == "passed" else 1,
                            gatecall.NO_COMMIT, gatecall.NO_COMMIT, "c" * 32, "d" * 64)


class SwitchOnRefusedTest(PinnedGitConfigStartTest):
    """Until the queue runs the gate through the root runner, whose verdict
    its landing push needs, a start with the switch on refuses, saying why.
    The access probe comes first: a host whose permissions let the gate
    user reach what the queue protects refuses for that reason, and only a
    host that passes it reaches the "not yet" refusal."""

    def test_a_reachable_protected_path_refuses_for_that_reason(self) -> None:
        queue = self.pinned_queue()
        queue.switch_on_supported = False
        queue.gate_probe = lambda: (probe_verdict("failed"),
                                    "readable by the gate user: /var/lib/lq/keys/signing\n")
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        message = str(caught.exception)
        self.assertIn("the gate user can reach what the queue protects", message)
        self.assertIn("/var/lib/lq/keys/signing", message)
        self.assertNotIn("does not yet run the gate", message)

    def test_a_passing_probe_reaches_the_not_yet_refusal(self) -> None:
        queue = self.pinned_queue()
        queue.switch_on_supported = False
        asked = []
        queue.gate_probe = lambda: (asked.append(1), (probe_verdict("passed"), ""))[1]
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertEqual(asked, [1])
        self.assertIn("does not yet run the gate through the root runner", str(caught.exception))

    def test_no_probe_verdict_refuses(self) -> None:
        from landing_queue import gatecall

        def no_verdict():
            raise gatecall.GateCallError("the runner wrote no verdict for x")

        queue = self.pinned_queue()
        queue.gate_probe = no_verdict
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("the access probe gave no verdict", str(caught.exception))

    def test_every_outcome_but_passed_refuses(self) -> None:
        for outcome in ("failed", "leftover-killed", "refused"):
            with self.subTest(outcome=outcome):
                queue = self.pinned_queue()
                queue.gate_probe = lambda outcome=outcome: (probe_verdict(outcome), "")
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                self.assertIn(f"verdict is {outcome}", str(caught.exception))

    def test_the_real_probe_needs_the_runner_s_flags(self) -> None:
        queue = self.pinned_queue()
        queue.gate_probe = None
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("--gate-runner and --gate-exchange", str(caught.exception))

    def test_the_real_probe_goes_through_the_runner_s_caller(self) -> None:
        import dataclasses
        from landing_queue import gatecall

        queue = self.pinned_queue()
        queue.gate_probe = None
        launcher, exchange = Path("/var/lib/lq-root/bin/gaterun"), self.root / "exchange"
        queue.config = dataclasses.replace(queue.config, gate_runner=launcher,
                                           gate_exchange=exchange)
        seen = []

        def probe(caller, protected):
            seen.append((caller, protected))
            return probe_verdict("failed"), ""

        instance = Path("/etc/landing-queue/main.env")

        def flag_drift(self):
            self.instance_files = [instance]

        with mock.patch.object(gatecall.Caller, "probe", probe), \
                mock.patch.object(Queue, "_check_flag_drift", flag_drift):
            with self.assertRaises(ConfigError) as caught:
                queue.start()
        self.assertTrue(seen, str(caught.exception))
        caller, protected = seen[0]
        self.assertEqual((caller.launcher, caller.state_dir, caller.exchange),
                         (launcher, queue.config.state_dir, exchange))
        # The queue names what it protects, from its own configuration and
        # account, for the runner to check its configuration covers: its
        # home (from the account, never $HOME), state, store clone,
        # instance file, pinned configuration and signing key.
        import pwd
        home = pwd.getpwuid(os.getuid()).pw_dir
        self.assertEqual(protected, [
            home, str(queue.config.state_dir), str(queue.config.store), str(instance),
            str(queue.config.pinned_git_config), str(queue.signer.key)])
        with mock.patch.dict(os.environ, {"HOME": "/elsewhere"}):
            self.assertEqual(queue.gate_protected()[0], home)
        commands = queue.config.state_dir / "commands"
        self.assertEqual(oct(commands.stat().st_mode & 0o777), "0o700")

    def test_the_switch_off_never_probes(self) -> None:
        queue = self.queue()
        queue.gate_probe = lambda: self.fail("probed with the switch off")
        queue.gate_canary = lambda: self.fail("ran the canary with the switch off")
        queue.start()

    def test_a_failing_canary_refuses_for_that_reason(self) -> None:
        for outcome in ("failed", "leftover-killed", "refused"):
            with self.subTest(outcome=outcome):
                queue = self.pinned_queue()
                queue.switch_on_supported = False
                order = []
                queue.gate_probe = lambda: (order.append("probe"), (probe_verdict("passed"), ""))[1]
                queue.gate_canary = lambda outcome=outcome: (
                    order.append("canary"),
                    (probe_verdict(outcome, "canary"), "gaterun: the canary printed b'x'\n"))[1]
                with self.assertRaises(ConfigError) as caught:
                    queue.start()
                message = str(caught.exception)
                self.assertEqual(order, ["probe", "canary"])
                self.assertIn("the root runner's canary failed", message)
                self.assertIn(f"verdict is {outcome}", message)
                self.assertIn("the canary printed", message)
                self.assertNotIn("does not yet run the gate", message)

    def test_no_canary_verdict_refuses(self) -> None:
        from landing_queue import gatecall

        def no_verdict():
            raise gatecall.GateCallError("the runner wrote no verdict for x")

        queue = self.pinned_queue()
        queue.gate_canary = no_verdict
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("the root runner's canary gave no verdict", str(caught.exception))

    def test_a_failing_probe_runs_no_canary(self) -> None:
        queue = self.pinned_queue()
        queue.gate_probe = lambda: (probe_verdict("failed"), "")
        queue.gate_canary = lambda: self.fail("the canary ran after a failing probe")
        with self.assertRaises(ConfigError):
            queue.start()

    def test_a_passing_canary_reaches_the_not_yet_refusal(self) -> None:
        queue = self.pinned_queue()
        queue.switch_on_supported = False
        asked = []
        queue.gate_canary = lambda: (asked.append(1), (probe_verdict("passed", "canary"), ""))[1]
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertEqual(asked, [1])
        self.assertIn("does not yet run the gate through the root runner", str(caught.exception))

    def test_the_real_canary_goes_through_the_runner_s_caller(self) -> None:
        import dataclasses
        from landing_queue import gatecall

        queue = self.pinned_queue()
        queue.gate_probe = None
        queue.gate_canary = None
        launcher, exchange = Path("/var/lib/lq-root/bin/gaterun"), self.root / "exchange"
        queue.config = dataclasses.replace(queue.config, gate_runner=launcher,
                                           gate_exchange=exchange)
        seen = []

        def canary(caller):
            seen.append(caller)
            return probe_verdict("failed", "canary"), ""

        with mock.patch.object(gatecall.Caller, "probe",
                               lambda caller, protected: (probe_verdict("passed"), "")), \
                mock.patch.object(gatecall.Caller, "canary", canary), \
                mock.patch.object(Queue, "_check_flag_drift", lambda self: None):
            with self.assertRaises(ConfigError) as caught:
                queue.start()
        self.assertTrue(seen, str(caught.exception))
        self.assertEqual((seen[0].launcher, seen[0].exchange), (launcher, exchange))
        self.assertIn("canary failed", str(caught.exception))

    def test_a_start_with_the_switch_on_refuses(self) -> None:
        queue = self.pinned_queue()
        queue.switch_on_supported = False
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("does not yet run the gate through the root runner", str(caught.exception))

    def test_a_start_with_the_switch_off_is_unaffected(self) -> None:
        self.queue().start()


class SigningFailureAlertTest(LoopFixture):
    """A gate that ends because the queue could not sign its own commit
    alerts, even when, having come after candidate code, it counts only as
    no verdict."""

    def test_a_signing_failure_alerts(self) -> None:
        from landing_queue import gate as gate_module
        from landing_queue.plugin import load_plugin

        queue = self.queue()
        queue.start()
        git(self.gate, "fetch", "--quiet", "origin")
        runner = queue._runner(load_plugin(self.gate, git(self.gate, "rev-parse", "origin/main")))
        # A stand-in step (the only stand-in here): the outcome of a step
        # whose amend could not be signed, downgraded after candidate code.
        failed = gate_module.GateOutcome(gate_module.NO_VERDICT, "signing",
                                         "the regeneration amend could not be signed")
        before = len(self.logged)
        queue._gate(runner, lambda tip, base: failed)("a" * 40, "b" * 40)
        self.assertTrue(any("could not sign" in line for line in self.logged[before:]),
                        self.logged[before:])


class InstallOwnershipTest(PinnedGitConfigStartTest):
    """D2: with the switch on, the installed program, and every directory
    above it up to /, is a real directory owned by a trusted owner (root),
    with no group or other write; checked at each start."""

    def install(self) -> Path:
        install = self.root / "install" / "landing-queue"
        (install / "src").mkdir(parents=True)
        return install

    def test_a_clean_install_passes(self) -> None:
        queue = self.pinned_queue()
        queue.install_dir = self.install()
        queue.start()

    def test_a_group_writable_install_refuses(self) -> None:
        install = self.install()
        install.chmod(0o775)
        queue = self.pinned_queue()
        queue.install_dir = install
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("install", str(caught.exception))

    def test_a_writable_parent_refuses(self) -> None:
        install = self.install()
        install.parent.chmod(0o777)
        queue = self.pinned_queue()
        queue.install_dir = install
        with self.assertRaises(ConfigError):
            queue.start()

    def test_a_linked_install_refuses(self) -> None:
        install = self.install()
        link = self.root / "install-link"
        link.symlink_to(install)
        queue = self.pinned_queue()
        queue.install_dir = link
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("not a real directory", str(caught.exception))

    def test_a_writable_entry_inside_the_install_refuses(self) -> None:
        install = self.install()
        inner = install / "src" / "module.py"
        inner.write_text("x = 1\n")
        inner.chmod(0o666)
        queue = self.pinned_queue()
        queue.install_dir = install
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("module.py", str(caught.exception))

    def test_with_the_switch_off_the_install_is_not_checked(self) -> None:
        install = self.install()
        install.chmod(0o777)
        queue = self.queue()
        queue.install_dir = install
        queue.start()


class InstanceFileTest(UnitShapesTest):
    """With the switch on, the instance file the unit names (its
    EnvironmentFile=) is checked like the unit: root's, no group or other
    write, a clean parent chain; and the switch needs the unit to check."""

    def unit_with_instance(self, mode: int = 0o644) -> Path:
        instance = self.pinned_dir / "gate.env"
        instance.write_text("LANDING_REPO=proj\n")
        instance.chmod(mode)
        unit = self.pinned_dir / "landing-queue@.service"
        # Written as the template writes it: only systemd knows the path.
        unit.write_text("[Service]\nEnvironmentFile=%E/landing-queue/%i.env\n"
                        "ExecStart=/usr/bin/env /p/python -m landing_queue.cli run "
                        f"{self.full_flags()}\n")
        return unit

    def seeing_instance(self, unit: Path) -> Queue:
        queue = self.drift_queue(unit)
        instance = self.pinned_dir / "gate.env"
        # As systemd reports it, the template's %E and %i expanded; the root
        # unit checks it too.
        queue.fake_systemd.instance_files = [instance]
        return queue

    def test_a_trusted_instance_file_passes(self) -> None:
        self.seeing_instance(self.unit_with_instance()).start()

    def test_a_writable_instance_file_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            self.seeing_instance(self.unit_with_instance(0o666)).start()
        self.assertIn("gate.env", str(caught.exception))

    def test_the_switch_on_needs_the_unit_to_check(self) -> None:
        import dataclasses

        queue = self.pinned_queue()
        queue.config = dataclasses.replace(queue.config, unit_file=None)
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("LANDING_UNIT_FILE", str(caught.exception))



class VerifyInstallLineTest(PinnedGitConfigStartTest):
    """The record's sha256 is given only on the root check's command line:
    in the environment it refuses. (What systemd runs before a switch-on
    queue is judged by SystemdViewTest.)"""

    def test_the_variable_in_the_environment_refuses(self) -> None:
        with self.assertRaises(ConfigError):
            InstanceConfig.from_env({**self.env, "LANDING_INSTALL_RECORD_SHA256": "e" * 64})


class InstallCheckNotYetTest(UnitShapesTest):
    """Until the root install check runs only verified code, a unit with the
    switch off must not carry it: root would run code from a tree it has
    not yet checked."""

    def test_a_switch_off_unit_with_the_install_check_refuses(self) -> None:
        unit = self.pinned_dir / "landing-queue@.service"
        unit.write_text("[Service]\n" + VERIFY_INSTALL_PRE +
                        "ExecStart=/usr/bin/env /p/python -m landing_queue.cli run\n")
        with self.assertRaises(ConfigError) as caught:
            self.off_queue(unit).start()
        self.assertIn("verify-install", str(caught.exception))

    def test_a_switch_off_unit_without_it_starts(self) -> None:
        self.off_queue(self.unit("")).start()



class UserSiteTest(PinnedGitConfigStartTest):
    """With the switch on, the queue's own process must not load the user
    site (python -s or -I): the next start then loads only the install."""

    def test_a_switch_on_queue_with_the_user_site_refuses(self) -> None:
        queue = self.pinned_queue()
        queue.user_site_enabled = True
        with self.assertRaises(ConfigError) as caught:
            queue.start()
        self.assertIn("user site", str(caught.exception))



class UnitTextTest(unittest.TestCase):
    """A unit file is read whole and as systemd splits it, or refused: the
    queue must never see fewer settings than systemd applies."""

    def setUp(self) -> None:
        import tempfile

        base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        self.root = Path(tempfile.mkdtemp(prefix="unit-text-", dir=base))
        self.root.chmod(0o755)
        self.addCleanup(shutil.rmtree, self.root, True)
        self.owners = (0, os.getuid())

    def read(self, data: bytes) -> str:
        path = self.root / "landing-queue@.service"
        path.write_bytes(data)
        path.chmod(0o644)
        return run_module._trusted_unit_text(path, self.owners)

    def test_a_plain_unit_reads_whole(self) -> None:
        text = "[Service]\nExecStart=/a b\n\tEnvironment=X=1\n"
        self.assertEqual(self.read(text.encode()), text)

    def test_a_byte_that_ends_or_splits_a_line_otherwise_refuses(self) -> None:
        # systemd ends a line at NUL and treats CR specially; Python's
        # splitlines splits at form feeds and others systemd does not. Any
        # of them would let the two read different settings.
        for byte in (b"\0", b"\r", b"\x0b", b"\x0c", b"\x1c", b"\x1d", b"\x1e", b"\x7f",
                     b"\x01", b"\x1b"):
            with self.subTest(byte=byte):
                with self.assertRaises(ConfigError) as caught:
                    self.read(b"[Service]\nType=oneshot" + byte + b"ExecStartPre=/x\n")
                self.assertIn("control character", str(caught.exception))

    def test_text_that_is_not_utf8_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            self.read(b"[Service]\nDescription=\xff\xfe\n")
        self.assertIn("UTF-8", str(caught.exception))

    def test_a_unit_over_the_limit_refuses_rather_than_being_read_in_part(self) -> None:
        line = b"# " + b"x" * 1021 + b"\n"
        whole = line * (run_module.MAX_UNIT_BYTES // len(line))
        self.assertEqual(len(self.read(whole)), len(whole))
        tail = b"\nExecStartPre=/hidden\n"
        over = whole + b"x" * (run_module.MAX_UNIT_BYTES - len(whole)) + tail
        with self.assertRaises(ConfigError) as caught:
            self.read(over)
        self.assertIn("larger than", str(caught.exception))

    def test_lines_split_at_newlines_only(self) -> None:
        # U+2028 and U+0085 end a line for Python's splitlines, never for
        # systemd: the setting after one is part of the line before.
        for separator in ("\u2028", "\x85"):
            with self.subTest(separator=separator):
                lines = run_module._unit_lines(f"[Service]\nType=oneshot{separator}"
                                               "BindPaths=/x\n")
                self.assertEqual(lines, ["[Service]", f"Type=oneshot{separator}BindPaths=/x"])
        # Nor is one stripped as space: systemd keeps it in the key, which
        # it then does not know, so the line sets nothing it would apply.
        for separator in ("\u2028", "\x85", "\u00a0"):
            with self.subTest(leading=separator):
                self.assertEqual(run_module._unit_lines(f"[Service]\n{separator}ExecStart=\n"),
                                 ["[Service]", f"{separator}ExecStart="])
                self.assertIn("may not set", run_module._check_unit_key_problem(
                    f"[Service]\n{separator}Type=oneshot\n") or "")
                # And a line it starts is no comment: systemd reads a key.
                self.assertEqual(run_module._unit_lines(f"[Service]\n{separator}#X=1\n"),
                                 ["[Service]", f"{separator}#X=1"])


class RootInstallUnitTest(PinnedGitConfigStartTest):
    """With the switch on, root checks the install in a unit of its own that
    no environment reaches, which the queue's unit requires; all of it read
    from what systemd will do (its bus properties: every unit file and
    drop-in applied), never from parsing unit files."""

    def start_with(self, change) -> FakeSystemd:
        queue = self.pinned_queue()
        fake = queue.fake_systemd
        change(fake, queue)
        queue.start()
        return fake

    def refuses(self, change, said: str = "") -> None:
        with self.assertRaises(ConfigError) as caught:
            self.start_with(change)
        self.assertIn(said, str(caught.exception))

    def test_the_good_deployment_passes(self) -> None:
        fake = self.start_with(lambda fake, queue: None)
        asked = {(unit, prop) for unit, _, prop in fake.asked}
        # Anti-vacuity: the check unit was really read.
        for prop in ("ExecStartEx", "Environment", "EnvironmentFiles", "Type", "User",
                     "FragmentPath"):
            self.assertIn((CHECK_UNIT, prop), asked)
        self.assertIn((OWN_UNIT, "Requires"), asked)

    def test_the_queue_unit_running_the_check_itself_refuses(self) -> None:
        # Its environment, the instance file's included, would reach root.
        def change(fake, queue):
            fake.set(OWN_UNIT, "ExecStartPreEx", *FakeSystemd.entries(
                (PINNED_PYTHON, check_argv(queue.install_dir), ["privileged"])))
        self.refuses(change, "runs the install check itself")

    def test_a_queue_unit_that_does_not_require_the_check_refuses(self) -> None:
        for prop in ("Requires", "After"):
            with self.subTest(prop=prop):
                self.refuses(lambda fake, queue: fake.set(OWN_UNIT, prop, "as",
                                                          ["sysinit.target"]), f"{prop}=")

    def test_no_check_unit_named_refuses(self) -> None:
        import dataclasses

        # Called directly: at start the flag-drift check, comparing with the
        # unit's own flags, would refuse first.
        queue = self.pinned_queue()
        queue._check_root_install_unit(OWN_UNIT, [], (0, os.getuid()))  # the control
        for name in (None, "a unit.service", "x.target", "", "../x.service"):
            with self.subTest(name=name):
                queue.config = dataclasses.replace(queue.config, install_check_unit=name)
                # The queue's unit requires it all the same: the name itself
                # is refused.
                for prop in ("Requires", "After"):
                    queue.fake_systemd.set(OWN_UNIT, prop, "as", [CHECK_UNIT, name or ""])
                with self.assertRaises(ConfigError) as caught:
                    queue._check_root_install_unit(OWN_UNIT, [], (0, os.getuid()))
                self.assertIn("run is not given --install-check-unit", str(caught.exception))

    def test_the_queue_must_start_from_a_pinned_python_with_s_and_p(self) -> None:
        for name, entries in (
            ("through env", [("/usr/bin/env", ["/usr/bin/env", *RUN_ARGV], [])]),
            ("the python from a variable", [(PINNED_PYTHON, ["${LANDING_PYTHON}",
                                                             *RUN_ARGV[1:]], [])]),
            ("an unpinned python", [("/usr/bin/python3", ["/usr/bin/python3", *RUN_ARGV[1:]],
                                     [])]),
            ("no -P", [(PINNED_PYTHON, [PINNED_PYTHON, "-s", "-m", "landing_queue.cli", "run"],
                        [])]),
            ("no -s", [(PINNED_PYTHON, [PINNED_PYTHON, "-P", "-m", "landing_queue.cli", "run"],
                        [])]),
            ("another flag for -P", [(PINNED_PYTHON, [PINNED_PYTHON, "-s", "-B", "-m",
                                                      "landing_queue.cli", "run"], [])]),
            ("another flag for -s", [(PINNED_PYTHON, [PINNED_PYTHON, "-E", "-P", "-m",
                                                      "landing_queue.cli", "run"], [])]),
            ("@ another program", [("/run/evil", RUN_ARGV, [])]),
            ("two commands", [(PINNED_PYTHON, RUN_ARGV, []), (PINNED_PYTHON, RUN_ARGV, [])]),
            # A prefix changes how systemd runs it: + with full privileges,
            # ! and !! without dropping them, - ignoring its failure, : with
            # no variable expansion. The queue runs with none.
            ("the + prefix", [(PINNED_PYTHON, RUN_ARGV, ["privileged"])]),
            ("the ! prefix", [(PINNED_PYTHON, RUN_ARGV, ["no-setuid"])]),
            ("the !! prefix", [(PINNED_PYTHON, RUN_ARGV, ["ambient"])]),
            ("the - prefix", [(PINNED_PYTHON, RUN_ARGV, ["ignore-failure"])]),
            ("the : prefix", [(PINNED_PYTHON, RUN_ARGV, ["no-env-expand"])]),
        ):
            with self.subTest(name=name):
                self.refuses(lambda fake, queue, entries=entries: fake.set(
                    OWN_UNIT, "ExecStartEx", *FakeSystemd.entries(*entries)),
                    "-s -P -m landing_queue.cli run")

    def test_a_pinned_template_check_passes(self) -> None:
        # The drop-in gives check-unit again in the start line's form.
        fake = self.start_with(lambda fake, queue: fake.set(
            OWN_UNIT, "ExecStartPreEx", *FakeSystemd.entries((PINNED_PYTHON, CHECK_UNIT_ARGV, []))))
        asked = {(unit, prop) for unit, _, prop in fake.asked}
        # Anti-vacuity: every command property and the directory were read.
        for prop in (*OTHER_COMMANDS, "WorkingDirectory"):
            self.assertIn((OWN_UNIT, prop), asked)

    def test_no_other_command_runs_in_another_form(self) -> None:
        # The template's own ExecStartPre=, as it is without the drop-in.
        template = ("/usr/bin/env", ["/usr/bin/env", "PYTHONPATH=${LANDING_PROGRAM}/src",
                                     "${LANDING_PYTHON}", "-m", "landing_queue.cli", "check-unit",
                                     "--template", "x"], [])
        rest = CHECK_UNIT_ARGV[5:]
        forms = (
            ("the template's, through env", template),
            ("a python from a variable", (PINNED_PYTHON, ["${LANDING_PYTHON}",
                                                          *CHECK_UNIT_ARGV[1:]], [])),
            ("an unpinned python", ("/usr/bin/python3", ["/usr/bin/python3",
                                                         *CHECK_UNIT_ARGV[1:]], [])),
            ("no -s", (PINNED_PYTHON, [PINNED_PYTHON, "-P", "-m", "landing_queue.cli", *rest], [])),
            ("no -P", (PINNED_PYTHON, [PINNED_PYTHON, "-s", "-m", "landing_queue.cli", *rest], [])),
            ("another module", (PINNED_PYTHON, [PINNED_PYTHON, "-s", "-P", "-m", "evil", *rest],
                                [])),
            ("a script, not the module", (PINNED_PYTHON, [PINNED_PYTHON, "-s", "-P",
                                                          "/var/lib/landing-queue/x.py"], [])),
            ("@ another program", ("/run/evil", CHECK_UNIT_ARGV, [])),
            ("the + prefix", (PINNED_PYTHON, CHECK_UNIT_ARGV, ["privileged"])),
            ("the - prefix", (PINNED_PYTHON, CHECK_UNIT_ARGV, ["ignore-failure"])),
            ("the ! prefix", (PINNED_PYTHON, CHECK_UNIT_ARGV, ["no-setuid"])),
            ("no argv", (PINNED_PYTHON, [], [])),
        )
        for prop in OTHER_COMMANDS:
            for name, entry in forms:
                with self.subTest(prop=prop, form=name):
                    self.refuses(lambda fake, queue, p=prop, e=entry: fake.set(
                        OWN_UNIT, p, *FakeSystemd.entries(e)),
                        f"{prop[:-2]}= runs a command not in the form")
            with self.subTest(prop=prop, form="a good one, then a bad one"):
                self.refuses(lambda fake, queue, p=prop: fake.set(
                    OWN_UNIT, p, *FakeSystemd.entries((PINNED_PYTHON, CHECK_UNIT_ARGV, []),
                                                      template)),
                    f"{prop[:-2]}= runs a command not in the form")

    def test_the_working_directory_is_the_root(self) -> None:
        for directory in ("", "~", "!/", "/var/lib/landing-queue", "/home/landing-queue", "//"):
            with self.subTest(directory=directory):
                self.refuses(lambda fake, queue, d=directory: fake.set(
                    OWN_UNIT, "WorkingDirectory", "s", d), "WorkingDirectory=/")
        self.refuses(lambda fake, queue: fake.set(OWN_UNIT, "WorkingDirectory", "as", ["/"]),
                     "WorkingDirectory")

    def test_a_queue_without_p_refuses(self) -> None:
        def change(fake, queue):
            queue.safe_path = False
        self.refuses(change, "python -P")

    def test_a_check_unit_not_loaded_refuses(self) -> None:
        self.refuses(lambda fake, queue: fake.set(CHECK_UNIT, "LoadState", "s", "not-found"),
                     "not loaded")

    def test_a_check_unit_file_others_can_change_refuses(self) -> None:
        def writable(fake, queue):
            fake.fragment.chmod(0o666)
        self.refuses(writable)
        dropin = self.pinned_dir / "dropin.conf"
        dropin.write_text("[Service]\n")
        dropin.chmod(0o664)
        self.refuses(lambda fake, queue: fake.set(CHECK_UNIT, "DropInPaths", "as",
                                                  [str(dropin)]))
        self.refuses(lambda fake, queue: fake.set(CHECK_UNIT, "FragmentPath", "s", ""))

    def test_the_check_unit_is_a_oneshot_root_runs_afresh(self) -> None:
        for prop, signature, value in (("Type", "s", "simple"), ("RemainAfterExit", "b", True),
                                       ("User", "s", "landing-queue"), ("Group", "s", "x"),
                                       ("DynamicUser", "b", True)):
            with self.subTest(prop=prop):
                self.refuses(lambda fake, queue, p=prop, s=signature, v=value:
                             fake.set(CHECK_UNIT, p, s, v), prop)

    def test_the_check_unit_takes_no_environment(self) -> None:
        for prop, signature, value in (
                ("EnvironmentFiles", "a(sb)", [["/etc/landing-queue/gate.env", False]]),
                ("Environment", "as", ["LD_PRELOAD=/var/lib/landing-queue/x.so"]),
                ("PassEnvironment", "as", ["LD_PRELOAD"])):
            with self.subTest(prop=prop):
                self.refuses(lambda fake, queue, p=prop, s=signature, v=value:
                             fake.set(CHECK_UNIT, p, s, v), "no environment")

    def test_the_check_unit_files_hold_only_allowed_keys(self) -> None:
        # Keys the bus check does not read could skip the check or make
        # a refusal count as success.
        allowed = ("# a comment\n; another\n[Unit]\nDescription=Check the install\n"
                   "Documentation=man:x\n\n[Service]\nType=oneshot\nRemainAfterExit=no\n"
                   "WorkingDirectory=/\nExecStart=/nix/store/x/bin/python3 -I -S \\\n"
                   "    /nix/store/y/installcheck.py verify-install\n")
        dropin = self.pinned_dir / "dropin.conf"

        def with_text(where: str, text: str):
            def change(fake, queue):
                target = fake.fragment if where == "fragment" else dropin
                target.write_text(text)
                target.chmod(0o644)
                if where == "drop-in":
                    fake.set(CHECK_UNIT, "DropInPaths", "as", [str(dropin)])
            return change

        for where in ("fragment", "drop-in"):
            with self.subTest(where=where, text="the allowed keys"):
                self.start_with(with_text(where, allowed))
            for line in ("ConditionPathExists=/nonexistent", "AssertPathExists=/x",
                         "ConditionHost=other", "ExecCondition=/bin/false",
                         "SuccessExitStatus=1", "TemporaryFileSystem=/etc",
                         "BindPaths=/tmp:/etc", "ReadOnlyPaths=/", "RootDirectory=/srv",
                         "Restart=on-failure", "User=root", "EnvironmentFile=-/x.env"):
                section = "Unit" if line.startswith(("Condition", "Assert")) else "Service"
                with self.subTest(where=where, line=line):
                    self.refuses(with_text(where, f"[{section}]\n{line}\n"),
                                 f"{section}.{line.split('=')[0]}")
            for text in ("[Install]\nWantedBy=multi-user.target\n",
                         "[X-Mine]\nDescription=x\n", "Description=before any section\n",
                         "[Service]\nnot a key line\n"):
                with self.subTest(where=where, text=text):
                    self.refuses(with_text(where, text), "the install-check unit")

    def test_the_key_list_reads_lines_as_systemd_does(self) -> None:
        # systemd.syntax(7), as systemd-analyze verify reads these: a comment
        # line is dropped before continuations are joined, so a backslash
        # ending a comment continues nothing, and a comment inside a
        # continued line is skipped; a doubled backslash is not a
        # continuation. A key hidden from the list would still be set.
        problem = run_module._check_unit_key_problem
        for text in ("[Service]\n# a note \\\nBindReadOnlyPaths=/x:/etc\n",
                     "[Service]\n; a note \\\nBindReadOnlyPaths=/x:/etc\n",
                     "[Service]\n   # an indented note \\\nBindReadOnlyPaths=/x:/etc\n",
                     "[Service]\nType=oneshot\\\\\nBindReadOnlyPaths=/x:/etc\n"):
            with self.subTest(text=text):
                self.assertIn("Service.BindReadOnlyPaths", problem(text) or "")
        # A comment inside a continued line is skipped, and the line goes on.
        self.assertIsNone(problem("[Service]\nExecStart=/a \\\n# between\n  /b\n"))
        self.assertIsNone(problem("[Service]\nExecStart=/a \\\n; between\n  /b\n"))
        # The joined line is one setting: the key after the comment is its value.
        self.assertIsNone(problem("[Service]\nExecStart=/a \\\n# c\nBindPaths=/x\n"))

    def test_the_check_ran_for_this_start_and_passed(self) -> None:
        for prop, signature, value in (
                ("ConditionResult", "b", False), ("Result", "s", "exit-code"),
                ("Result", "s", "timeout"), ("ExecMainCode", "i", 2),
                ("ExecMainCode", "i", 0), ("ExecMainStatus", "i", 1),
                ("ExecMainStatus", "i", 10)):
            with self.subTest(prop=prop, value=value):
                self.refuses(lambda fake, queue, p=prop, s=signature, v=value:
                             fake.set(CHECK_UNIT, p, s, v), prop)
        # A value of another JSON type under the right signature: Python's
        # True == 1 and 0 == False must not pass for an exit code or a
        # condition.
        for prop, signature, value in (("ExecMainCode", "i", True), ("ExecMainStatus", "i", False),
                                       ("ConditionResult", "b", 1)):
            with self.subTest(prop=prop, value=value):
                self.refuses(lambda fake, queue, p=prop, s=signature, v=value:
                             fake.set(CHECK_UNIT, p, s, v), prop)
        for prop, signature, value in (("Result", "b", True), ("ExecMainCode", "s", "1")):
            with self.subTest(prop=prop, signature=signature):
                self.refuses(lambda fake, queue, p=prop, s=signature, v=value:
                             fake.set(CHECK_UNIT, p, s, v), prop)

    def test_the_check_ran_after_the_previous_stop(self) -> None:
        for unit, prop, value in (
                # A run from before the previous stop (the inactive entry).
                (CHECK_UNIT, "ExecMainStartTimestampMonotonic", 1_000),
                (CHECK_UNIT, "ExecMainStartTimestampMonotonic", 500),
                # A stop by Restart=, with no inactive entry since.
                (OWN_UNIT, "ActiveExitTimestampMonotonic", 2_500),
                # Never ran, or never exited.
                (CHECK_UNIT, "ExecMainStartTimestampMonotonic", 0),
                (CHECK_UNIT, "ExecMainExitTimestampMonotonic", 0),
                # Exited after the queue started.
                (CHECK_UNIT, "ExecMainExitTimestampMonotonic", 5_001)):
            with self.subTest(unit=unit, prop=prop, value=value):
                self.refuses(lambda fake, queue, u=unit, p=prop, v=value:
                             fake.set(u, p, "t", v), "this start")
        # The first start ever: no previous stop at all.
        self.start_with(lambda fake, queue: (
            fake.set(OWN_UNIT, "InactiveEnterTimestampMonotonic", "t", 0),
            fake.set(OWN_UNIT, "ActiveExitTimestampMonotonic", "t", 0)))

    def test_the_check_unit_runs_nothing_else(self) -> None:
        for prop in ("ExecStartPreEx", "ExecStartPostEx", "ExecStopEx", "ExecStopPostEx"):
            with self.subTest(prop=prop):
                self.refuses(lambda fake, queue, p=prop: fake.set(
                    CHECK_UNIT, p, *FakeSystemd.entries(("/bin/true", ["/bin/true"], []))),
                    "nothing but its check")

    def check_refuses(self, entries) -> None:
        # Refused for its command line, not by a later check.
        self.refuses(lambda fake, queue: fake.set(CHECK_UNIT, "ExecStartEx",
                                                  *FakeSystemd.entries(*entries)),
                     "as its one command")

    def test_the_check_has_no_prefix(self) -> None:
        for flags in (["ignore-failure"], ["privileged"], ["no-setuid"]):
            with self.subTest(flags=flags):
                good = check_argv(self.root / "clean-install")
                self.check_refuses([(PINNED_PYTHON, good, flags)])

    def test_one_check_exactly(self) -> None:
        good = check_argv(self.root / "clean-install")
        self.check_refuses([])
        self.check_refuses([(PINNED_PYTHON, good, []), (PINNED_PYTHON, good, [])])
        # "@": argv[0] shows the pinned python while systemd runs another.
        self.check_refuses([("/run/evil", good, [])])

    def test_only_the_exact_check_line_passes(self) -> None:
        good = check_argv(self.root / "clean-install")
        rest = good[5:]
        for name, argv in (
            ("no store pin", ["/usr/bin/python3", *good[1:]]),
            ("a python name with a variable", ["/nix/store/0123456789abcdfghijklmnpqrsvwxyz-"
                                               "python3${X}/bin/python3", *good[1:]]),
            ("no -I", [PINNED_PYTHON, "-S", *good[3:]]),
            ("no -S", [PINNED_PYTHON, "-I", *good[3:]]),
            ("-S before -I", [PINNED_PYTHON, "-S", "-I", *good[3:]]),
            ("another flag for -S", [PINNED_PYTHON, "-I", "-B", *good[3:]]),
            ("a script outside the store", [*good[:3], "/var/lib/landing-queue-root/"
                                            "installcheck.py", *good[4:]]),
            ("a relative script", [*good[:3], "installcheck.py", *good[4:]]),
            ("a script with a variable", [*good[:3], "/nix/store/0123456789abcdfghijklmnpqrsvwxyz"
                                          "-x/${D}/installcheck.py", *good[4:]]),
            ("a script through ..", [*good[:3], "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-x/"
                                     "../installcheck.py", *good[4:]]),
            ("another script", [*good[:3], STORE_CHECK.replace("installcheck", "other"),
                                *good[4:]]),
            ("no record sha", [x for i, x in enumerate(good)
                               if i not in (good.index("--install-record-sha256"),
                                            good.index("--install-record-sha256") + 1)]),
            ("a short sha", [x if x != "e" * 64 else "e" * 63 for x in good]),
            ("no --install", [x for i, x in enumerate(good)
                              if i not in (good.index("--install"), good.index("--install") + 1)]),
            ("--install twice", [*good, "--install", "/elsewhere"]),
            ("an unknown option", [*good, "--extra", "x"]),
            ("a missing value", [*good, "--instance-file"]),
            ("a module", [PINNED_PYTHON, "-I", "-S", "-m", "landing_queue.installcheck",
                          "verify-install", *rest]),
        ):
            with self.subTest(name=name):
                self.check_refuses([(argv[0], argv, [])])
                self.assertFalse(run_module._argv_runs_install_check(argv))
        self.assertTrue(run_module._argv_runs_install_check(good))

    def test_the_check_must_be_this_install_s(self) -> None:
        def another_program(fake, queue):
            queue.read_install_check = lambda path: b"print('ok')\n"
        self.refuses(another_program, "not this install's installcheck.py")

        def another_install(fake, queue):
            fake.install = self.root / "elsewhere"
        self.refuses(another_install, "not this install")

    def test_the_check_must_check_the_queue_s_instance_files(self) -> None:
        instance = self.pinned_dir / "gate.env"
        instance.write_text("LANDING_REPO=proj\n")
        instance.chmod(0o644)

        def unchecked(fake, queue):
            fake.instance_files = [instance]
            fake.set(CHECK_UNIT, "ExecStartEx", *FakeSystemd.entries(
                (PINNED_PYTHON, check_argv(queue.install_dir), [])))
        self.refuses(unchecked, "instance files")

        def extra(fake, queue):
            fake.set(CHECK_UNIT, "ExecStartEx", *FakeSystemd.entries(
                (PINNED_PYTHON, check_argv(queue.install_dir, [instance]), [])))
        self.refuses(extra, "instance files")

        def both(fake, queue):
            fake.instance_files = [instance]
        self.start_with(both)

    def test_an_unreadable_answer_refuses(self) -> None:
        good = FakeSystemd.entries((PINNED_PYTHON, check_argv(self.root / "clean-install"),
                                    []))[1][0]
        for shown in ("", "{ path=/x ; argv[]=/x ; flags= ; }",
                      json.dumps({"type": "a(sasasttttuu)", "data": [good]}),
                      json.dumps({"type": "a(sasasttttuii)", "data": [good[:9]]}),
                      json.dumps({"type": "a(sasasttttuii)", "data": [[*good, 0]]}),
                      json.dumps({"type": "a(sasasttttuii)", "data": ["/x"]}),
                      json.dumps({"type": "a(sasasttttuii)", "data": [[1, *good[1:]]]}),
                      json.dumps({"type": "a(sasasttttuii)",
                                  "data": [[good[0], [1, 2], *good[2:]]]}),
                      json.dumps({"type": "a(sasasttttuii)",
                                  "data": [[good[0], good[1], "privileged", *good[3:]]]}),
                      # Flags that are not a list, though empty in effect.
                      json.dumps({"type": "a(sasasttttuii)",
                                  "data": [[good[0], good[1], "", *good[3:]]]}),
                      json.dumps({"type": "a(sasasttttuii)", "data": {"x": 1}})):
            with self.subTest(shown=shown[:40]):
                self.refuses(lambda fake, queue, s=shown: fake.overrides.__setitem__(
                    (CHECK_UNIT, "ExecStartEx"), s))

    def test_an_environment_files_answer_of_another_shape_refuses(self) -> None:
        for shown in (json.dumps({"type": "as", "data": ["/etc/x.env"]}),
                      json.dumps({"type": "a(sb)", "data": [["/etc/x.env"]]}),
                      json.dumps({"type": "a(sb)", "data": [[1, False]]}),
                      json.dumps({"type": "a(sb)", "data": ["/etc/x.env"]}),
                      "not json"):
            with self.subTest(shown=shown), self.assertRaises(ConfigError) as caught:
                self.start_with(lambda fake, queue, s=shown: fake.overrides.__setitem__(
                    (OWN_UNIT, "EnvironmentFiles"), s))
            self.assertIn("systemd", str(caught.exception))


class ExampleUnitsTest(unittest.TestCase):
    """The deploy examples pass the checks a switch-on start makes."""

    HASH = "0123456789abcdfghijklmnpqrsvwxyz"
    FILLED = {"<hash>-python3-<version>": f"{HASH}-python3-3.12.8",
              "<hash>-landing-queue-installcheck": f"{HASH}-landing-queue-installcheck",
              "<the install>": "/opt/landing-queue",
              "<the install record's sha256>": "e" * 64,
              "<the pinned git, by store path>": f"/nix/store/{HASH}-git-2.47/bin/git",
              "<the pinned configuration's sha256>": "d" * 64,
              "<the signing public key's sha256>": "c" * 64}

    def lines(self, name: str) -> list[str]:
        root = Path(run_module.__file__).resolve().parents[2]
        text = re.sub(r"\\\n[ \t]*", " ", (root / "deploy" / name).read_text())
        for placeholder, value in self.FILLED.items():
            text = text.replace(placeholder, value)
        return [line.strip() for line in text.splitlines()
                if line.strip() and not line.startswith("#")]

    def test_the_install_check_unit(self) -> None:
        lines = self.lines("landing-queue-install-check@.service.example")
        argv = shlex.split([line for line in lines if line.startswith("ExecStart=")][-1]
                           [len("ExecStart="):])
        self.assertTrue(run_module._argv_runs_install_check(argv), argv)
        # The example sets only keys the start allows.
        root = Path(run_module.__file__).resolve().parents[2]
        text = (root / "deploy" / "landing-queue-install-check@.service.example").read_text()
        self.assertIsNone(run_module._check_unit_key_problem(text))
        self.assertIn("Type=oneshot", lines)
        self.assertIn("RemainAfterExit=no", lines)
        for absent in ("EnvironmentFile=", "Environment=", "PassEnvironment=", "User=",
                       "Group=", "DynamicUser=", "ExecStartPre=", "ExecStartPost="):
            self.assertFalse([line for line in lines if line.startswith(absent)], absent)

    def test_the_queue_drop_in(self) -> None:
        lines = self.lines("security-flags.conf.example")
        unit = "landing-queue-install-check@%i.service"
        self.assertIn(f"Requires={unit}", lines)
        self.assertIn(f"After={unit}", lines)
        argv = shlex.split([line for line in lines if line.startswith("ExecStart=")][-1]
                           [len("ExecStart="):])
        self.assertIsNotNone(run_module._PINNED_PYTHON.fullmatch(argv[0]))
        self.assertEqual(argv[1:6], ["-s", "-P", "-m", "landing_queue.cli", "run"])
        self.assertEqual(argv[argv.index("--install-check-unit") + 1], unit)
        self.assertFalse([line for line in lines if "installcheck" in line
                          and line.startswith("ExecStartPre")])

    def test_the_queue_drop_in_replaces_the_template_s_other_commands(self) -> None:
        # The template's ExecStartPre= runs from the queue's home through
        # env, with a python the instance file names. The drop-in empties it
        # first, then gives only commands the switch-on start accepts.
        lines = self.lines("security-flags.conf.example")
        pre = [line[len("ExecStartPre="):] for line in lines if line.startswith("ExecStartPre=")]
        self.assertEqual(pre[0], "", "the drop-in must empty ExecStartPre= first")
        self.assertGreater(len(pre), 1, "the template check (Q7) is given again")
        for command in pre[1:]:
            argv = shlex.split(command)
            self.assertTrue(run_module._pinned_queue_command((argv[0], argv, set())), argv)
        self.assertIn("check-unit", pre[1].split())
        self.assertEqual([line for line in lines if line.startswith("WorkingDirectory=")],
                         ["WorkingDirectory=/"])
        for prop in ("ExecCondition=", "ExecStartPost=", "ExecReload=", "ExecStop=",
                     "ExecStopPost="):
            self.assertFalse([line for line in lines if line.startswith(prop)], prop)


class BusctlTest(unittest.TestCase):
    """busctl is run by its absolute path, with an environment of its own."""

    def test_the_command(self) -> None:
        self.assertEqual(
            run_module.busctl_argv("landing-queue@a.service", "Environment",
                                   run_module.SERVICE, busctl="/run/current-system/sw/bin/busctl"),
            ["/run/current-system/sw/bin/busctl", "--system", "--json=short", "get-property",
             "org.freedesktop.systemd1",
             "/org/freedesktop/systemd1/unit/landing_2dqueue_40a_2eservice",
             "org.freedesktop.systemd1.Service", "Environment"])

    def test_it_is_found_by_absolute_path_only(self) -> None:
        with mock.patch.object(run_module, "BUSCTL_PATHS", ("/nonexistent/busctl",)), \
                mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}):
            with self.assertRaises(ConfigError):
                run_module._busctl()
        for path in run_module.BUSCTL_PATHS:
            self.assertTrue(path.startswith("/"))

    def test_it_runs_with_its_own_environment(self) -> None:
        seen = {}

        def fake_run(argv, **kwargs):
            seen["argv"], seen["env"] = argv, kwargs.get("env")
            return subprocess.CompletedProcess(argv, 0, '{"type":"as","data":[]}', "")

        with mock.patch.object(run_module, "_busctl", lambda: "/abs/busctl"), \
                mock.patch.object(run_module.subprocess, "run", fake_run), \
                mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/tmp/evil",
                                             "LD_PRELOAD": "/tmp/x.so"}):
            run_module._busctl_get("a.service", run_module.UNIT, "Requires")
        self.assertEqual(seen["argv"][0], "/abs/busctl")
        envcheck.assert_environment_equal(self, seen["env"], {"LC_ALL": "C"})


class SystemdUnitTest(unittest.TestCase):
    """Which unit the queue runs in, and its bus object path."""

    def test_a_system_service_is_found(self) -> None:
        self.assertEqual(run_module._unit_from_cgroup("0::/system.slice/landing-queue@a.service\n"),
                         "landing-queue@a.service")

    def test_a_user_manager_refuses(self) -> None:
        with self.assertRaises(ConfigError) as caught:
            run_module._unit_from_cgroup("0::/user.slice/user-991.slice/user@991.service/"
                                         "app.slice/landing-queue.service\n")
        self.assertIn("system unit", str(caught.exception))

    def test_no_service_refuses(self) -> None:
        for text in ("0::/user.slice/user-991.slice/session-3.scope\n", ""):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                run_module._unit_from_cgroup(text)

    def test_the_object_path_is_escaped_as_systemd_does(self) -> None:
        self.assertEqual(run_module._unit_object_path("landing-queue@a.service"),
                         "/org/freedesktop/systemd1/unit/landing_2dqueue_40a_2eservice")
        self.assertEqual(run_module._unit_object_path("1x.service"),
                         "/org/freedesktop/systemd1/unit/_31x_2eservice")
