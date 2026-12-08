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
import socket
import sys
import textwrap
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.bounces import read_records
from landing_queue.lease import acquire
from landing_queue.processes import ProcessIdentity
from landing_queue.registry import close, entry, register
from landing_queue.run import ConfigError, InstanceConfig, Queue, sd_notify
from landing_queue.state import QueueState, StateError, load_state, save_state
from landing_queue.statusrec import format_status, read_status
from landing_queue.store import RecordStore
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
        queue = Queue(config, clock=self.clock, log=self.logged.append, poll=0.05)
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
                           ("LANDING_LEASE_TTL", "60"), ("LANDING_INTERVAL", "soon"),
                           ("LANDING_STORE_BRANCH", "-x")):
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
                in_flight={"tip": "7" * 40, "base": "8" * 40},
                last_landing_at=T0, restarts=[T0, T0 + 1], alerts={"stalled": T0},
                counters={"bounces_total{reason=\"red\"}": 3})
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
        save_state(state_dir / "state.json", QueueState(in_flight={"tip": tip, "base": base}))
        queue = self.queue()
        queue.start()
        self.assertIsNone(queue.state.in_flight)
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, tip))
        steps = self.steps_run()
        queue.round()
        self.assertEqual(self.steps_run(), steps, "the landed snapshot is not gated again")

    def test_a_batch_in_flight_that_did_not_land_is_abandoned(self) -> None:
        a = self.branch("a")
        state_dir = Path(self.env["LANDING_STATE_DIR"])
        state_dir.mkdir(parents=True)
        save_state(state_dir / "state.json",
                   QueueState(in_flight={"tip": "9" * 40, "base": self.origin_main()}))
        queue = self.queue()
        queue.start()
        self.assertIsNone(queue.state.in_flight)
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
                          queue.state.in_flight), ({}, {}, None))
        self.assertTrue(list(state_dir.glob("state.json.bad-*")))
        self.assertTrue(any("state" in d[1] for d in self.deliveries() if d[0] == "owner:queue"))


class AlertTest(LoopFixture):
    def owner_alerts(self) -> list[str]:
        return [d[1] for d in self.deliveries() if d[0] == "owner:queue"]

    def test_a_candidate_waiting_an_hour_alerts_once_until_it_clears(self) -> None:
        self.branch("infra", {"INFRA": "x"})
        queue = self.queue()
        queue.start()
        queue.round()
        self.assertFalse(any("waited" in a for a in self.owner_alerts()))
        self.clock.now += 61 * 60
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
        # A snapshot no longer postponed is forgotten.
        judge_postponed(state, [], T0 + 3700)
        self.assertEqual(state.postponed_since, {})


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


if __name__ == "__main__":
    unittest.main()
