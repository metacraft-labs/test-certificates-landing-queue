"""Bounce records, notices, and reporting a round (policy "Bounces Go to the Author").

The record store, the project and its batches are real git repositories
(see ``gitfixture``). The notify command is a real process: a small
Python script, written by each test, that appends the arguments it was
given to a file and exits with the status the test chose for that
address. That stand-in is justified: a project's real notifier
(``fleet-campaign send`` for reprobuild) reaches other machines, and the
queue's contract with it is only its argv, its exit status and its time
limit, which the script exercises exactly. The gate outcomes behind red
bounces are scripted, as in ``test_landing``, whose header justifies it.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import Scratch, git, pin_git_environment

from landing_queue.batch import LeftOut, Merged
from landing_queue.bounces import (
    TEXT_BYTES, TEXT_LINES, BounceRecord, BounceError, from_gate, from_ineligible,
    from_left_out, parse_record, read_records, record_path, serialize_record, write_record,
)
from landing_queue.collect import Candidate, Ineligible
from landing_queue.gate import LANDED, RED, TIMEOUT, GateOutcome
from landing_queue.landing import Bounce, LandingResult
from landing_queue.notices import NotifySettings, parse_session, send
from landing_queue.registry import entry, register
from landing_queue.report import landing_merge, report_round
from landing_queue.store import RecordStore

NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
A, B, C, D = "a" * 40, "b" * 40, "c" * 40, "d" * 40
NIM = r"^(?P<path>[^\s(]+\.nim)\(\d+, \d+\) Error:"


class StoreFixture(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.root = self.scratch.root
        self.scratch.origin("records")
        self.store = RecordStore(self.scratch.clone("records", self.root / "records"),
                                 branch="main")

    def notifier(self, failing: tuple[str, ...] = (), sleep: float = 0.0,
                 timeout: float = 30) -> NotifySettings:
        """A notify command that logs its argv; ``failing`` addresses exit 1."""
        self.sent = self.root / "sent.jsonl"
        script = self.root / "notify.py"
        script.write_text(
            "import json, sys, time\n"
            f"time.sleep({sleep})\n"
            f"with open({str(self.sent)!r}, 'a') as out:\n"
            "    out.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            f"sys.exit(1 if sys.argv[1] in {list(failing)!r} else 0)\n"
        )
        return NotifySettings(
            (sys.executable, str(script), "{to}", "{host}", "{window}", "{message}"), timeout)

    def deliveries(self) -> list[list[str]]:
        if not self.sent.exists():
            return []
        return [json.loads(line) for line in self.sent.read_text().splitlines()]


class RecordTest(StoreFixture):
    def record(self, **changes) -> BounceRecord:
        base = BounceRecord(
            repo="proj", branch="feat/x", snapshot=A, reason="conflict",
            detail="does not merge cleanly", tried_against=B, bounced_at="2026-12-07T12:00:00Z",
            session="host:w@m:mw", merge_base=C, paths=("x.txt",),
            hunks=("CONFLICT (content): Merge conflict in x.txt", "<<<<<<< b", "ours",
                   "=======", 'th"eirs\\ \t', ">>>>>>> a"),
            instruction="merge origin/agents into your branch, fix, and push again",
        )
        return replace(base, **changes)

    def test_round_trip(self) -> None:
        for record in (
            self.record(),
            self.record(reason="red", gate_tip=D, diagnostics=("src/a.nim(1, 1) Error: x",),
                        output=("FAILED",), remote_output=("remote: no",), hook="nim check",
                        log="/var/lib/q/gate.log", gate_host="gate-1", hunks=()),
            self.record(reason="R1", tried_against=None, merge_base=None, paths=(), hunks=()),
        ):
            with self.subTest(reason=record.reason):
                self.assertEqual(parse_record(serialize_record(record)), record)

    def test_the_path_is_per_branch_and_snapshot(self) -> None:
        self.assertEqual(record_path("proj", "feat/x", A), f"landing/proj/bounces/feat/x/{A}.toml")
        for bad in (("../p", "b", A), ("proj", "-b", A), ("proj", "b", "abc")):
            with self.subTest(bad=bad), self.assertRaises(BounceError):
                record_path(*bad)

    def test_text_is_capped_and_detail_is_one_line(self) -> None:
        many = tuple(f"line {n}" for n in range(1000))
        record = self.record(hunks=many, detail="first\nsecond\x1b[31m", diagnostics=many,
                             output=many)
        written = parse_record(serialize_record(record))
        for name in ("hunks", "diagnostics", "output"):
            field = getattr(written, name)
            self.assertLessEqual(len(field), TEXT_LINES, name)
            self.assertLessEqual(sum(len(x) + 1 for x in field), TEXT_BYTES, name)
            # Capping what is capped changes nothing.
            again = parse_record(serialize_record(written))
            self.assertEqual(getattr(again, name), field, name)
            self.assertRegex(field[-1], r"\d+ more lines? not shown")
        self.assertEqual(written.detail, "first second\\x1b[31m")
        wide = parse_record(serialize_record(self.record(hunks=("x" * 40000,))))
        self.assertLessEqual(len(wide.hunks[0]), TEXT_BYTES)

    def test_what_could_not_be_read_back_is_never_written(self) -> None:
        blank = parse_record(serialize_record(self.record(detail=" \n ")))
        self.assertEqual(blank.detail, "bounced (conflict)")
        for bad in (self.record(reason="Whim!"), self.record(merge_base="nope"),
                    self.record(snapshot="abc")):
            with self.subTest(bad=bad), self.assertRaises(BounceError):
                serialize_record(bad)
        with self.assertRaises(BounceError):
            write_record(self.store, self.record(reason="Whim!"))
        self.assertEqual(read_records(self.store, "proj", "feat/x"), [])

    def test_control_characters_are_escaped_in_every_text(self) -> None:
        record = parse_record(serialize_record(self.record(
            output=("\x1b[31mFAILED\x1b[0m\tdone",), hook="h\x07", session="h:w")))
        self.assertEqual(record.output, ("\\x1b[31mFAILED\\x1b[0m\tdone",))
        self.assertEqual(record.hook, "h\\x07")

    def test_parse_refuses_what_is_not_a_record(self) -> None:
        good = serialize_record(self.record())
        for text, fragment in (
            ("not toml [", "not valid TOML"),
            (good.replace('reason = "conflict"', 'reason = "Whim!"'), "reason"),
            (good.replace(A, "zz"), "snapshot"),
            (good.replace("landing-queue.bounce.v1", "other.v9"), "schema"),
            (good.replace('detail = ', 'detail = 3 #'), "detail"),
        ):
            with self.subTest(fragment=fragment), self.assertRaises(BounceError) as caught:
                parse_record(text)
            self.assertIn(fragment, str(caught.exception))

    def test_write_keeps_the_first_record_of_a_snapshot(self) -> None:
        first = write_record(self.store, self.record())
        self.assertEqual(first, self.record())
        again = write_record(self.store, self.record(detail="a later attempt"))
        self.assertEqual(again.detail, "does not merge cleanly")
        raw = self.store.read(record_path("proj", "feat/x", A)).decode()
        self.assertEqual(parse_record(raw), self.record())
        write_record(self.store, self.record(snapshot=D, reason="red"))
        self.assertEqual([r.snapshot for r in read_records(self.store, "proj", "feat/x")],
                         sorted([A, D]))
        self.assertEqual(read_records(self.store, "proj", "other"), [])

    def test_from_ineligible(self) -> None:
        item = Ineligible("feat/x", A, "R2", "does not contain the landing merge " + B[:12])
        record = from_ineligible("proj", item, landing_branch="agents", landing_tip=C,
                                 merge_base=D, session="h:w", now=NOW)
        self.assertEqual((record.reason, record.tried_against, record.merge_base),
                         ("R2", C, D))
        self.assertIn("merge origin/agents into your branch", record.instruction)
        self.assertEqual(record.bounced_at, "2026-12-07T12:00:00Z")

    def test_from_left_out(self) -> None:
        item = LeftOut("feat/x", A, "conflict", ("x.txt",), "does not merge", tip=B,
                       merge_base=C, hunks=("<<<<<<< b",))
        record = from_left_out("proj", item, landing_branch="agents", session="h:w", now=NOW)
        self.assertEqual((record.reason, record.tried_against, record.merge_base, record.paths,
                          record.hunks), ("conflict", B, C, ("x.txt",), ("<<<<<<< b",)))
        self.assertIn("merge origin/agents into your branch", record.instruction)

    def test_from_gate_extracts_the_diagnostics_from_the_log(self) -> None:
        log = self.root / "gate.log"
        log.write_text("compiling\nsrc/a.nim(3, 7) Error: undeclared identifier: 'x'\n"
                       "more noise\nsrc/b.nim(1, 1) Error: type mismatch\n")
        outcome = GateOutcome(RED, "check", "the check failed", lines=("tail 1", "tail 2"),
                              remote_lines=("remote: x",), hook="nim check", log=str(log))
        bounce = Bounce(Merged("feat/x", A, D), RED, outcome, paths=("src/a.nim",), tip=D, base=B)
        record = from_gate("proj", bounce, landing_branch="agents", session="h:w", now=NOW,
                           diagnostics=(NIM,), merge_base=C, gate_host="gate-1")
        self.assertEqual(record.diagnostics,
                         ("src/a.nim(3, 7) Error: undeclared identifier: 'x'",
                          "src/b.nim(1, 1) Error: type mismatch"))
        self.assertEqual((record.gate_tip, record.tried_against, record.merge_base),
                         (D, B, C))
        self.assertEqual((record.output, record.remote_output, record.hook, record.log,
                          record.gate_host, record.paths),
                         (("tail 1", "tail 2"), ("remote: x",), "nim check", str(log),
                          "gate-1", ("src/a.nim",)))
        self.assertIn("the check failed", record.detail)
        timeout = from_gate("proj", replace(bounce, reason="gate-timeout",
                                            outcome=GateOutcome(TIMEOUT, "check", "too slow")),
                            landing_branch="agents", session="", now=NOW, diagnostics=(NIM,))
        self.assertEqual(timeout.reason, "gate-timeout")

    def test_a_log_that_is_not_utf8_still_makes_a_record(self) -> None:
        log = self.root / "gate.log"
        log.write_bytes(b"src/caf\xe9.nim(1, 1) Error: bad byte \xff\n")
        outcome = GateOutcome(RED, "check", "red\udcff", lines=("tail \udce9",), log=str(log))
        bounce = Bounce(Merged("b", A, D), RED, outcome, tip=D, base=B)
        record = from_gate("proj", bounce, landing_branch="agents", session="", now=NOW,
                           diagnostics=(NIM,))
        written = write_record(self.store, record)
        self.assertEqual(len(written.diagnostics), 1)
        self.assertIn("Error: bad byte", written.diagnostics[0])
        stored = read_records(self.store, "proj", "b")[0]
        self.assertEqual(stored, written)
        self.assertIn("\\udce9", stored.output[0])

    def test_a_no_verdict_strike_out_has_its_own_reason(self) -> None:
        from landing_queue.gate import NO_VERDICT
        outcome = GateOutcome(NO_VERDICT, "killed", "the step was killed")
        bounce = Bounce(Merged("b", A, D), "no-verdict", outcome, tip=D, base=B)
        record = from_gate("proj", bounce, landing_branch="agents", session="", now=NOW)
        self.assertEqual(record.reason, "no-verdict")
        self.assertIn("no verdict on this snapshot twice", record.instruction)
        self.assertNotIn("fix it", record.instruction)
        self.assertEqual(parse_record(serialize_record(record)), record)

    def test_from_gate_without_a_readable_log(self) -> None:
        outcome = GateOutcome(RED, "check", "red", lines=("src/a.nim(1, 1) Error: x",),
                              log=str(self.root / "missing.log"))
        bounce = Bounce(Merged("b", A, D), RED, outcome, tip=D, base=B)
        record = from_gate("proj", bounce, landing_branch="agents", session="", now=NOW,
                           diagnostics=(NIM,))
        self.assertEqual(record.diagnostics, ("src/a.nim(1, 1) Error: x",))


class SessionTest(unittest.TestCase):
    def test_session_and_manager(self) -> None:
        session, manager = parse_session("bare-1:land-queue3@agent-upgrades@m4:rq-reform-mgr")
        self.assertEqual((session.to, session.host, session.window),
                         ("bare-1:land-queue3@agent-upgrades", "bare-1",
                          "land-queue3@agent-upgrades"))
        self.assertEqual((manager.host, manager.window), ("m4", "rq-reform-mgr"))
        alone, none = parse_session("bare-1:land-queue3@agent-upgrades")
        self.assertEqual((alone.host, alone.window, none),
                         ("bare-1", "land-queue3@agent-upgrades", None))
        plain, manager = parse_session("h:w@m:x@y")
        self.assertEqual((plain.to, manager.to), ("h:w", "m:x@y"))
        handle, manager = parse_session("ah-7f3a@mgr:w")
        self.assertEqual((handle.to, handle.host, manager.to), ("ah-7f3a", "", "mgr:w"))
        odd, none = parse_session("-oProxyCommand=x:y")
        self.assertEqual((odd.host, none), ("", None))
        bare, none = parse_session("ah-session-42")
        self.assertEqual((bare.to, bare.host, bare.window, none), ("ah-session-42", "", "", None))

    def test_an_empty_session_has_no_address(self) -> None:
        self.assertEqual(parse_session(""), (None, None))
        self.assertEqual(parse_session("  "), (None, None))


class SendTest(StoreFixture):
    def test_the_command_gets_the_address_and_one_line(self) -> None:
        delivery = send(self.notifier(), "h:w@m:mw", "bounced\nsee the record")
        self.assertEqual((delivery.delivered_to, delivery.errors), ("h:w", ()))
        self.assertEqual(self.deliveries(), [["h:w", "h", "w", "bounced see the record"]])

    def test_a_placeholder_inside_a_value_is_not_expanded_again(self) -> None:
        send(self.notifier(), "h:{message}", "text {to}")
        self.assertEqual(self.deliveries(), [["h:{message}", "h", "{message}", "text {to}"]])

    def test_a_failed_delivery_goes_to_the_manager(self) -> None:
        delivery = send(self.notifier(failing=("h:w",)), "h:w@m:mw", "bounced")
        self.assertEqual(delivery.delivered_to, "m:mw")
        self.assertEqual(len(delivery.errors), 1)
        sent = self.deliveries()
        self.assertEqual([s[0] for s in sent], ["h:w", "m:mw"])
        self.assertIn("could not be delivered to h:w", sent[1][3])
        self.assertIn("bounced", sent[1][3])

    def test_with_no_one_reached_the_errors_say_why(self) -> None:
        delivery = send(self.notifier(failing=("h:w", "m:mw")), "h:w@m:mw", "x")
        self.assertIsNone(delivery.delivered_to)
        self.assertEqual(len(delivery.errors), 2)
        self.assertIn("exit 1", delivery.errors[0])
        alone = send(self.notifier(failing=("h:w",)), "h:w", "x")
        self.assertIsNone(alone.delivered_to)
        self.assertIn("no manager", alone.errors[-1])
        nobody = send(self.notifier(), "", "x")
        self.assertIsNone(nobody.delivered_to)
        self.assertIn("no session", nobody.errors[0])

    def test_an_address_that_looks_like_an_option_is_not_sent_to(self) -> None:
        for session in ("-oProxyCommand=x", "h:w\x00", "a b", "h:\u202ew", "h:w\x9b"):
            with self.subTest(session=session):
                delivery = send(self.notifier(), session, "x")
                self.assertIsNone(delivery.delivered_to)
                self.assertIn("not an address", delivery.errors[0])
        self.assertEqual(self.deliveries(), [])

    def test_a_message_carries_no_terminal_controls(self) -> None:
        send(self.notifier(), "h:w", "red \x1b[2J\u202eevil\x9b")
        self.assertEqual(self.deliveries()[0][3], "red \\x1b[2J\\u202eevil\\x9b")

    def test_a_notifier_that_hangs_is_stopped(self) -> None:
        delivery = send(self.notifier(sleep=30, timeout=0.5), "h:w", "x")
        self.assertIsNone(delivery.delivered_to)
        self.assertIn("did not finish", delivery.errors[0])

    def test_a_notifier_that_leaves_a_child_behind_is_not_waited_for(self) -> None:
        script = self.root / "forks.py"
        script.write_text(
            "import subprocess, sys\n"
            # A child that keeps the notifier's output open long after it exits.
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "print('sent')\n")
        settings = NotifySettings((sys.executable, str(script), "{to}"), 10)
        import time
        started = time.monotonic()
        delivery = send(settings, "h:w", "x")
        self.assertEqual(delivery.delivered_to, "h:w")
        self.assertLess(time.monotonic() - started, 8)

    def test_a_notifier_that_cannot_start(self) -> None:
        settings = NotifySettings((str(self.root / "no-such-notifier"), "{to}"), 5)
        delivery = send(settings, "h:w", "x")
        self.assertIsNone(delivery.delivered_to)
        self.assertIn("cannot run", delivery.errors[0])


class ReportTest(StoreFixture):
    """A round's outcome, as the run loop hands it over: records, registry, notices."""

    def setUp(self) -> None:
        super().setUp()
        self.scratch.origin("proj")
        self.seed = self.scratch.seed("proj")
        self.gate = self.scratch.clone("proj", self.root / "gate")
        self.base = git(self.seed, "rev-parse", "main")
        self.sessions: dict[str, str] = {}

    def branch(self, name: str, start: str | None = None) -> str:
        git(self.seed, "switch", "--quiet", "-C", name, start or self.base)
        (self.seed / f"{name}.txt").write_text(name + "\n")
        git(self.seed, "add", f"{name}.txt")
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        git(self.seed, "switch", "--quiet", "main")
        git(self.gate, "fetch", "--quiet", "origin", f"+refs/heads/{name}:refs/remotes/origin/{name}")
        self.sessions[name] = f"host:{name}@mgr:{name}-mgr"
        register(self.store, "proj", name, session=self.sessions[name], registered_by="t", now=NOW)
        return git(self.seed, "rev-parse", name)

    def land_merges(self, *snapshots: str) -> list[str]:
        """Merge each snapshot --no-ff onto main, push, and return the merges."""
        git(self.seed, "switch", "--quiet", "main")
        merges = []
        for snapshot in snapshots:
            git(self.seed, "merge", "--quiet", "--no-ff", "-m", f"land {snapshot[:7]}", snapshot)
            merges.append(git(self.seed, "rev-parse", "HEAD"))
        git(self.seed, "push", "--quiet", "origin", "main")
        git(self.gate, "fetch", "--quiet", "origin")
        return merges

    def report(self, result: LandingResult, ineligible=(), notify=None, landing_tip=None):
        return report_round(
            self.store, "proj", self.gate, "main", self.sessions,
            landing_tip or git(self.gate, "rev-parse", "origin/main"), list(ineligible),
            result, notify, diagnostics=(NIM,), now=NOW, gate_host="gate-1",
        )

    def test_landings_are_recorded_then_announced(self) -> None:
        a, b = self.branch("a"), self.branch("b")
        merges = self.land_merges(a, b)
        result = LandingResult(landed=[("a", a), ("b", b)], landed_tip=merges[-1])
        alerts = self.report(result, notify=self.notifier())
        self.assertEqual(alerts, [])
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, merges[0]))
        self.assertEqual(entry(self.store, "proj", "b").last_landed, (b, merges[1]))
        sent = self.deliveries()
        self.assertEqual([s[0] for s in sent], ["host:a", "host:b"])
        self.assertIn(f"landed on main as {merges[0][:12]}", sent[0][3])

    def test_a_carried_candidate_s_landing_merge_is_its_carrier_s(self) -> None:
        small = self.branch("small")
        big = self.branch("big", start=small)
        merges = self.land_merges(big)
        self.assertEqual(landing_merge(self.gate, small, merges[0]), merges[0])
        result = LandingResult(landed=[("big", big), ("small", small)], landed_tip=merges[0])
        self.report(result)
        self.assertEqual(entry(self.store, "proj", "small").last_landed, (small, merges[0]))

    def test_the_landing_merge_is_the_oldest_first_parent_merge_containing_it(self) -> None:
        a, b = self.branch("a"), self.branch("b")
        merges = self.land_merges(a, b)
        self.assertEqual(landing_merge(self.gate, a, merges[1]), merges[0])
        self.assertEqual(landing_merge(self.gate, b, merges[1]), merges[1])
        self.assertIsNone(landing_merge(self.gate, self.branch("c"), merges[1]))

    def test_a_snapshot_on_the_first_parent_history_is_its_own_landing(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "direct.txt").write_text("d\n")
        git(self.seed, "add", "direct.txt")
        git(self.seed, "commit", "--quiet", "-m", "direct")
        direct = git(self.seed, "rev-parse", "HEAD")
        merges = self.land_merges(self.branch("a"))
        self.assertEqual(landing_merge(self.gate, direct, merges[0]), direct)
        self.assertEqual(landing_merge(self.gate, direct, direct), direct)

    def test_a_landing_that_cannot_be_recorded_is_an_alert(self) -> None:
        a = self.branch("a")
        stray = self.branch("stray")
        merges = self.land_merges(a, stray)
        # "stray" is on main but its registry entry is gone.
        self.store.update("landing/proj/branches/stray.toml", lambda old: None, "drop")
        result = LandingResult(landed=[("stray", stray), ("a", a)], landed_tip=merges[-1])
        alerts = self.report(result, notify=self.notifier())
        self.assertEqual(len(alerts), 1)
        self.assertIn("cannot record the landing of stray", alerts[0])
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, merges[0]))
        # No notice announces a landing the registry does not hold.
        self.assertEqual([d[0] for d in self.deliveries()], ["host:a"])

    def test_notices_past_the_budget_are_not_sent(self) -> None:
        a, b = self.branch("a"), self.branch("b")
        result = LandingResult(bounces=[
            Bounce(Merged(n, s, D), RED, GateOutcome(RED, "check", "x"), tip=D, base=A)
            for n, s in (("a", a), ("b", b))])
        alerts = report_round(
            self.store, "proj", self.gate, "main", self.sessions, None, [], result,
            self.notifier(sleep=1.5), diagnostics=(), now=NOW, notice_budget=1.0)
        self.assertEqual([d[0] for d in self.deliveries()], ["host:a"])
        self.assertEqual(len(alerts), 1)
        self.assertIn("notices not sent", alerts[0])
        self.assertIn("b (its bounce (red))", alerts[0])
        self.assertEqual(len(read_records(self.store, "proj", "b")), 1)

    def test_every_kind_of_bounce_is_recorded_and_sent(self) -> None:
        ineligible_tip = self.branch("late")
        conflicted = self.branch("conflicted")
        red = self.branch("red")
        tip = git(self.gate, "rev-parse", "origin/main")
        log = self.root / "gate.log"
        log.write_text("src/red.nim(2, 2) Error: broken\n")
        outcome = GateOutcome(RED, "check", "the check failed", lines=("FAILED",), log=str(log))
        result = LandingResult(
            left_out=[LeftOut("conflicted", conflicted, "conflict", ("x.txt",), "no merge",
                              tip=tip, merge_base=self.base, hunks=("<<<<<<< ours",))],
            bounces=[Bounce(Merged("red", red, D), RED, outcome, tip=D, base=tip)],
        )
        ineligible = [Ineligible("late", ineligible_tip, "R3", "its base is too old")]
        alerts = self.report(result, ineligible, notify=self.notifier())
        self.assertEqual(alerts, [])
        records = {r.branch: r for name in ("late", "conflicted", "red")
                   for r in read_records(self.store, "proj", name)}
        self.assertEqual({b: r.reason for b, r in records.items()},
                         {"late": "R3", "conflicted": "conflict", "red": "red"})
        self.assertEqual(records["late"].merge_base, self.base)
        self.assertEqual(records["late"].tried_against, tip)
        self.assertEqual(records["conflicted"].hunks, ("<<<<<<< ours",))
        self.assertEqual(records["red"].diagnostics, ("src/red.nim(2, 2) Error: broken",))
        self.assertEqual((records["red"].gate_tip, records["red"].gate_host), (D, "gate-1"))
        self.assertEqual(records["red"].merge_base, self.base)
        self.assertEqual(records["red"].session, self.sessions["red"])
        sent = {s[0]: s[3] for s in self.deliveries()}
        self.assertEqual(set(sent), {"host:late", "host:conflicted", "host:red"})
        line = sent["host:conflicted"]
        self.assertIn(f"conflicted at {conflicted[:12]} bounced (conflict)", line)
        self.assertIn(record_path("proj", "conflicted", conflicted), line)
        self.assertNotIn("\n", line)

    def test_without_a_notifier_records_are_still_written(self) -> None:
        red = self.branch("red")
        result = LandingResult(bounces=[Bounce(Merged("red", red, D), RED,
                                               GateOutcome(RED, "check", "x"), tip=D, base=A)])
        self.assertEqual(self.report(result, notify=None), [])
        self.assertEqual(len(read_records(self.store, "proj", "red")), 1)

    def test_an_undelivered_notice_is_an_alert(self) -> None:
        red = self.branch("red")
        result = LandingResult(bounces=[Bounce(Merged("red", red, D), RED,
                                               GateOutcome(RED, "check", "x"), tip=D, base=A)])
        alerts = self.report(result, notify=self.notifier(failing=("host:red", "mgr:red-mgr")))
        self.assertEqual(len(alerts), 1)
        self.assertIn("red", alerts[0])
        self.assertIn("not delivered", alerts[0])
        self.assertEqual(len(read_records(self.store, "proj", "red")), 1)

    def test_a_branch_with_no_session_is_recorded_and_alerted(self) -> None:
        red = self.branch("red")
        del self.sessions["red"]
        result = LandingResult(bounces=[Bounce(Merged("red", red, D), RED,
                                               GateOutcome(RED, "check", "x"), tip=D, base=A)])
        alerts = self.report(result, notify=self.notifier())
        self.assertEqual(len(alerts), 1)
        self.assertIn("no session", alerts[0])
        self.assertEqual(read_records(self.store, "proj", "red")[0].session, "")

    def test_one_failed_write_does_not_stop_the_others(self) -> None:
        a = self.branch("a")
        merges = self.land_merges(a)
        red = self.branch("red")
        result = LandingResult(
            landed=[("a", a), ("gone", A)], landed_tip=merges[0],
            bounces=[Bounce(Merged("red", red, D), RED, GateOutcome(RED, "check", "x"),
                            tip=D, base=A)],
        )
        alerts = self.report(result)
        # "gone" is not registered and not on the landing branch: both said.
        self.assertTrue(any("gone" in alert for alert in alerts))
        self.assertEqual(entry(self.store, "proj", "a").last_landed, (a, merges[0]))
        self.assertEqual(len(read_records(self.store, "proj", "red")), 1)

    def test_reporting_twice_keeps_one_record_and_one_landing(self) -> None:
        red = self.branch("red")
        result = LandingResult(bounces=[Bounce(Merged("red", red, D), RED,
                                               GateOutcome(RED, "check", "x"), tip=D, base=A)])
        self.report(result)
        self.report(result)
        self.assertEqual(len(read_records(self.store, "proj", "red")), 1)

    def test_postponed_and_already_landed_are_not_bounced(self) -> None:
        from landing_queue.batch import Postponed
        p = self.branch("p")
        result = LandingResult(postponed=[Postponed("p", p, "remote down")],
                               already_landed=[Candidate("p", p, NOW)])
        self.assertEqual(self.report(result, notify=self.notifier()), [])
        self.assertEqual(read_records(self.store, "proj", "p"), [])
        self.assertEqual(self.deliveries(), [])


if __name__ == "__main__":
    unittest.main()
