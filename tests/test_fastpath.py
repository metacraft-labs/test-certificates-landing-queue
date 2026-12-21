"""The certificate fast path (§3.5, T10), through the real run loop.

Real repositories, a real record store, real gate steps and real OpenSSH
ed25519 signatures. The verifier is ``fastpath_verifier.py``, a stand-in
for a framework's (its header says why); everything the queue does around
it (fetching notes, filtering them, choosing the keys it trusts, the
landing step, the audit) is the queue's own code.

The check (``check.py``) logs each run, is red (exit 2) when the tree
holds ``BAD``, and otherwise issues the local certificate the batch gate
needs. A fast-path landing must not run it.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import textwrap
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from gitfixture import git

from landing_queue.keystore import find, revoke
from landing_queue.registry import entry, register
from test_run import LoopFixture

HERE = Path(__file__).resolve().parent
NOTES_REF = "refs/notes/test-certificates/certificates"
DELIMITER = "# --- test-certificate ---"
PLATFORM = "test-platform"

CHECK = """\
import os, subprocess, sys
open({steps!r}, "a").write("step\\n")
if os.path.exists("BAD") or os.path.exists("RED") or os.path.exists("docs/BAD"):
    sys.exit(2)
if os.path.exists("NOANSWER") or os.path.exists("docs/NOANSWER"):
    sys.exit(3)  # not a verdict (red_exit is [2]): no answer
if os.path.exists("HANG"):
    import time
    time.sleep(120)
tree = subprocess.run(["git", "rev-parse", "HEAD^{{tree}}"], capture_output=True,
                      text=True, check=True).stdout.strip()
d = os.path.join(os.environ["TEST_CERTIFICATES_DIR"], "v1", "git-tree-sha1", tree)
os.makedirs(d, exist_ok=True)
open(os.path.join(d, "c.toml"), "w").write('''schema = "test-certificate.v1"
[certificate]
framework = "test"
platform = "x"
targets = ["pre-commit"]
result = "passed"
[certificate.vcs]
content = "git-tree-sha1:''' + tree + '''"
untracked = false
''')
"""


class FastPathFixture(LoopFixture):
    derived = ""
    gate_extra = ""
    #: The stand-in verifier's plan shape (fastpath_verifier.py --shape).
    shape = "platforms"
    #: The docs certificates' scope the stand-in verifier also judges.
    scope = ""

    def setUp(self) -> None:
        super().setUp()
        import os
        from unittest import mock
        patcher = mock.patch.dict(os.environ, {
            "TEST_CERTIFICATES_DIR": str(self.root / "certs"),
            "TEST_CERTIFICATES_SYSTEM_DIR": str(self.root / "system-certs")})
        patcher.start()
        self.addCleanup(patcher.stop)
        check = self.root / "check.py"
        check.write_text(CHECK.format(steps=str(self.steps)))
        notify = self.root / "notify.py"
        verify = [sys.executable, str(HERE / "fastpath_verifier.py"), "--base={base}",
                  "--keys={keys}", "--checkout={checkout}", f"--platform={PLATFORM}",
                  f"--shape={self.shape}", f"--scope={self.scope}"]
        self.plugin(f"""\
            landing_branch = "main"
            [gate]
            step = {json.dumps([sys.executable, str(check)])}
            red_exit = [2]
            certificate = "pre-commit"
            verify = {json.dumps(verify)}
            {self.gate_extra}
            [notify]
            command = {json.dumps([sys.executable, str(notify), "{to}", "{message}"])}
        """ + textwrap.dedent(self.derived))
        self.keys: dict[str, Path] = {}

    def key(self, key_id: str) -> tuple[str, Path]:
        """An ed25519 key pair: its public key line and its private key file."""
        if key_id not in self.keys:
            path = self.root / "keys" / key_id
            path.parent.mkdir(exist_ok=True)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", key_id,
                            "-f", str(path)], check=True)
            self.keys[key_id] = path
        path = self.keys[key_id]
        return path.with_suffix(".pub").read_text().strip(), path

    def certificate(self, tree: str, key_id: str, *, platform: str = PLATFORM,
                    scope: str = "", untracked: bool = False, target: str = "pre-commit",
                    content: str | None = None, result: str = "passed") -> str:
        payload = textwrap.dedent(f"""\
            schema = "test-certificate.v1"

            [certificate]
            framework = "test"
            platform = "{platform}"
            targets = ["{target}"]
            result = "{result}"
            key_id = "{key_id}"

            [certificate.vcs]
            content = "{content or 'git-tree-sha1:' + tree}"
            untracked = {str(untracked).lower()}
            """) + scope
        _, private = self.key(key_id)
        message = self.root / "payload.txt"
        message.write_text(payload)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(private), "-n",
                        "test-certificate-v1", str(message)], check=True, capture_output=True)
        armored = message.with_suffix(".txt.sig").read_text().splitlines()
        blob = "".join(line for line in armored if not line.startswith("-----"))
        message.with_suffix(".txt.sig").unlink()
        value = base64.b64encode(base64.b64decode(blob)).decode()
        return payload + f'\n[certificate.signature]\nalgorithm = "ed25519"\nvalue = "{value}"\n'

    def attach(self, tree: str, *records: str) -> None:
        note = self.root / "note.txt"
        note.write_text("".join(f"{DELIMITER}\n{record}" for record in records))
        git(self.seed, "notes", f"--ref={NOTES_REF}", "add", "--force", "-F", str(note), tree)
        git(self.seed, "push", "--quiet", "--force", "origin", f"{NOTES_REF}:{NOTES_REF}")

    def fast_branch(self, name: str, files: dict[str, str] | None = None, *,
                    key_id: str | None = "session-a", enrol: str | None = "same",
                    start: str = "main", **cert) -> str:
        """A registered branch containing ``start``, with a certificate on
        its tree signed by ``key_id``. ``enrol``: the key its registration
        carries ("same", another key id, or None)."""
        git(self.seed, "switch", "--quiet", "-C", name, start)
        for path, text in (files or {f"{name}.txt": name}).items():
            (self.seed / path).parent.mkdir(parents=True, exist_ok=True)
            (self.seed / path).write_text(text + "\n")
            git(self.seed, "add", path)
        git(self.seed, "commit", "--quiet", "-m", name)
        git(self.seed, "push", "--quiet", "--force", "origin", name)
        snapshot = git(self.seed, "rev-parse", name)
        tree = git(self.seed, "rev-parse", f"{name}^{{tree}}")
        git(self.seed, "switch", "--quiet", "main")
        enrolled = key_id if enrol == "same" else enrol
        public = self.key(enrolled)[0] if enrolled else None
        register(self.store, "proj", name, session=f"host:{name}", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc),
                 key_id=enrolled, public_key=public)
        if key_id is not None:
            self.attach(tree, self.certificate(tree, key_id, **cert))
        return snapshot

    def keys_path(self) -> Path:
        return self.root / "state" / "registered-keys.toml"


class FastLandingTest(FastPathFixture):
    def test_a_certified_candidate_lands_with_no_check(self) -> None:
        snapshot = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(report.landed, [("a", snapshot)])
        self.assertEqual(self.steps_run(), 0, "the fast path ran the check")
        main = self.origin_main()
        self.assertEqual(git(self.origin, "rev-parse", f"{main}^2"), snapshot)
        self.assertEqual(git(self.origin, "rev-parse", f"{main}^{{tree}}"),
                         git(self.origin, "rev-parse", f"{snapshot}^{{tree}}"),
                         "the landed tree is the certified tree")
        item = entry(self.store, "proj", "a")
        self.assertEqual((item.last_landed, item.last_landed_path, item.last_landed_key_class),
                         ((snapshot, main), "fast", "session"))
        self.assertTrue(any("fast path" in " ".join(d) for d in self.deliveries()))
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")
        metrics = (self.root / "metrics" / "landing.prom").read_text()
        self.assertIn('landing_fast_path_landings_total{', metrics)
        self.assertIn('key_class="session"} 1', metrics)


class NotEligibleTest(FastPathFixture):
    """Negative controls: each leaves the candidate for a batch, which runs
    the check and lands it (T10)."""

    def assert_batched(self, snapshot: str, name: str = "x") -> None:
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(report.landed, [(name, snapshot)])
        self.assertEqual(self.steps_run(), 1, "it was not batched")
        self.assertIsNone(entry(self.store, "proj", name).last_landed_path)

    def test_a_certificate_for_another_tree(self) -> None:
        self.assert_batched(self.fast_branch("x", content="git-tree-sha1:" + "1" * 40))

    def test_a_key_only_the_candidate_s_side_knows(self) -> None:
        # Signed by a key the registration did not carry: not in the
        # queue's store, whatever the candidate's checkout registers.
        self.assert_batched(self.fast_branch("x", key_id="rogue", enrol="session-a"))

    def test_a_revoked_key(self) -> None:
        public, _ = self.key("session-a")
        from landing_queue.keystore import enrol
        enrol(self.keys_path(), "session-a", public, "x", "host:x", datetime.now(timezone.utc))
        revoke(self.keys_path(), "session-a", "an earlier audit", datetime.now(timezone.utc))
        self.assert_batched(self.fast_branch("x"))

    def test_the_wrong_platform(self) -> None:
        self.assert_batched(self.fast_branch("x", platform="other-platform"))

    def test_a_candidate_that_does_not_contain_the_tip(self) -> None:
        start = git(self.seed, "rev-parse", "main")
        self.scratch.commit_on_origin("proj", "moved.txt", "the tip moved\n")
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.assert_batched(self.fast_branch("x", start=start))

    def test_a_scoped_certificate_and_one_with_untracked_files(self) -> None:
        for name, cert in (("x", {"scope": 'paths = ["docs"]\n'}), ("y", {"untracked": True})):
            with self.subTest(name):
                self.steps.unlink(missing_ok=True)
                self.assert_batched(self.fast_branch(name, **cert), name)

    def test_no_certificate(self) -> None:
        self.assert_batched(self.fast_branch("x", key_id=None))


class OnePerRoundTest(FastPathFixture):
    def test_the_other_eligible_candidate_is_batched_not_bounced(self) -> None:
        a = self.fast_branch("a")
        b = self.fast_branch("b")
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(sorted(report.landed), [("a", a), ("b", b)])
        self.assertEqual(report.bounced, [])
        self.assertEqual(entry(self.store, "proj", "a").last_landed_path, "fast")
        self.assertIsNone(entry(self.store, "proj", "b").last_landed_path,
                          "b lost eligibility once a moved the tip, and was batched")
        self.assertEqual(self.steps_run(), 1)


class StaleDerivedTest(FastPathFixture):
    derived = f"""\
        [derived]
        paths = ["index.txt"]
        regenerate = {json.dumps([sys.executable, "-c",
                                  "import os; open('index.txt', 'w').write(''.join(sorted("
                                  "n + chr(10) for n in os.listdir('.') if n.endswith('.txt') "
                                  "and n != 'index.txt')))"])}
    """

    def test_stale_derived_paths_are_not_landed_on_the_fast_path(self) -> None:
        snapshot = self.fast_branch("x", {"new.txt": "new"})
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual([b for b, _ in report.landed], ["x"])
        self.assertIsNone(entry(self.store, "proj", "x").last_landed_path,
                          "a stale tree went to a batch, which regenerated it")
        self.assertEqual(self.steps_run(), 1)
        main = self.origin_main()
        self.assertIn("new.txt", git(self.origin, "show", f"{main}:index.txt"))
        del snapshot


class AuditTest(FastPathFixture):
    def test_a_landing_that_fails_its_audit_revokes_the_key(self) -> None:
        # The session certified a tree the check is red on.
        bad = self.fast_branch("a", {"BAD": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", bad)])
        self.assertEqual(self.steps_run(), 0)
        # Idle: the audit runs the check on the landed tree.
        queue.round()
        self.assertEqual(self.steps_run(), 1)
        key = find(self.keys_path(), "session-a")
        self.assertEqual(key.status, "revoked")
        self.assertIn("audit", key.revoked_because)
        self.assertTrue(any("ALERT" in line and "audit" in line for line in self.logged),
                        self.logged)
        # The next candidate signed by that key is not eligible: batched.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        git(self.seed, "rm", "--quiet", "BAD")
        git(self.seed, "commit", "--quiet", "-m", "fix")
        git(self.seed, "push", "--quiet", "origin", "main")
        nxt = self.fast_branch("b")
        report = queue.round()
        self.assertEqual(report.landed, [("b", nxt)])
        self.assertIsNone(entry(self.store, "proj", "b").last_landed_path)
        metrics = (self.root / "metrics" / "landing.prom").read_text()
        self.assertIn('result="failed"} 1', metrics)

    def test_a_landing_that_passes_its_audit_keeps_the_key(self) -> None:
        good = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", good)])
        queue.round()
        self.assertEqual(self.steps_run(), 1, "the audit ran the check once")
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")
        queue.round()
        self.assertEqual(self.steps_run(), 1, "an audited landing is not audited again")


class ForgedKeyIdTest(FastPathFixture):
    def test_only_keys_whose_signatures_verify_stand_behind_a_landing(self) -> None:
        # A record claiming another session's key id, with a signature that
        # does not verify for it, rides along with a valid one: the audit
        # must revoke only the key that really signed (the separate review).
        from landing_queue.keystore import enrol
        victim, _ = self.key("victim")
        enrol(self.keys_path(), "victim", victim, "v", "host:v", datetime.now(timezone.utc))
        bad = self.fast_branch("a", {"BAD": "x"}, key_id=None, enrol="session-a")
        tree = git(self.seed, "rev-parse", f"{bad}^{{tree}}")
        valid = self.certificate(tree, "session-a")
        forged = valid.replace('key_id = "session-a"', 'key_id = "victim"')
        self.attach(tree, valid, forged)
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", bad)])
        queue.round()  # idle: the audit is red
        self.assertEqual(find(self.keys_path(), "session-a").status, "revoked")
        self.assertEqual(find(self.keys_path(), "victim").status, "active")

    def test_a_victim_s_record_for_another_target_does_not_answer_for_it(self) -> None:
        # The victim honestly signed other claims about the same tree (a
        # lint certificate, a failed check); the attacker lands the tree on
        # its own record. Only the attacker's key answers for the landing.
        from landing_queue.keystore import enrol
        victim, _ = self.key("victim")
        enrol(self.keys_path(), "victim", victim, "v", "host:v", datetime.now(timezone.utc))
        bad = self.fast_branch("a", {"BAD": "x"}, key_id=None, enrol="session-a")
        tree = git(self.seed, "rev-parse", f"{bad}^{{tree}}")
        lint = self.certificate(tree, "victim", target="lint")
        # Signed as failed: a record edited after signing would not verify.
        failed = self.certificate(tree, "victim", result="failed")
        self.attach(tree, self.certificate(tree, "session-a"), lint, failed)
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", bad)])
        self.assertEqual(queue.state.fast_pending[0]["key_ids"], ["session-a"])
        queue.round()
        self.assertEqual(find(self.keys_path(), "session-a").status, "revoked")
        self.assertEqual(find(self.keys_path(), "victim").status, "active")

    def test_a_victim_s_claim_for_another_platform_does_not_answer_for_it(self) -> None:
        from landing_queue.keystore import enrol
        victim, _ = self.key("victim")
        enrol(self.keys_path(), "victim", victim, "v", "host:v", datetime.now(timezone.utc))
        bad = self.fast_branch("a", {"BAD": "x"}, key_id=None, enrol="session-a")
        tree = git(self.seed, "rev-parse", f"{bad}^{{tree}}")
        elsewhere = self.certificate(tree, "victim", platform="other-platform")
        self.attach(tree, self.certificate(tree, "session-a"), elsewhere)
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", bad)])
        self.assertEqual(queue.state.fast_pending[0]["key_ids"], ["session-a"])
        queue.round()
        self.assertEqual(find(self.keys_path(), "victim").status, "active")

    def test_a_record_whose_signature_does_not_verify_lands_nothing(self) -> None:
        snapshot = self.fast_branch("x", key_id=None, enrol="session-a")
        tree = git(self.seed, "rev-parse", f"{snapshot}^{{tree}}")
        record = self.certificate(tree, "session-a")
        # A changed payload (git's note clean-up would undo trailing space).
        self.attach(tree, record.replace('result = "passed"', 'result =  "passed"'))
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("x", snapshot)])
        self.assertIsNone(entry(self.store, "proj", "x").last_landed_path)


class AuditNoAnswerTest(FastPathFixture):
    def test_a_landing_without_an_answer_does_not_stop_the_audit(self) -> None:
        from landing_queue.fastpath import AUDIT_TRIES
        quiet = self.fast_branch("a", {"NOANSWER": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", quiet)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        bad = self.fast_branch("b", {"BAD": "x"}, key_id="session-b")
        self.assertEqual(queue.round().landed, [("b", bad)])
        queue.round()  # idle: a gives no answer, and goes behind b
        self.assertEqual(find(self.keys_path(), "session-b").status, "active")
        queue.round()  # idle: b is red
        self.assertEqual(find(self.keys_path(), "session-b").status, "revoked")
        for _ in range(AUDIT_TRIES):
            queue.round()
        self.assertEqual(queue.state.fast_pending, [])
        self.assertTrue(any("ALERT" in line and "gave no answer" in line
                            for line in self.logged), self.logged)
        # A landing that cannot be checked is not one a key gets away with.
        self.assertEqual(find(self.keys_path(), "session-a").status, "revoked")


class AuditHostFailureTest(FastPathFixture):
    gate_extra = 'timeout = "6s"'

    def test_a_host_failure_in_the_audit_never_revokes(self) -> None:
        # The check hangs past the gate's ceiling: a timeout is the host's
        # (load) as often as the tree's, so it is never held against a key.
        from landing_queue.fastpath import AUDIT_TRIES
        slow = self.fast_branch("a", {"HANG": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", slow)])
        for _ in range(AUDIT_TRIES + 1):
            queue.round()
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")
        self.assertEqual([item["merge"] for item in queue.state.fast_pending],
                         [self.origin_main()])
        self.assertTrue(any("ALERT" in line and "no answer from the host" in line
                            for line in self.logged), self.logged)

    def test_a_landing_the_host_never_answers_for_is_parked_with_its_keys_held(self) -> None:
        from landing_queue.fastpath import HOST_TRIES
        from landing_queue.gate import NO_VERDICT, GateOutcome
        from landing_queue import fastpath
        pending = [{"merge": "1" * 40, "branch": "a", "key_ids": ["session-a"]}]
        killed = GateOutcome(NO_VERDICT, "killed", "the check was killed")
        for n in range(HOST_TRIES):
            result = fastpath.audit_one(pending, lambda merge: killed, self.keys_path(),
                                        datetime.now(timezone.utc))
        self.assertTrue(result.parked)
        self.assertEqual((pending, result.key_ids), ([], ("session-a",)))


class PlatformlessPlanTest(FastPathFixture):
    def test_a_plan_naming_no_platform_entry_restricts_to_nothing(self) -> None:
        from landing_queue.fastpath import judged_platforms
        self.assertEqual(judged_platforms(b'{"platforms": [{"skip": ["pre-commit"]}]}'),
                         frozenset())
        self.assertIsNone(judged_platforms(b'{"skip": ["pre-commit"]}'))


class ProtectedPathsTest(FastPathFixture):
    def test_a_candidate_changing_the_plug_in_goes_to_a_batch(self) -> None:
        git(self.seed, "switch", "--quiet", "main")
        text = (self.seed / ".landing-queue.toml").read_text()
        snapshot = self.fast_branch(
            "x", {".landing-queue.toml": text.replace("[gate]", "[gate]\naudit_rate = 0")})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("x", snapshot)])
        self.assertIsNone(entry(self.store, "proj", "x").last_landed_path)
        self.assertEqual(self.steps_run(), 1)
        self.assertTrue(any(".landing-queue.toml" in line for line in self.logged))


class NoSampleTest(FastPathFixture):
    gate_extra = "audit_rate = 0"

    def test_an_unsampled_landing_is_not_audited(self) -> None:
        snapshot = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", snapshot)])
        queue.round()
        self.assertEqual((queue.state.fast_pending, self.steps_run()), ([], 0))


class SettleTest(FastPathFixture):
    def test_a_landing_a_crash_left_in_flight_keeps_its_record_and_sample(self) -> None:
        snapshot = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", snapshot)])
        merge = self.origin_main()
        # As if the queue died after the push: the landing in flight, its
        # sample and its record not written.
        base = git(self.origin, "rev-parse", f"{merge}^1")
        queue.state.fast_pending.clear()
        queue.state.fast_unconfirmed = None
        queue.state.in_flight.append({
            "tip": merge, "base": base, "fast_branch": "a", "fast_snapshot": snapshot,
            "fast_key_class": "session", "fast_key_ids": "session-a", "fast_sampled": "1"})
        queue._save()
        restarted = self.queue()
        restarted.start()
        restarted.round()
        self.assertEqual(restarted.state.in_flight, [])
        # The sample came back with the settle, and this idle round
        # audited it: the check ran once, on the landing, which passed, so
        # the tip it left is known green.
        self.assertEqual(self.steps_run(), 1)
        self.assertEqual(restarted.state.fast_pending, [])
        self.assertIsNone(restarted.state.fast_unconfirmed)

    def test_the_settle_marks_the_landing_unconfirmed(self) -> None:
        snapshot = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", snapshot)])
        merge = self.origin_main()
        base = git(self.origin, "rev-parse", f"{merge}^1")
        queue.state.fast_pending.clear()
        queue.state.fast_unconfirmed = None
        queue.state.in_flight.append({
            "tip": merge, "base": base, "fast_branch": "a", "fast_snapshot": snapshot,
            "fast_key_class": "session", "fast_key_ids": "session-a", "fast_sampled": "0"})
        queue._save()
        # A red candidate: with the landing unconfirmed, its red gate is
        # followed by a check of the tip alone, before it is bounced.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        red = self.branch("r", {"BAD": "x"})
        restarted = self.queue()
        restarted.start()
        self.assertEqual(restarted.round().bounced, [("r", red, "red")])
        self.assertEqual(self.steps_run(), 2, "the candidate's gate and the tip alone")


class HeldKeyTest(FastPathFixture):
    def test_a_key_lands_nothing_more_until_its_landing_is_audited(self) -> None:
        first = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", first)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        second = self.fast_branch("b", enrol=None)
        # Busy: b is a candidate, so no audit runs; its key is held.
        self.assertEqual(queue.round().landed, [("b", second)])
        self.assertIsNone(entry(self.store, "proj", "b").last_landed_path)
        self.assertTrue(any("awaits its audit" in line for line in self.logged))
        queue.round()  # idle: a is audited, and passes
        self.assertEqual(queue.state.fast_pending, [])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        third = self.fast_branch("c", enrol=None)
        self.assertEqual(queue.round().landed, [("c", third)])
        self.assertEqual(entry(self.store, "proj", "c").last_landed_path, "fast")


class LandingTipVerifierTest(FastPathFixture):
    """The verifier runs from the plug-in's own revision: a candidate that
    rewrites an in-repository verifier to cover everything is not landed
    on the fast path."""

    def setUp(self) -> None:
        super().setUp()
        git(self.seed, "switch", "--quiet", "main")
        (self.seed / "tools").mkdir(exist_ok=True)
        (self.seed / "tools" / "verify.py").write_text((HERE / "fastpath_verifier.py").read_text())
        text = (self.seed / ".landing-queue.toml").read_text()
        text = text.replace(json.dumps(str(HERE / "fastpath_verifier.py")), '"tools/verify.py"')
        (self.seed / ".landing-queue.toml").write_text(text)
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "an in-repository verifier")
        git(self.seed, "push", "--quiet", "origin", "main")

    def test_a_candidate_s_own_verifier_is_never_run(self) -> None:
        forged = ("import json\nprint(json.dumps({'platforms': [{'platform': 'x', "
                  "'skip': ['pre-commit']}]}))\n")
        # Signed by an enrolled key, so the queue's own pre-checks pass and
        # the verifier runs; but for another platform, which the landing
        # tip's verifier refuses and the forged one would not.
        sly = self.fast_branch("x", {"tools/verify.py": forged}, platform="other-platform")
        queue = self.queue()
        queue.start()
        report = queue.round()
        self.assertEqual(report.landed, [("x", sly)])
        self.assertIsNone(entry(self.store, "proj", "x").last_landed_path)
        self.assertEqual(self.steps_run(), 1)

    def test_a_candidate_changing_a_file_a_plug_in_command_names_goes_to_a_batch(self) -> None:
        # The same verifier, changed only by a comment: covered by its own
        # certificate, it would land fast if the file were not protected.
        text = (self.seed / "tools" / "verify.py").read_text() + "# changed\n"
        snapshot = self.fast_branch("x", {"tools/verify.py": text})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("x", snapshot)])
        self.assertIsNone(entry(self.store, "proj", "x").last_landed_path)
        self.assertTrue(any("tools/verify.py" in line for line in self.logged), self.logged)

    def test_the_landing_tip_s_verifier_still_lands_a_certified_candidate(self) -> None:
        snapshot = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", snapshot)])
        self.assertEqual(entry(self.store, "proj", "a").last_landed_path, "fast")



class RedFastLandingTest(FastPathFixture):
    """A red fast-path landing makes every later candidate red: nobody is
    bounced red on it, the tip is checked alone, and the keys behind it are
    revoked, sampled or not (an external review, repro J)."""

    def land_bad_then_innocents(self, queue) -> tuple[str, str, str]:
        bad = self.fast_branch("a", {"BAD": "x"})
        self.assertEqual(queue.round().landed, [("a", bad)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        return bad, self.branch("c", {"c.txt": "c"}), self.branch("d", {"d.txt": "d"})

    def fix_branch(self) -> None:
        """A branch that removes BAD from the landing tip."""
        git(self.seed, "switch", "--quiet", "-C", "fix", "main")
        git(self.seed, "rm", "--quiet", "BAD")
        git(self.seed, "commit", "--quiet", "-m", "fix")
        git(self.seed, "push", "--quiet", "origin", "fix")
        git(self.seed, "switch", "--quiet", "main")
        register(self.store, "proj", "fix", session="host:fix", registered_by="t",
                 now=datetime.fromtimestamp(self.clock(), timezone.utc))

    def test_innocent_candidates_are_not_bounced_and_a_fix_lands(self) -> None:
        queue = self.queue()
        queue.start()
        _, c, d = self.land_bad_then_innocents(queue)
        merge = self.origin_main()
        report = queue.round()
        self.assertEqual((report.bounced, report.landed), ([], []))
        self.assertEqual(find(self.keys_path(), "session-a").status, "revoked")
        self.assertTrue(any("ALERT" in line and "is red with no candidate merged" in line
                            for line in self.logged), self.logged)
        self.assertEqual(queue.state.fast_bad_tip, {"tip": merge, "kind": "red"})
        self.assertEqual(queue.state.fast_pending, [], "the tip check was its audit")
        self.assertEqual(sorted(queue.state.fast_waiting), [("c", c), ("d", d)])
        from landing_queue.state import load_state
        saved = load_state(self.root / "state" / "state.json")
        self.assertEqual((saved.fast_bad_tip["tip"], saved.fast_unconfirmed["merge"],
                          sorted(saved.fast_waiting)), (merge, merge, [("c", c), ("d", d)]))
        steps = self.steps_run()
        # Neither the tip nor c and d are checked again on the same tip
        # (an external review, repro M).
        for _ in range(2):
            self.assertEqual(queue.round().bounced, [])
        self.assertEqual(self.steps_run() - steps, 0)
        # A new candidate on the same tip is gated, but the tip, known red,
        # is not checked alone again.
        e = self.branch("e", {"e.txt": "e"})
        self.assertEqual(queue.round().bounced, [])
        self.assertEqual(self.steps_run() - steps, 1, "e's gate only")
        self.assertIn(("e", e), queue.state.fast_waiting)
        steps = self.steps_run()
        # A fix is gated alone, and lands; it confirms the tip, and the
        # others are gated on the new tip, and land, in the next round.
        self.fix_branch()
        report = queue.round()
        self.assertEqual([branch for branch, _ in report.landed], ["fix"])
        self.assertEqual(self.steps_run() - steps, 1)
        self.assertIsNone(queue.state.fast_unconfirmed)
        self.assertIsNone(queue.state.fast_bad_tip)
        self.assertEqual(queue.state.fast_waiting, [])
        self.assertFalse(any(key.startswith("red-tip:") for key in queue.state.alerts))
        report = queue.round()
        self.assertEqual(sorted(branch for branch, _ in report.landed), ["c", "d", "e"])
        self.assertEqual(report.bounced, [])


    def test_after_a_fix_lands_in_order_a_red_candidate_is_bounced(self) -> None:
        queue = self.queue()
        queue.start()
        self.land_bad_then_innocents(queue)
        queue.round()  # the tip is found red; c and d wait
        self.fix_branch()
        # r is red on its own (RED), whatever the tip.
        red = self.branch("r", {"RED": "x"})
        steps = self.steps_run()
        report = queue.round()
        # c and d wait. The batch (fix, r) is red on the red tip: in order,
        # fix lands, and r, red on the green tip fix left, is bounced,
        # with no second check of a tip a gate just passed.
        self.assertEqual([branch for branch, _ in report.landed], ["fix"])
        self.assertEqual(report.bounced, [("r", red, "red")])
        self.assertEqual(self.steps_run() - steps, 3, "the batch gate and two single gates")


class HangingFastLandingTest(FastPathFixture):
    """A fast-path landing whose check times out makes every later gate
    time out: nobody is struck or bounced for it, its keys are held, and
    the same candidates are not gated again on that tip (repro J2). Not
    sampled, so only the timed-out tip holds the key."""

    gate_extra = 'timeout = "6s"\n            audit_rate = 0.0'

    def test_innocent_candidates_are_not_bounced_for_a_hanging_fast_landing(self) -> None:
        slow = self.fast_branch("a", {"HANG": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", slow)])
        merge = self.origin_main()
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        c = self.branch("c", {"c.txt": "c"})
        self.assertEqual(queue.round().bounced, [])
        self.assertEqual(self.steps_run(), 2, "c's gate and the tip alone")
        self.assertEqual(queue.state.fast_bad_tip, {"tip": merge, "kind": "timeout"})
        self.assertEqual(queue.state.fast_waiting, [("c", c)])
        self.assertNotIn(c, queue.state.strikes.timeouts, "no strike for the tip's timeout")
        self.assertTrue(any("ALERT" in line and "times out with no candidate merged" in line
                            for line in self.logged), self.logged)
        for _ in range(3):
            self.assertEqual(queue.round().bounced, [])
        self.assertEqual(self.steps_run(), 2, "nothing more is gated on that tip")
        # New arrivals on the tip, known to time out, cost their batch's gate
        # only: the round ends, as it did when the tip was first checked.
        self.branch("f", {"f.txt": "f"})
        self.branch("g", {"g.txt": "g"})
        self.assertEqual(queue.round().bounced, [])
        self.assertEqual(self.steps_run(), 3, "one batch gate; no single gates")
        self.assertEqual(find(self.keys_path(), "session-a").status, "active",
                         "a timeout is never held against a key")
        # Its key is held: another landing it signed takes no fast path.
        held = self.fast_branch("e", key_id="session-a", enrol=None, start=merge)
        queue.round()
        self.assertIsNone(entry(self.store, "proj", "e").last_landed_path)
        self.assertTrue(any("its key is held" in line for line in self.logged), self.logged)
        del held


    def test_a_landing_on_top_keeps_the_timed_out_landing_s_keys_held(self) -> None:
        slow = self.fast_branch("a", {"HANG": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", slow)])
        merge = self.origin_main()
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("c", {"c.txt": "c"})
        queue.round()  # the tip times out alone
        self.assertEqual(queue.state.fast_bad_tip["kind"], "timeout")
        # Another session's certified tree lands on top on the fast path:
        # a's keys were held only while a's landing was the tip.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        g = self.fast_branch("g", {"g.txt": "g"}, key_id="session-g")
        self.assertIn(("g", g), queue.round().landed)
        self.assertEqual([item["merge"] for item in queue.state.fast_held], [merge])
        self.assertTrue(any("ALERT" in line and "stay held" in line for line in self.logged),
                        self.logged)


class RedTipMovedTest(FastPathFixture):
    gate_extra = "audit_rate = 0"

    def test_a_landing_on_top_keeps_the_keys_of_a_red_landing_below_held(self) -> None:
        # A red fast-path landing, then a direct push on top: the tip found
        # red is not the landing itself, so no key is revoked, and its keys
        # are held only while the tip is bad. A fast-path landing on top
        # must not release them (the separate review).
        bad = self.fast_branch("a", {"BAD": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", bad)])
        merge = self.origin_main()
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        (self.seed / "direct.txt").write_text("a direct push\n")
        git(self.seed, "add", "direct.txt")
        git(self.seed, "commit", "--quiet", "-m", "direct")
        git(self.seed, "push", "--quiet", "origin", "main")
        self.branch("c", {"c.txt": "c"})
        queue.round()
        self.assertEqual(queue.state.fast_bad_tip["kind"], "red")
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        g = self.fast_branch("g", {"g.txt": "g"}, key_id="session-g")
        self.assertIn(("g", g), queue.round().landed)
        self.assertEqual([item["merge"] for item in queue.state.fast_held], [merge])


class WaitingTest(FastPathFixture):
    def test_the_waiting_candidates_are_forgotten_when_the_tip_moves(self) -> None:
        from types import SimpleNamespace
        queue = self.queue()
        queue.start()
        c = SimpleNamespace(branch="c", snapshot="1" * 40)
        queue.state.fast_bad_tip = {"tip": "a" * 40, "kind": "red"}
        queue.state.fast_waiting = [("c", c.snapshot)]
        self.assertEqual(queue._not_waiting([c], "a" * 40), [])
        self.assertEqual(queue._not_waiting([c], "b" * 40), [c])
        self.assertEqual(queue.state.fast_waiting, [], "a pair of an old tip is kept")


class UnsampledRedFastLandingTest(RedFastLandingTest):
    gate_extra = "audit_rate = 0.0"


class GreenFastBaseTest(FastPathFixture):
    def test_a_red_candidate_on_a_green_fast_landing_is_bounced(self) -> None:
        # Negative control: the tip, checked alone, is green, so the red is
        # the candidate's, and it is bounced as before.
        good = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", good)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        red = self.branch("r", {"BAD": "x"})
        report = queue.round()
        self.assertEqual(report.bounced, [("r", red, "red")])
        self.assertEqual(self.steps_run(), 2, "the candidate's gate and the tip alone")
        self.assertIsNone(queue.state.fast_unconfirmed)
        self.assertEqual(queue.state.fast_pending, [], "the tip check was its audit")
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")

    def test_a_landed_batch_confirms_the_tip(self) -> None:
        good = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", good)])
        self.assertIsNotNone(queue.state.fast_unconfirmed)
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("b", {"b.txt": "b"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["b"])
        self.assertIsNone(queue.state.fast_unconfirmed)


class UnanswerableTipTest(FastPathFixture):
    def test_a_tip_with_no_answer_alone_bounces_no_one(self) -> None:
        quiet = self.fast_branch("a", {"NOANSWER": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", quiet)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("r", {"BAD": "x"})
        report = queue.round()
        self.assertEqual(report.bounced, [])
        self.assertTrue(any("ALERT" in line and "checking it alone gave no answer" in line
                            for line in self.logged), self.logged)
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")


class AuditUnderItsOwnPlugInTest(FastPathFixture):
    """Repro K: a later plug-in under which the old tree has no answer
    must not revoke the honest key behind it."""

    def test_an_honest_key_is_not_revoked_for_a_check_that_changed_after(self) -> None:
        good = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", good)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        plugin = (self.seed / ".landing-queue.toml").read_text()
        line = next(l for l in plugin.splitlines() if l.startswith("step = "))
        old = json.loads(line[len("step = "):])
        new = ["sh", "-c", 'test -e NEW || exit 3; exec "$@"', "step", *old]
        b = self.branch("b", {".landing-queue.toml":
                              plugin.replace(line, "step = " + json.dumps(new)).rstrip("\n"),
                              "NEW": "x"})
        self.assertEqual(queue.round().landed, [("b", b)])
        from landing_queue.fastpath import AUDIT_TRIES
        for _ in range(AUDIT_TRIES + 1):
            queue.round()
        self.assertEqual(find(self.keys_path(), "session-a").status, "active")
        self.assertEqual(queue.state.fast_pending, [], "audited, and passed, under its own")

    def test_the_audit_takes_the_check_from_the_landing_and_the_wrap_from_now(self) -> None:
        good = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", good)])
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        plugin = (self.seed / ".landing-queue.toml").read_text()
        line = next(l for l in plugin.splitlines() if l.startswith("step = "))
        old = json.loads(line[len("step = "):])
        step_mark, wrap_mark = self.root / "step.mark", self.root / "wrap.mark"
        new = ["sh", "-c", f'echo step >> {step_mark}; exec "$@"', "step", *old]
        wrap = ["sh", "-c", f'echo wrap >> {wrap_mark}; exec "$@"', "wrap"]
        text = plugin.replace(line, "step = " + json.dumps(new) + "\nwrap = "
                              + json.dumps(wrap)).rstrip("\n")
        b = self.branch("b", {".landing-queue.toml": text})
        self.assertEqual(queue.round().landed, [("b", b)])  # gated under the old plug-in
        self.assertFalse(wrap_mark.exists() or step_mark.exists())
        queue.round()  # idle: the audit of a
        self.assertEqual(queue.state.fast_pending, [])
        self.assertEqual(wrap_mark.read_text().splitlines(), ["wrap"],
                         "the audit ran under the current wrap")
        self.assertFalse(step_mark.exists(), "the audit ran the landing's own step")
        self.assertEqual((queue.runner.settings, queue.runner.plugin_revision),
                         (queue.plugin.gate, queue._plugin_revision),
                         "the runner is back on the current plug-in")
        # The runner is back on the current plug-in: the next gate runs its step.
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        self.branch("e", {"e.txt": "e"})
        self.assertEqual([branch for branch, _ in queue.round().landed], ["e"])
        self.assertEqual(step_mark.read_text().splitlines(), ["step"])

    def test_a_tree_red_under_its_own_plug_in_is_still_revoked(self) -> None:
        bad = self.fast_branch("a", {"BAD": "x"})
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", bad)])
        queue.round()
        self.assertEqual(find(self.keys_path(), "session-a").status, "revoked")


class FastReleaseTest(FastPathFixture):
    """A parked landing's keys are held until the operator releases it,
    through the running queue (an external review, L)."""

    def park(self, queue) -> str:
        merge = "ab" * 20
        queue.state.fast_held.append({"merge": merge, "branch": "a",
                                      "key_ids": ["session-a"]})
        queue.state.alerts[f"audit-parked:{merge}"] = 1
        queue._save()
        return merge

    def release(self, *args: str) -> int:
        from landing_queue.cli import main
        return main(["fast-release", *args, "--state-dir", str(self.root / "state")])

    def test_a_held_key_is_held_across_a_restart_until_released(self) -> None:
        queue = self.queue()
        queue.start()
        merge = self.park(queue)
        restarted = self.queue()
        restarted.start()
        held = self.fast_branch("b", key_id="session-a", enrol="session-a")
        self.assertEqual(restarted.round().landed, [("b", held)])
        self.assertIsNone(entry(self.store, "proj", "b").last_landed_path,
                          "a parked landing's key took the fast path")
        self.assertTrue(any("awaits its audit" in line for line in self.logged))
        self.assertEqual(self.release(merge[:12]), 0)
        git(self.seed, "pull", "--quiet", "--ff-only", "origin", "main")
        free = self.fast_branch("c", key_id="session-a", enrol=None)
        self.assertEqual(restarted.round().landed, [("c", free)])
        self.assertEqual(entry(self.store, "proj", "c").last_landed_path, "fast")
        self.assertEqual(restarted.state.fast_held, [])
        self.assertNotIn(f"audit-parked:{merge}", restarted.state.alerts)
        self.assertEqual(list((self.root / "state" / "fast-release").iterdir()), [])

    def test_audit_again_moves_it_back_to_the_audit(self) -> None:
        queue = self.queue()
        queue.start()
        merge = self.park(queue)
        self.assertEqual(self.release(merge, "--audit"), 0)
        self.fast_branch("x", key_id=None)  # busy: no audit this round
        queue.round()
        self.assertEqual(queue.state.fast_held, [])
        self.assertEqual([(i["merge"], i["key_ids"], i["host_tries"])
                          for i in queue.state.fast_pending], [(merge, ["session-a"], 0)])

    def test_an_unknown_or_malformed_request(self) -> None:
        queue = self.queue()
        queue.start()
        self.park(queue)
        self.assertEqual(self.release("not-a-commit"), 1)
        self.assertEqual(self.release("cd" * 20), 0)
        queue.round()
        self.assertEqual(len(queue.state.fast_held), 1)
        self.assertTrue(any("no parked fast-path landing has that commit" in line
                            for line in self.logged), self.logged)
        from landing_queue.cli import main
        self.assertEqual(main(["fast-release", "ab" * 20, "--state-dir",
                               str(self.root / "nowhere")]), 1)


class TopLevelSkipForgedKeyIdTest(ForgedKeyIdTest):
    """With a plan naming no platform, nothing re-checks the keys after the
    verdict: the queue's own signature check must stand alone."""

    shape = "top"

    def test_a_victim_s_claim_for_another_platform_does_not_answer_for_it(self) -> None:
        self.skipTest("a plan naming no platform does not restrict platforms")


class NamelessPlatformTest(FastPathFixture):
    shape = "nameless"

    def test_a_plan_whose_platforms_name_none_lands_nothing_fast(self) -> None:
        snapshot = self.fast_branch("a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", snapshot)])
        self.assertIsNone(entry(self.store, "proj", "a").last_landed_path)
        self.assertTrue(any("no verified claim is for a platform" in line
                            for line in self.logged), self.logged)


class RecordBudgetTest(FastPathFixture):
    def stuffed(self, key_id: str) -> str:
        snapshot = self.fast_branch("x", key_id=None, enrol="session-a")
        tree = git(self.seed, "rev-parse", f"{snapshot}^{{tree}}")
        honest = self.certificate(tree, "session-a")
        # Its payload changed after signing, so it never verifies.
        junk = honest.replace('key_id = "session-a"', f'key_id = "{key_id}"').replace(
            'framework = "test"', 'framework = "junk"')
        self.attach(tree, *([junk] * 16), honest)
        return snapshot

    def test_at_most_sixteen_records_of_enrolled_keys_are_checked(self) -> None:
        # Sixteen records naming an enrolled key, none of which verifies,
        # bury the honest one: liveness only (the candidate is batched).
        snapshot = self.stuffed("session-a")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("x", snapshot)])
        self.assertIsNone(entry(self.store, "proj", "x").last_landed_path)

    def test_records_of_keys_the_store_does_not_hold_cost_no_budget(self) -> None:
        snapshot = self.stuffed("nobody")
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("x", snapshot)])
        self.assertEqual(entry(self.store, "proj", "x").last_landed_path, "fast")


class FailedRecordTest(FastPathFixture):
    def test_a_second_key_s_failed_record_does_not_answer_for_the_landing(self) -> None:
        from landing_queue.keystore import enrol
        other, _ = self.key("other")
        enrol(self.keys_path(), "other", other, "o", "host:o", datetime.now(timezone.utc))
        snapshot = self.fast_branch("a", key_id=None, enrol="session-a")
        tree = git(self.seed, "rev-parse", f"{snapshot}^{{tree}}")
        self.attach(tree, self.certificate(tree, "session-a"),
                    self.certificate(tree, "other", result="failed"))
        queue = self.queue()
        queue.start()
        self.assertEqual(queue.round().landed, [("a", snapshot)])
        self.assertEqual(queue.state.fast_pending[0]["key_ids"], ["session-a"])


class AuditStarvedTest(FastPathFixture):
    def test_a_sample_waiting_a_day_raises_an_alert(self) -> None:
        queue = self.queue()
        queue.start()
        queue.state.fast_pending.append({"merge": "ab" * 20, "branch": "a",
                                         "key_ids": ["session-a"],
                                         "at": int(self.clock()) - 25 * 3600})
        self.fast_branch("x", key_id=None)  # busy: no audit this round
        queue.round()
        self.assertTrue(any("ALERT" in line and "waited 25 hours for its audit" in line
                            for line in self.logged), self.logged)


if __name__ == "__main__":
    import unittest
    unittest.main()


def throwaway_signer(directory: Path):
    """A Signer over a throwaway ed25519 key made in ``directory``."""
    import hashlib
    import shutil
    import subprocess

    from landing_queue.signing import Signer

    keygen = shutil.which("ssh-keygen")
    key = directory / "signing-key"
    subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    pub_sha = hashlib.sha256(Path(f"{key}.pub").read_bytes().split()[1]).hexdigest()
    return Signer(key, Path(keygen), "queue@example.invalid", pub_sha)


def step_path_off_the_system_profile(test) -> str:
    """A PATH for a switch-on gate step, given to it the way a caller gives
    one (``GateRunner.gate_path``, ``Queue.gate_path``), on any host.

    The step's default PATH is the NixOS system profile (``GATE_PATH``),
    which a host off NixOS does not have. For the duration of ``test``,
    ``GATE_PATH`` names a missing directory, so every host, NixOS included,
    stands in for one without that profile: a step that took the default
    instead of the PATH given here would find no ``git`` and fail. The
    patch replaces a host fact, not a component under test. The PATH given
    is the test process's own, which holds the git the suite runs.
    """
    from unittest import mock

    from landing_queue import gate

    patcher = mock.patch.object(gate, "GATE_PATH",
                                str(Path(test.root) / "no-system-profile" / "bin"))
    patcher.start()
    test.addCleanup(patcher.stop)
    return os.environ.get("PATH", os.defpath)


class SignedFastPathTest(FastPathFixture):
    """With the switch on, the fast path's merge is signed with the queue's
    key and verified before it lands: the landing branch never moves to a
    commit the queue did not make and sign."""

    def test_the_fast_merge_is_signed_and_verifies(self) -> None:
        snapshot = self.fast_branch("a")
        from unittest import mock

        from landing_queue import fastpath

        queue = self.queue()
        queue.start()
        queue.signer = throwaway_signer(self.root)
        queue.gate_path = step_path_off_the_system_profile(self)
        # The queue's own push runs its hooks through its hook wrappers, or
        # refuses: real ones but for sudo, whose chain's pre-push passes.
        from test_pushhooks import pin_checkout_chain, push_hooks_running

        queue.push_hooks = push_hooks_running(self.root, "cat >/dev/null\nexit 0\n")
        pin_checkout_chain(queue.push_hooks, self.gate, "cat >/dev/null\nexit 0\n")
        # merge_commit is wrapped by a spy (the one mock here): the step may
        # amend the fast path's merge before it lands, so the merge the fast
        # path itself made is observed, and must be signed too.
        made = []
        real = fastpath.merge_commit

        def spy(*args, **kwargs):
            made.append(real(*args, **kwargs))
            return made[-1]

        with mock.patch.object(fastpath, "merge_commit", spy):
            report = queue.round()
        self.assertEqual(report.landed, [("a", snapshot)])
        main = self.origin_main()
        self.assertEqual(git(self.origin, "rev-parse", f"{main}^2"), snapshot)
        queue.signer.verify(self.origin, main)
        self.assertTrue(made)
        for merge in made:
            queue.signer.verify(self.gate, merge)
