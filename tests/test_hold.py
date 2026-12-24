"""The hold: refs that tell direct pushers a gate is running.

Uses a real bare remote and real clones (see ``gitfixture``); nothing is
mocked. Time is passed in explicitly, so expiry, the cap and the gap are
tested without sleeping. The one unreachable remote is a path that does not
exist, which git itself fails to read.
"""

from __future__ import annotations

import os
import urllib.parse
import unittest
from unittest import mock

import envcheck
from gitfixture import Scratch, git, pin_git_environment

from landing_queue import hold as hold_module
from landing_queue.hold import (
    HOLD_PREFIX, INSTANCE_VARIABLES, Hold, HoldError, HoldKeeper, HoldSettings, check_holds,
    exempt_instances, hold_message, instance_component, list_holds, parse_hold_ref,
)

SETTINGS = HoldSettings(cap=1800, gap=600, ttl=180, renew=60, refuse=True)


class SettingsTest(unittest.TestCase):
    def test_defaults_are_the_policy_values(self) -> None:
        self.assertEqual(HoldSettings(), SETTINGS)

    def test_validation(self) -> None:
        HoldSettings(cap=5400, gap=1800, ttl=180, renew=60, refuse=False).validate()
        for bad, fragment in (
            (dict(ttl=0), "ttl"),
            (dict(renew=0), "renew"),
            (dict(ttl=100, renew=60), "renew"),
            (dict(cap=60), "cap"),
            (dict(gap=-1), "gap"),
            (dict(gap=0), "gap"),
            (dict(cap=10**9 + 1), "cap"),
        ):
            with self.subTest(bad=bad), self.assertRaises(HoldError) as caught:
                HoldSettings(**{**SETTINGS.__dict__, **bad}).validate()
            self.assertIn(fragment, str(caught.exception))


class NamesTest(unittest.TestCase):
    def test_instance_component_keeps_the_safe_characters(self) -> None:
        self.assertEqual(instance_component("gate-1.example_x"), "gate-1.example_x")
        self.assertEqual(instance_component("gate@ci:4/x y"), "gate-ci-4-x-y")

    def test_instance_component_is_always_a_valid_ref_component(self) -> None:
        scratch = Scratch()
        self.addCleanup(scratch.close)
        for name in (".hidden", "a..b", "trailing.", "x.lock"):
            with self.subTest(name=name):
                component = instance_component(name)
                git(scratch.root, "check-ref-format", f"{HOLD_PREFIX}{component}/1-2")

    def test_instance_component_refuses_an_empty_name(self) -> None:
        with self.assertRaises(HoldError):
            instance_component("")

    def test_parse(self) -> None:
        self.assertEqual(
            parse_hold_ref(f"{HOLD_PREFIX}gate-1/1000-1180"),
            Hold(instance="gate-1", started=1000, expires=1180),
        )
        self.assertEqual(Hold("gate-1", 1000, 1180).ref, f"{HOLD_PREFIX}gate-1/1000-1180")

    def test_parse_ignores_a_stamp_that_does_not_parse(self) -> None:
        for ref in (
            f"{HOLD_PREFIX}gate-1/1000",
            f"{HOLD_PREFIX}gate-1/1000-x",
            f"{HOLD_PREFIX}gate-1/1234567890123-1",
            f"{HOLD_PREFIX}1000-1180",
            "refs/heads/1000-1180",
            f"refs/other/{HOLD_PREFIX}gate-1/1000-1180",
        ):
            with self.subTest(ref=ref):
                self.assertIsNone(parse_hold_ref(ref))

    def test_exempt_instances_reads_both_variables(self) -> None:
        self.assertEqual(exempt_instances({}), frozenset())
        new, old = INSTANCE_VARIABLES
        self.assertEqual(exempt_instances({new: "a", old: "b"}), frozenset({"a", "b"}))
        self.assertEqual(exempt_instances({new: ""}), frozenset())

    def test_exempt_instances_accepts_the_configured_name(self) -> None:
        self.assertEqual(exempt_instances({INSTANCE_VARIABLES[0]: "gate@ci:4"}),
                         frozenset({"gate-ci-4"}))


class RemoteTest(unittest.TestCase):
    def setUp(self) -> None:
        pin_git_environment()
        self.scratch = Scratch()
        self.addCleanup(self.scratch.close)
        self.scratch.origin("proj")
        self.gate = self.scratch.clone("proj", self.scratch.root / "gate")
        self.pusher = self.scratch.clone("proj", self.scratch.root / "pusher")
        self.base = git(self.gate, "rev-parse", "HEAD")
        self.log: list[str] = []

    def keeper(self, instance: str = "gate-1", settings: HoldSettings = SETTINGS) -> HoldKeeper:
        return HoldKeeper(self.gate, "origin", instance, settings, log=self.log.append,
                          repository=self.scratch.root / f"hold-{instance}.git")

    def remote_holds(self) -> list[Hold]:
        return list_holds(self.pusher, "origin")

    def put_ref(self, ref: str) -> None:
        git(self.pusher, "push", "--quiet", "origin", f"{self.base}:{ref}")


class KeeperTest(RemoteTest):
    def test_take_publishes_a_ref_at_the_base(self) -> None:
        keeper = self.keeper()
        hold = keeper.take(self.base, now=1000)
        self.assertEqual(hold, Hold("gate-1", 1000, 1180))
        self.assertEqual(self.remote_holds(), [hold])
        self.assertEqual(git(self.pusher, "ls-remote", "origin", hold.ref).split()[0], self.base)
        self.assertTrue(keeper.active)
        self.assertEqual(keeper.holds_total, 1)

    def test_take_while_holding_keeps_the_hold(self) -> None:
        keeper = self.keeper()
        first = keeper.take(self.base, now=1000)
        self.assertEqual(keeper.take(self.base, now=1010), first)
        self.assertEqual(self.remote_holds(), [first])
        self.assertEqual(keeper.holds_total, 1)

    def test_renew_replaces_the_ref_atomically(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        self.assertFalse(keeper.renew_due(1059))
        self.assertTrue(keeper.renew_due(1060))
        renewed = keeper.renew(now=1060)
        self.assertEqual(renewed, Hold("gate-1", 1000, 1240))
        self.assertEqual(self.remote_holds(), [renewed])

    def test_expires_never_passes_the_cap(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        self.assertEqual(keeper.renew(now=2700).expires, 2800)
        self.assertEqual(self.remote_holds(), [Hold("gate-1", 1000, 2800)])

    def test_reaching_the_cap_releases_and_opens_the_gap(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        self.assertIsNone(keeper.renew(now=2800))
        self.assertEqual(self.remote_holds(), [])
        self.assertFalse(keeper.active)
        self.assertEqual(keeper.capped_total, 1)
        # No hold during the gap, however busy the queue is.
        self.assertIsNone(keeper.take(self.base, now=2800))
        self.assertIsNone(keeper.take(self.base, now=3399))
        self.assertEqual(self.remote_holds(), [])
        # After it, a new streak with a new start.
        self.assertEqual(keeper.take(self.base, now=3400), Hold("gate-1", 3400, 3580))
        self.assertEqual(keeper.capped_total, 1)

    def test_a_hold_soon_after_a_release_continues_the_streak(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.release(now=1500)
        self.assertEqual(self.remote_holds(), [])
        self.assertEqual(keeper.take(self.base, now=2099), Hold("gate-1", 1000, 2279))

    def test_a_hold_after_the_gap_starts_a_new_streak(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.release(now=1500)
        self.assertEqual(keeper.take(self.base, now=2100), Hold("gate-1", 2100, 2280))

    def test_a_streak_capped_while_released_gets_its_gap(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.release(now=2700)
        # The streak would continue, but it reached its cap at 2800: the
        # direct pushers' gap runs from there.
        self.assertIsNone(keeper.take(self.base, now=2900))
        self.assertEqual(keeper.capped_total, 1)
        self.assertIsNone(keeper.take(self.base, now=3399))
        self.assertEqual(keeper.capped_total, 1)
        self.assertEqual(keeper.take(self.base, now=3400), Hold("gate-1", 3400, 3580))

    def test_a_streak_capped_exactly_at_take(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.release(now=2750)
        self.assertIsNone(keeper.take(self.base, now=2800))
        self.assertEqual(keeper.take(self.base, now=3400).started, 3400)

    def test_a_failed_renewal_replaces_what_it_finds(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        # The remote moved under us: our ref is there under another stamp
        # (say, a renewal whose reply was lost).
        git(self.pusher, "push", "--quiet", "origin", f":{HOLD_PREFIX}gate-1/1000-1180")
        self.put_ref(f"{HOLD_PREFIX}gate-1/1000-1200")
        renewed = keeper.renew(now=1060)
        self.assertEqual(renewed, Hold("gate-1", 1000, 1240))
        self.assertEqual(self.remote_holds(), [renewed])

    def test_a_hold_deleted_by_the_operator_is_not_recreated(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        git(self.pusher, "push", "--quiet", "origin", f":{HOLD_PREFIX}gate-1/1000-1180")
        self.assertIsNone(keeper.renew(now=1060))
        self.assertEqual(self.remote_holds(), [])
        self.assertFalse(keeper.active)
        self.assertTrue(any("deleted" in line for line in self.log), self.log)

    def test_renewal_leaves_other_instances_alone(self) -> None:
        other = Hold("gate-2", 1000, 1180)
        self.put_ref(other.ref)
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.renew(now=1060)
        self.assertEqual(sorted(self.remote_holds()), [Hold("gate-1", 1000, 1240), other])

    def test_release_deletes_the_ref(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.release(now=1100)
        self.assertEqual(self.remote_holds(), [])
        self.assertFalse(keeper.active)
        keeper.release(now=1101)  # nothing held: nothing to do

    def test_release_finds_a_hold_renamed_under_it(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        git(self.pusher, "push", "--quiet", "origin", f":{HOLD_PREFIX}gate-1/1000-1180")
        self.put_ref(f"{HOLD_PREFIX}gate-1/1000-1200")
        keeper.release(now=1100)
        self.assertEqual(self.remote_holds(), [])

    def test_leftovers_of_this_instance_are_deleted(self) -> None:
        for ref in ("gate-1/500-680", "gate-1/600-780", "gate-2/600-780"):
            self.put_ref(HOLD_PREFIX + ref)
        keeper = self.keeper()
        self.assertEqual(keeper.release_leftovers(), 2)
        self.assertEqual(self.remote_holds(), [Hold("gate-2", 600, 780)])

    def test_leftovers_spare_the_current_hold(self) -> None:
        self.put_ref(HOLD_PREFIX + "gate-1/500-680")
        keeper = self.keeper()
        current = keeper.take(self.base, now=1000)
        self.assertEqual(keeper.release_leftovers(), 1)
        self.assertEqual(self.remote_holds(), [current])

    def test_the_hold_is_best_effort(self) -> None:
        keeper = HoldKeeper(self.gate, str(self.scratch.root / "nowhere.git"), "gate-1", SETTINGS,
                            log=self.log.append, repository=self.scratch.root / "hold.git")
        self.assertIsNone(keeper.take(self.base, now=1000))
        self.assertFalse(keeper.active)
        self.assertIsNone(keeper.renew(now=1060))
        keeper.release(now=1100)
        self.assertEqual(keeper.release_leftovers(), 0)
        self.assertTrue(self.log)

    def test_a_base_the_gate_lacks_takes_no_hold(self) -> None:
        keeper = self.keeper()
        self.assertIsNone(keeper.take("0" * 40, now=1000))
        self.assertEqual(self.remote_holds(), [])

    def test_the_exemption_environment_is_unchanged(self) -> None:
        self.assertEqual(self.keeper().exemption_env()[INSTANCE_VARIABLES[0]], "gate-1")

    def test_exemption_environment(self) -> None:
        keeper = self.keeper("gate@ci:4")
        self.assertEqual(keeper.instance, "gate-ci-4")
        envcheck.assert_environment_equal(self, keeper.exemption_env(),
                                          {name: "gate-ci-4" for name in INSTANCE_VARIABLES})

    def test_fractional_times_are_whole_seconds(self) -> None:
        keeper = self.keeper()
        self.assertEqual(keeper.take(self.base, now=1000.7), Hold("gate-1", 1000, 1180))
        self.assertEqual(keeper.renew(now=1060.9), Hold("gate-1", 1000, 1240))
        self.assertEqual(self.remote_holds(), [Hold("gate-1", 1000, 1240)])
        self.assertEqual(check_holds(self.pusher, "origin", now=1100.5).in_force,
                         (Hold("gate-1", 1000, 1240),))

    def test_a_leftover_does_not_revive_a_deleted_hold(self) -> None:
        self.put_ref(f"{HOLD_PREFIX}gate-1/500-680")
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        git(self.pusher, "push", "--quiet", "origin", f":{HOLD_PREFIX}gate-1/1000-1180")
        self.assertIsNone(keeper.renew(now=1060))
        self.assertEqual(self.remote_holds(), [Hold("gate-1", 500, 680)])

    def test_an_override_lasts_until_the_gate_push_ends(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        git(self.pusher, "push", "--quiet", "origin", f":{HOLD_PREFIX}gate-1/1000-1180")
        self.assertIsNone(keeper.renew(now=1060))
        # A retry within the same gate push takes no hold again.
        self.assertIsNone(keeper.take(self.base, now=1070))
        self.assertEqual(self.remote_holds(), [])
        keeper.release(now=1080)
        self.assertIsNotNone(keeper.take(self.base, now=1090))

    def test_renewal_at_the_cap_with_nothing_to_change_pushes_nothing(self) -> None:
        keeper = self.keeper()
        keeper.take(self.base, now=1000)
        keeper.renew(now=2700)  # expires is now the cap, 2800
        git(self.pusher, "push", "--quiet", "origin", f":{HOLD_PREFIX}gate-1/1000-2800")
        # Nothing to change, so no push, and no look at the remote either.
        self.assertEqual(keeper.renew(now=2750), Hold("gate-1", 1000, 2800))

    def test_a_remote_lost_while_held(self) -> None:
        keeper = self.keeper()
        held = keeper.take(self.base, now=1000)
        self.assertIsNotNone(keeper.repository, self.log)
        # The keeper reaches the remote through its own repository's copy
        # of the remote's settings.
        git(keeper.repository, "remote", "set-url", "origin",
            str(self.scratch.root / "nowhere.git"))
        # The old hold is kept, to lapse at its expires; nothing raises.
        self.assertEqual(keeper.renew(now=1060), held)
        self.assertTrue(keeper.active)
        keeper.release(now=1100)
        self.assertFalse(keeper.active)
        self.assertTrue(any("cannot list holds" in line for line in self.log), self.log)
        self.assertEqual(self.remote_holds(), [held])

    def test_a_take_whose_reply_is_lost_leaves_no_hold(self) -> None:
        # The remote applies the push, then stalls past the push timeout
        # (only on creating a ref), so the keeper never hears it succeed.
        hook = self.scratch.root / "origins" / "proj.git" / "hooks" / "post-receive"
        hook.write_text(
            "#!/bin/sh\n"
            "while read old new ref; do\n"
            "  case $old in *[!0]*) ;; *) exec sleep 5 ;; esac\n"
            "done\n"
        )
        hook.chmod(0o755)
        with mock.patch.object(hold_module, "PUSH_TIMEOUT", 2.0):
            self.assertIsNone(self.keeper().take(self.base, now=1000))
        self.assertEqual(self.remote_holds(), [])


class OwnRepositoryTest(RemoteTest):
    """The keeper pushes from a repository of its own, so configuration
    written into the gate checkout while a gate runs (candidate code can)
    never reaches its git (an external review of Q12, H1)."""

    def test_configuration_written_into_the_checkout_later_is_not_used(self) -> None:
        keeper = self.keeper()
        ran = self.scratch.root / "ran"
        program = f"sh -c 'touch {ran}; exit 1' --"
        for key in ("remote.origin.receivepack", "remote.origin.uploadpack",
                    "core.sshCommand"):
            git(self.gate, "config", key, program)
        git(self.gate, "config", "remote.origin.url", "ext::" + program)
        held = keeper.take(self.base, now=1000)
        self.assertIsNotNone(held, self.log)
        self.assertIsNotNone(keeper.renew(now=1060), self.log)
        keeper.release(now=1100)
        self.assertFalse(ran.exists(), "a program the checkout's configuration names ran")
        self.assertEqual(self.remote_holds(), [])

    def test_the_operator_s_remote_settings_are_copied(self) -> None:
        # The fetch URL is unusable; the push URL is the real remote, as an
        # operator may configure it. Hold pushes follow the push URL.
        url = git(self.gate, "remote", "get-url", "origin")
        git(self.gate, "remote", "set-url", "origin", str(self.scratch.root / "nowhere.git"))
        git(self.gate, "remote", "set-url", "--push", "origin", url)
        keeper = self.keeper()
        held = keeper.take(self.base, now=1000)
        self.assertIsNotNone(held, self.log)
        self.assertEqual(self.remote_holds(), [held])

    def test_a_relative_remote_path_is_resolved_against_the_checkout(self) -> None:
        url = git(self.gate, "remote", "get-url", "origin")
        # The fixture's remotes are file:// URLs; the path is what is made
        # relative here.
        path = urllib.parse.unquote(urllib.parse.urlsplit(url).path) if "://" in url else url
        relative = os.path.relpath(path, self.gate)
        git(self.gate, "remote", "set-url", "origin", relative)
        # One level deeper than the checkout, as state_dir/hold.git is in a
        # deployment: beside it, the relative path would resolve to the
        # same place from either (an external reviewer's confirmation).
        keeper = HoldKeeper(self.gate, "origin", "gate-1", SETTINGS, log=self.log.append,
                            repository=self.scratch.root / "state" / "hold.git")
        held = keeper.take(self.base, now=1000)
        self.assertIsNotNone(held, self.log)
        self.assertEqual(self.remote_holds(), [held])
        bare = HoldKeeper(self.gate, relative, "gate-2", SETTINGS, log=self.log.append,
                          repository=self.scratch.root / "state" / "hold-bare.git")
        self.assertIsNotNone(bare.take(self.base, now=1000), self.log)

    def test_a_repository_that_cannot_be_made_holds_nothing(self) -> None:
        blocker = self.scratch.root / "blocker"
        blocker.write_text("a file, so nothing can be made under it\n")
        keeper = HoldKeeper(self.gate, "origin", "gate-1", SETTINGS, log=self.log.append,
                            repository=blocker / "hold.git")
        self.assertIsNone(keeper.take(self.base, now=1000))
        self.assertEqual(keeper.release_leftovers(), 0)
        self.assertTrue(any("cannot prepare the hold repository" in line for line in self.log))
        self.assertEqual(self.remote_holds(), [])


def _logging_hook(directory, log, status: int = 0, name: str = "pre-push") -> None:
    """A real pre-push hook that appends its arguments and standard input
    to ``log``, then exits with ``status``."""
    directory.mkdir(parents=True, exist_ok=True)
    hook = directory / name
    hook.write_text(
        "#!/bin/sh\n"
        f"{{ echo \"argv $*\"; cat; echo end; }} >> '{log}'\n"
        f"exit {status}\n"
    )
    hook.chmod(0o755)


class HookedPushTest(RemoteTest):
    """Hold pushes run the repository's pre-push hooks (the landing
    policy's "no write skips a hook"): from a
    copy of the gate checkout's hooks taken when the keeper is made, never
    with ``--no-verify`` and never with the hooks switched off."""

    def setUp(self) -> None:
        super().setUp()
        self.hook_log = self.scratch.root / "hook.log"

    def hook_runs(self) -> list[str]:
        if not self.hook_log.exists():
            return []
        return [block for block in self.hook_log.read_text().split("end\n") if block]

    def test_take_renew_and_release_each_run_the_hook_once(self) -> None:
        _logging_hook(self.gate / ".git" / "hooks", self.hook_log)
        keeper = self.keeper()
        hold = keeper.take(self.base, now=1000)
        self.assertIsNotNone(hold, self.log)
        renewed = keeper.renew(now=1060)
        self.assertIsNotNone(renewed, self.log)
        keeper.release(now=1100)
        runs = self.hook_runs()
        self.assertEqual(len(runs), 3, runs)
        self.assertIn(hold.ref, runs[0])
        self.assertIn(renewed.ref, runs[1])
        self.assertIn(hold.ref, runs[1])  # the renewal deletes the old ref atomically
        self.assertIn(renewed.ref, runs[2])
        for run in runs:
            self.assertTrue(run.startswith("argv origin ") or run.startswith("argv "), run)
            for line in run.splitlines()[1:]:
                self.assertRegex(line.split()[2], r"^refs/landing/hold/gate-1/[0-9]+-[0-9]+$")
        self.assertEqual(self.remote_holds(), [])

    def test_a_refused_take_publishes_nothing_and_is_not_retried_without_hooks(self) -> None:
        _logging_hook(self.gate / ".git" / "hooks", self.hook_log, status=1)
        keeper = self.keeper()
        self.assertIsNone(keeper.take(self.base, now=1000))
        self.assertFalse(keeper.active)
        self.assertEqual(self.remote_holds(), [])
        self.assertEqual(len(self.hook_runs()), 1)
        self.assertTrue(any("cannot take" in line for line in self.log), self.log)

    def test_a_refused_renewal_leaves_the_old_hold_to_lapse(self) -> None:
        hooks = self.gate / ".git" / "hooks"
        _logging_hook(hooks, self.hook_log)
        keeper = self.keeper()
        hold = keeper.take(self.base, now=1000)
        self.assertIsNotNone(hold)
        # The copy is what runs, so the refusal is set up in the copy.
        _logging_hook(keeper.hooks_dir, self.hook_log, status=1)
        # The renewal is refused: nothing new is published, and the keeper
        # keeps the old hold, which lapses at its expires.
        self.assertEqual(keeper.renew(now=1060), hold)
        self.assertEqual(self.remote_holds(), [hold])
        self.assertGreaterEqual(len(self.hook_runs()), 2)

    def test_a_hook_rewritten_in_the_checkout_after_the_keeper_was_made_never_runs(self) -> None:
        _logging_hook(self.gate / ".git" / "hooks", self.hook_log)
        keeper = self.keeper()
        ran = self.scratch.root / "ran"
        rewritten = self.gate / ".git" / "hooks" / "pre-push"
        rewritten.write_text(f"#!/bin/sh\ntouch '{ran}'\nexit 0\n")
        self.assertIsNotNone(keeper.take(self.base, now=1000), self.log)
        keeper.release(now=1100)
        self.assertFalse(ran.exists(), "a hook written into the checkout during a gate ran")
        self.assertEqual(len(self.hook_runs()), 2)

    def test_the_checkout_s_core_hooks_path_is_the_one_copied(self) -> None:
        managed = self.scratch.root / "managed-hooks"
        _logging_hook(managed, self.hook_log)
        git(self.gate, "config", "core.hooksPath", str(managed))
        keeper = self.keeper()
        self.assertIsNotNone(keeper.take(self.base, now=1000), self.log)
        self.assertEqual(len(self.hook_runs()), 1)
        self.assertNotEqual(keeper.hooks_dir, managed)

    def test_hooks_a_hook_calls_beside_itself_are_copied_too(self) -> None:
        hooks = self.gate / ".git" / "hooks"
        _logging_hook(hooks, self.hook_log, name="pre-push.chained")
        hook = hooks / "pre-push"
        hook.write_text('#!/bin/sh\nexec "$(dirname "$0")/pre-push.chained" "$@"\n')
        hook.chmod(0o755)
        keeper = self.keeper()
        self.assertIsNotNone(keeper.take(self.base, now=1000), self.log)
        self.assertEqual(len(self.hook_runs()), 1)

    def test_a_global_hooks_path_does_not_replace_the_copy(self) -> None:
        _logging_hook(self.gate / ".git" / "hooks", self.hook_log)
        elsewhere = self.scratch.root / "global-hooks"
        _logging_hook(elsewhere, self.scratch.root / "global.log", status=1)
        keeper = self.keeper()
        with mock.patch.dict(os.environ, {"GIT_CONFIG_COUNT": "1",
                                          "GIT_CONFIG_KEY_0": "core.hooksPath",
                                          "GIT_CONFIG_VALUE_0": str(elsewhere)}):
            self.assertIsNotNone(keeper.take(self.base, now=1000), self.log)
        self.assertEqual(len(self.hook_runs()), 1)

    def test_a_checkout_with_no_hooks_pushes_with_none(self) -> None:
        keeper = self.keeper()
        self.assertIsNotNone(keeper.take(self.base, now=1000), self.log)
        self.assertTrue(keeper.hooks_dir.is_dir())

    def test_hooks_in_the_work_tree_are_refused_and_no_hold_is_taken(self) -> None:
        # Between gates the checkout is at the last gated tip, whose files a
        # candidate wrote: a worktree-relative hooks path would run them.
        _logging_hook(self.gate / ".githooks", self.hook_log)
        git(self.gate, "config", "core.hooksPath", ".githooks")
        keeper = self.keeper()
        self.assertIsNone(keeper.take(self.base, now=1000))
        self.assertEqual(self.hook_runs(), [])
        self.assertEqual(self.remote_holds(), [])
        self.assertTrue(any("in the work tree" in line for line in self.log), self.log)

    def test_a_hook_linking_into_the_work_tree_is_refused(self) -> None:
        _logging_hook(self.gate / "tools", self.hook_log)
        hook = self.gate / ".git" / "hooks" / "pre-push"
        hook.unlink(missing_ok=True)
        hook.symlink_to(self.gate / "tools" / "pre-push")
        keeper = self.keeper()
        self.assertIsNone(keeper.take(self.base, now=1000))
        self.assertEqual(self.hook_runs(), [])
        self.assertTrue(any("links into the work tree" in line for line in self.log), self.log)

    def test_a_hook_cannot_rewrite_the_user_s_global_configuration(self) -> None:
        # The hooks are the repository's code; like the landing push's,
        # they get a throwaway global configuration, so a hook that writes
        # `git config --global` (a url.insteadOf, say) changes nothing the
        # queue's own git reads afterwards.
        global_config = self.scratch.root / "user-gitconfig"
        global_config.write_text("[user]\n\tname = Queue\n")
        before = global_config.read_bytes()
        hooks = self.gate / ".git" / "hooks"
        hooks.mkdir(parents=True, exist_ok=True)
        hook = hooks / "pre-push"
        hook.write_text("#!/bin/sh\ngit config --global url./nowhere.insteadOf /x\nexit 0\n")
        hook.chmod(0o755)
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            keeper = self.keeper()
            self.assertIsNotNone(keeper.take(self.base, now=1000), self.log)
            keeper.release(now=1100)
        self.assertEqual(global_config.read_bytes(), before)
        leftovers = [p for p in self.scratch.root.rglob("gitconfig-*")]
        self.assertEqual(leftovers, [])

    def test_the_keeper_pushes_nothing_but_hold_refs(self) -> None:
        keeper = self.keeper()
        self.assertFalse(keeper._push("push a branch", [f"{self.base}:refs/heads/main"], {}))
        self.assertFalse(keeper._push("push a near miss",
                                      [f"{self.base}:refs/landing/hold/gate-1/1-2/x"], {}))
        self.assertTrue(any("not a hold ref" in line for line in self.log), self.log)


class CheckTest(RemoteTest):
    def test_no_holds(self) -> None:
        check = check_holds(self.pusher, "origin", now=1000)
        self.assertEqual((check.in_force, check.unreadable, check.ignored), ((), None, ()))

    def test_a_live_hold_is_in_force(self) -> None:
        hold = self.keeper().take(self.base, now=1000)
        self.assertEqual(check_holds(self.pusher, "origin", now=1100).in_force, (hold,))

    def test_an_expired_hold_is_not(self) -> None:
        self.keeper().take(self.base, now=1000)
        self.assertEqual(check_holds(self.pusher, "origin", now=1180).in_force, ())

    def test_a_hook_cap_is_a_second_bound(self) -> None:
        # A writer that ignored its cap: expires far beyond started + cap.
        self.put_ref(f"{HOLD_PREFIX}rogue/1000-99999")
        self.assertEqual(len(check_holds(self.pusher, "origin", now=3000).in_force), 1)
        self.assertEqual(check_holds(self.pusher, "origin", now=3000, cap=1800).in_force, ())

    def test_the_pushers_own_instance_is_exempt(self) -> None:
        mine = self.keeper("gate-1").take(self.base, now=1000)
        theirs = self.keeper("gate-2").take(self.base, now=1000)
        check = check_holds(self.pusher, "origin", now=1100, exempt=frozenset({"gate-1"}))
        self.assertEqual(check.in_force, (theirs,))
        self.assertNotIn(mine, check.in_force)

    def test_a_bad_stamp_is_ignored_and_others_still_count(self) -> None:
        self.put_ref(f"{HOLD_PREFIX}gate-3/soon")
        hold = self.keeper().take(self.base, now=1000)
        check = check_holds(self.pusher, "origin", now=1100)
        self.assertEqual(check.in_force, (hold,))
        self.assertEqual(check.ignored, (f"{HOLD_PREFIX}gate-3/soon",))

    def test_an_unreadable_remote_means_not_held(self) -> None:
        check = check_holds(self.pusher, str(self.scratch.root / "nowhere.git"), now=1000)
        self.assertEqual(check.in_force, ())
        self.assertIsNotNone(check.unreadable)

    def test_a_ref_that_only_ends_like_a_hold_is_not_one(self) -> None:
        self.put_ref(f"refs/x/{HOLD_PREFIX}gate-9/1000-1180")
        check = check_holds(self.pusher, "origin", now=1100)
        self.assertEqual((check.in_force, check.ignored), ((), ()))

    def test_a_slow_remote_means_not_held(self) -> None:
        check = check_holds(self.pusher, "origin", now=1000, timeout=0)
        self.assertEqual(check.in_force, ())
        self.assertIsNotNone(check.unreadable)


class MessageTest(unittest.TestCase):
    def test_refusal_names_the_holder_and_the_latest_cap(self) -> None:
        holds = (Hold("gate-1", 1000, 1180), Hold("gate-2", 1100, 1280))
        message = hold_message(holds, now=1060, branch="agents", refuse=True, cap=1800)
        self.assertIn("gate-1", message)
        self.assertIn("gate-2", message)
        self.assertIn("retry in 31 min", message)  # until 2900, rounded up
        self.assertIn("registered branch", message)

    def test_warning_says_the_push_goes_through(self) -> None:
        message = hold_message((Hold("gate-1", 1000, 1180),), now=1060, branch="agents",
                               refuse=False, cap=5400)
        self.assertIn("gate-1", message)
        self.assertIn("89 min", message)
        self.assertIn("gate again", message)

    def test_the_cap_bounds_the_wait_not_the_expiry(self) -> None:
        message = hold_message((Hold("gate-1", 1000, 1180),), now=1060, branch="agents",
                               refuse=True, cap=1800)
        self.assertIn("retry in 29 min", message)


if __name__ == "__main__":
    unittest.main()
