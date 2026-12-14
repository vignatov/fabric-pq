#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Simulate restart and block evidence timing without staging hosts."""

import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "rehearsal", Path(__file__).with_name("pq45-staging-rehearsal.py")
)
rehearsal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearsal)


class Clock:
    def __init__(self):
        self.seconds = 100

    def monotonic(self):
        return self.seconds

    def monotonic_ns(self):
        return int(self.seconds * 1e9)

    time_ns = monotonic_ns

    def sleep(self, seconds):
        self.seconds += seconds


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class SimulatedRehearsal(rehearsal.Rehearsal):
    group = "/system.slice/fabric.service"

    def __init__(self, output, clock, restore_at=6, wrong_probe=None, changed_comparison=False,
                 catch_up_delay=0):
        args = SimpleNamespace(output=output, run_id="simulation", expected_leader="orderer-1")
        roles = [f"orderer-{i}" for i in range(1, 4)]
        inventory = {"Channel": "simulation", "Orderers": [{"Role": role} for role in roles]}
        operations = {role: {"raft_id": i, "unit": "fabric.service", "ssh": role}
                      for i, role in enumerate(roles, 1)}
        super().__init__(args, inventory, operations)
        self.started_at = clock.monotonic()
        self.clock = clock
        self.restore_at = restore_at
        self.wrong_probe = wrong_probe
        self.changed_comparison = changed_comparison
        self.catch_up_delay = catch_up_delay
        self.stopped = False
        self.queued = False
        self.calls = []
        self.height = 0

    def leader(self, roles, deadline, retired=None):
        return next(iter(roles))

    def state(self, role, timeout=6):
        if not self.stopped:
            return {"ActiveState": "active", "MainPID": "101", "InvocationID": "original",
                    "ControlGroup": self.group}
        if self.queued and self.clock.monotonic() >= self.started_at + self.restore_at:
            return {"ActiveState": "active", "MainPID": "202", "InvocationID": "replacement",
                    "ControlGroup": self.group}
        return {"ActiveState": "activating" if self.queued else "inactive", "MainPID": "0"}

    def watch(self, role, group, stop, errors):
        pass

    def service_journal(self, role, cursor=None):
        return [{"__CURSOR": "start"}] if cursor is None else [{"_SYSTEMD_INVOCATION_ID": "original"}]

    def ssh(self, role, *command, **kwargs):
        self.calls.append((role, command))
        if command[:2] == ("systemctl", "stop"):
            self.stopped = True
        elif command[:2] == ("systemctl", "start"):
            self.queued = True
        elif command[0] == "cat":
            return "202\n"
        elif command[0] == "sh":
            return "populated 0\n"
        return ""

    def command(self, verb, timeout, **options):
        self.calls.append((verb, options))
        if verb == "settle":
            self.height += 1
            return {"block": self.height, "valid_observed_monotonic_ns": self.clock.monotonic_ns()}
        roles = options["roles"].split(",")
        if len(roles) == 1:
            self.clock.sleep(self.catch_up_delay)
        numbers = [int(n) for n in str(options["numbers"]).split(",")]
        receipts = []
        for number in numbers:
            for role in roles:
                receipt = {
                    "role": role, "block": number, "header_sha256": digest(f"header-{number}"),
                    "ordered_envelope_sha256": [digest(f"env-a-{number}"), digest(f"env-b-{number}")],
                }
                if len(roles) == 1 and self.wrong_probe == "header":
                    receipt["header_sha256"] = digest("different-header")
                if len(roles) == 1 and self.wrong_probe == "order":
                    receipt["ordered_envelope_sha256"].reverse()
                if len(roles) == 3 and self.changed_comparison and number == 31:
                    receipt["header_sha256"] = digest("three-orderers-agree-on-a-different-header")
                receipts.append(receipt)
        return {"status": "PASS", "blocks": receipts}


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.output = Path(temporary)
        self.enterContext(patch.object(rehearsal, "time", self.clock))

    def events(self, run, event):
        return [row for row in rehearsal.read_journal(run.events) if row["event"] == event]

    def test_queued_restart_with_late_process_fails_outage_cap(self):
        run = SimulatedRehearsal(self.output, self.clock, restore_at=721)
        with self.assertRaisesRegex(TimeoutError, "live orderer MainPID.*12-minute"):
            run.run()

        self.assertTrue(self.events(run, "start_accepted"))
        self.assertFalse(self.events(run, "process_restored"))
        self.assertFalse(self.events(run, "catch_up"))
        self.assertTrue(any(call[0] == "orderer-1" and "--on-active=11min" in call[1] for call in run.calls))
        self.assertEqual(self.clock.monotonic(), run.started_at + 720)
        self.clock.sleep(1)
        self.assertEqual(run.state("orderer-1")["MainPID"], "202")

    def test_same_number_with_different_content_fails_timed_catch_up(self):
        for change in ("header", "order"):
            with self.subTest(change=change):
                output = self.output / change
                output.mkdir()
                run = SimulatedRehearsal(output, self.clock, wrong_probe=change)
                with self.assertRaisesRegex(RuntimeError, "orderer-1 block 40 differs"):
                    run.run()

                saved = self.events(run, "outage_block_reference")
                self.assertEqual(saved[-1]["block"], 40)
                self.assertEqual(saved[-1]["survivors"], ["orderer-2", "orderer-3"])
                self.assertLessEqual(saved[-1]["monotonic_ns"], self.events(run, "start_requested")[0]["monotonic_ns"])
                self.assertTrue(self.events(run, "process_restored"))
                self.assertFalse(self.events(run, "catch_up"))
                self.assertNotIn(("blocks", {"roles": run.roles, "numbers": "50"}), run.calls)

    def test_live_process_does_not_extend_the_five_minute_block_deadline(self):
        run = SimulatedRehearsal(self.output, self.clock, catch_up_delay=300)
        with self.assertRaisesRegex(TimeoutError, "saved outage checkpoint in five minutes"):
            run.run()
        restored = self.events(run, "process_restored")[0]
        self.assertEqual(restored["elapsed_ns"], 6_000_000_000)
        self.assertFalse(self.events(run, "catch_up"))

    def test_three_way_agreement_must_match_original_survivor_receipts(self):
        run = SimulatedRehearsal(self.output, self.clock, changed_comparison=True)
        with self.assertRaisesRegex(RuntimeError, "orderer-1 block 31 differs"):
            run.run()
        self.assertTrue(self.events(run, "catch_up"))
        self.assertEqual(run.height, 40)

    def test_matching_outage_and_checkpoint_evidence_completes_run(self):
        run = SimulatedRehearsal(self.output, self.clock)
        run.run()
        restored = self.events(run, "process_restored")[0]
        self.assertEqual(restored["state"]["MainPID"], "202")
        self.assertEqual(restored["state"]["InvocationID"], "replacement")
        self.assertNotEqual(restored["original_invocation"], restored["state"]["InvocationID"])
        original = self.events(run, "outage_block_reference")[-1]
        caught_up = self.events(run, "catch_up")[0]
        self.assertEqual(caught_up["header_sha256"], original["header_sha256"])
        self.assertEqual(caught_up["ordered_envelope_sha256"], original["ordered_envelope_sha256"])
        self.assertEqual(run.calls[-1], ("blocks", {"roles": run.roles, "numbers": 50}))


if __name__ == "__main__":
    unittest.main()
