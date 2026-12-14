#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Drive the serial PQ4.5 rehearsal from an authorized Linux controller."""

import argparse
import json
import math
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path


STARTING_IDS = {"7d4958e842da4a758f6c1cdc7b36dcc5", "39f53479d3a045ac8e11786248231fbf"}


class Rehearsal:
    def __init__(self, args, inventory, operations):
        self.args = args
        self.channel = inventory["Channel"]
        self.orderers = {node["Role"]: operations[node["Role"]] for node in inventory["Orderers"]}
        if len(self.orderers) != 3 or {n["raft_id"] for n in self.orderers.values()} != {1, 2, 3}:
            raise ValueError("require the three orderers and Raft IDs 1, 2 and 3")
        if len({node["ssh"] for node in self.orderers.values()}) != 3:
            raise ValueError("orderers must use distinct SSH destinations")
        self.roles = ",".join(self.orderers)
        self.events = args.output / "operations.jsonl"
        self.client_journal = args.output / "fabric.jsonl"
        self.lock = threading.Lock()

    def log(self, event, **fields):
        row = dict(event=event, unix_ns=time.time_ns(), monotonic_ns=time.monotonic_ns(), **fields)
        with self.lock, self.events.open("a", encoding="utf-8") as file:
            print(json.dumps(row), file=file)
            file.flush()
            os.fsync(file.fileno())

    def ssh(self, role, *command, timeout=6, privileged=True):
        node = self.orderers[role]
        remote = ["sudo", "-n", *command] if privileged else command
        reply = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o",
             "ConnectTimeout=4", "--", node["ssh"], shlex.join(remote)],
            check=False, capture_output=True, text=True, timeout=timeout,
        )
        if reply.returncode:
            raise RuntimeError(f"{role}: {command[0]} returned {reply.returncode}: {reply.stderr.strip()}")
        return reply.stdout

    def unit(self, role, verb, *options, timeout=6):
        return self.ssh(role, "systemctl", verb, *options, self.orderers[role]["unit"], timeout=timeout)

    def leader(self, roles, deadline, retired=None):
        pattern = re.compile(r"Raft leader changed: \d+ -> (\d+)")
        channel = re.compile(r"\bchannel=" + re.escape(self.channel) + r"(?=\s|$)")
        while time.monotonic() < deadline:
            views = {}
            for role in roles:
                if time.monotonic() >= deadline:
                    break
                try:
                    logs = self.ssh(role, "journalctl", "--boot", "--no-pager", "-u",
                                    self.orderers[role]["unit"], "-o", "cat",
                                    "--grep", "Raft leader changed", "-n", "40",
                                    timeout=max(0.1, min(6, deadline - time.monotonic())))
                    ids = [int(m[1]) for line in logs.splitlines()
                           if channel.search(line) and (m := pattern.search(line))]
                    if ids:
                        views[role] = ids[-1]
                except (RuntimeError, subprocess.TimeoutExpired) as exc:
                    self.log("leader_probe_error", role=role, error=str(exc))
            if len(views) == len(roles) and len(set(views.values())) == 1:
                leader_id = next(iter(views.values()))
                leader = next((role for role in roles if self.orderers[role]["raft_id"] == leader_id), None)
                if leader and leader != retired and time.monotonic() <= deadline:
                    self.log("leader", role=leader, views=views)
                    return leader
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        raise TimeoutError("surviving orderers did not agree on a channel leader by the deadline")

    def command(self, verb, timeout, **options):
        if timeout <= 0.25:
            raise TimeoutError(f"{verb} would exceed the phase deadline")
        cmd = [str(self.args.client), verb, "-inventory", str(self.args.inventory),
               "-journal", str(self.client_journal), "-timeout", f"{max(1, int((timeout - 0.20) * 1000))}ms"]
        for key, value in options.items():
            cmd.extend(("-" + key, str(value)))
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        try:
            row = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{verb} returned {result.returncode}: {result.stderr.strip()}") from exc
        if result.returncode or row.get("status") != "PASS":
            raise RuntimeError(row.get("error", f"{verb} returned {result.returncode}"))
        return row

    def batch(self, phase, count, cutoff=None, finish=None, survivors=None, absence_ns=None, watch_errors=None):
        rows = []
        outage_blocks = set()
        for index in range(1, count + 1):
            if watch_errors:
                raise RuntimeError("the absence monitor detected a failed check") from watch_errors[0]
            if cutoff is not None and time.monotonic() >= cutoff:
                raise TimeoutError(f"{phase} cutoff after {len(rows)} of {count} verified settlements")
            logical_id = f"{self.args.run_id}-{phase}-{index:02}"
            self.log("settlement_start", phase=phase, logical_id=logical_id)
            timeout = 60 if finish is None else min(60, finish - time.monotonic())
            try:
                row = self.command("settle", timeout, key=logical_id, value=f"settled:{logical_id}", phase=phase)
                rows.append(row)
                if absence_ns is not None and index == 1:
                    commit_ns = row["valid_observed_monotonic_ns"]
                    if commit_ns < absence_ns:
                        raise RuntimeError("invalid monotonic clock reading for first outage commit")
                    self.log("leader_loss_to_valid", elapsed_ns=commit_ns - absence_ns)
                if survivors and row["block"] not in outage_blocks:
                    self.command("blocks", min(15, finish - time.monotonic()),
                                 roles=survivors, numbers=row["block"])
                    outage_blocks.add(row["block"])
            except (RuntimeError, TimeoutError, subprocess.TimeoutExpired) as exc:
                self.log("settlement_or_block_error", phase=phase, logical_id=logical_id,
                         timeout=isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)), error=str(exc))
                raise
        return rows

    def state(self, role):
        raw = self.unit(role, "show", "--property=MainPID,ActiveState,ControlGroup,InvocationID")
        return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)

    def absent(self, role, group):
        state = self.state(role)
        if state.get("MainPID") != "0" or state.get("ActiveState") != "inactive":
            raise RuntimeError(f"{role} is not inactive with MainPID=0: {state}")
        events = self.ssh(role, "sh", "-c",
                          'if test -e "$1"; then cat -- "$1"; else echo "populated 0"; fi',
                          "pq45-probe", "/sys/fs/cgroup" + group + "/cgroup.events", privileged=False)
        if "populated 0" not in events.splitlines():
            raise RuntimeError(f"{role} service cgroup is populated")
        self.log("orderer_absent", role=role, state=state, cgroup=group)
        return time.monotonic_ns()

    def watch(self, role, group, stop, errors):
        while not stop.wait(1):
            try:
                self.absent(role, group)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                if not stop.is_set():
                    errors.append(exc)
                    self.log("absence_error", role=role, error=str(exc))
                return

    def service_journal(self, role, cursor=None):
        options = ["--after-cursor", cursor] if cursor else ["-n", "1"]
        out = self.ssh(role, "journalctl", "--boot", "--no-pager", "-u",
                       self.orderers[role]["unit"], "-o", "json", *options)
        return [json.loads(line) for line in out.splitlines() if line.strip()]

    def outage(self):
        leader = self.leader(self.orderers, time.monotonic() + 60)
        if leader != self.args.expected_leader:
            raise RuntimeError(f"Raft leader is {leader}; compare strict metrics before approving a new target")
        unit = self.orderers[leader]["unit"]
        group = self.state(leader).get("ControlGroup", "")
        if not re.fullmatch(r"/[a-zA-Z0-9_./\\:-]+", group) or ".." in group.split("/"):
            raise RuntimeError("the leader has no trusted systemd control group")
        cursor = self.service_journal(leader)[0]["__CURSOR"]
        timer = f"pq45-restart-{self.args.run_id}"
        self.ssh(leader, "test", "-f", "/sys/fs/cgroup/cgroup.controllers", privileged=False)
        t0 = time.monotonic()
        self.ssh(leader, "systemd-run", "--unit", timer, "--on-active=11min",
                 "--timer-property=AccuracySec=1s", "/usr/bin/systemctl", "--no-block", "start", unit)
        self.ssh(leader, "systemctl", "is-active", timer + ".timer")
        self.log("watchdog_armed", role=leader, timer=timer, t0_monotonic=t0)
        stop_watch, errors = threading.Event(), []
        watcher = None
        try:
            self.log("stop_requested", role=leader)
            self.unit(leader, "stop", timeout=20)
            absence_ns = self.absent(leader, group)
            watcher = threading.Thread(target=self.watch, args=(leader, group, stop_watch, errors))
            watcher.start()
            survivors = [role for role in self.orderers if role != leader]
            self.leader(survivors, min(t0 + 570, absence_ns / 1e9 + 60), retired=leader)
            outage = self.batch("outage", 10, t0 + 570, t0 + 630, ",".join(survivors),
                                absence_ns=absence_ns, watch_errors=errors)
            self.absent(leader, group)
            trace = self.service_journal(leader, cursor)
            self.log("outage_service_journal", role=leader, entries=trace)
            if errors or any(
                row.get("MESSAGE_ID") in STARTING_IDS
                or row.get("_SYSTEMD_INVOCATION_ID", self.original_invocation) != self.original_invocation
                for row in trace
            ):
                raise RuntimeError("the orderer's continuous process absence is unproven")
            if time.monotonic() > t0 + 630:
                raise TimeoutError("outage block collection exceeded T+10m30s")
        finally:
            stop_watch.set()
            start_ns = time.monotonic_ns()
            try:
                try:
                    self.log("start_requested", role=leader, requested_monotonic_ns=start_ns)
                finally:
                    self.unit(leader, "start", "--no-block")
                self.log("start_accepted", role=leader)
            finally:
                if watcher:
                    watcher.join(15)
        if errors or time.monotonic() > t0 + 720:
            raise RuntimeError("outage interval exceeded its cap or process absence was unproven")
        last = outage[-1]["block"]
        deadline = start_ns / 1e9 + 300
        while True:
            try:
                self.command("blocks", min(8, deadline - time.monotonic()), roles=leader, numbers=last)
                break
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                self.log("catch_up_probe_error", role=leader, error=str(exc))
                if time.monotonic() >= deadline:
                    raise TimeoutError("returning orderer failed to serve the outage checkpoint in five minutes") from exc
                time.sleep(min(1, max(0, deadline - time.monotonic())))
        if time.monotonic() > deadline:
            raise TimeoutError("returning orderer served the outage checkpoint after five minutes")
        self.log("catch_up", role=leader, block=last, elapsed_ns=time.monotonic_ns() - start_ns)
        self.command("blocks", 60, roles=self.roles, numbers=",".join(map(str, sorted({r["block"] for r in outage}))))

    def run(self):
        self.batch("baseline", 30)
        self.original_invocation = self.state(self.args.expected_leader).get("InvocationID")
        if not self.original_invocation:
            raise RuntimeError("missing original service invocation ID")
        self.outage()
        final = self.batch("post-rejoin", 10)
        self.command("blocks", 60, roles=self.roles, numbers=final[-1]["block"])

    def report(self):
        client_rows = read_journal(self.client_journal)
        ops_rows = read_journal(self.events)
        report = {}
        for phase, count in [("baseline", 30), ("outage", 10), ("post-rejoin", 10)]:
            starts = {r["logical_id"] for r in ops_rows if r["event"] == "settlement_start" and r["phase"] == phase}
            entries = [r for r in client_rows if r.get("logical_id") in starts]
            finals = {r["logical_id"]: r for r in entries if r["event"] == "settlement"}
            passed = [r for r in finals.values() if r["status"] == "PASS"]
            samples = sorted(r["submit_to_valid_ms"] for r in passed)
            attempt_count = sum(r["event"] == "endorse_attempt" for r in entries)
            attempted = {r["logical_id"] for r in entries if r["event"] == "endorse_attempt"}
            errors = [r for r in entries if r["event"] in {"submit_error", "endorse_error"}]
            terminal = [r for r in ops_rows if r["event"] == "settlement_or_block_error" and r["phase"] == phase]
            report[phase] = {
                "expected": count, "started": len(starts), "valid_and_verified": len(passed),
                "failed_or_incomplete": len(starts) - len(passed), "samples": len(samples),
                "errors": len(errors) + len(terminal), "endorsement_retries": attempt_count - len(attempted),
                "commit_observation_retries": sum(r["event"] == "commit_observation_retry"
                                                  and r["tx_id"] in {e.get("tx_id") for e in entries}
                                                  for r in client_rows),
                "attempt_timeouts": sum(r.get("code") == "DeadlineExceeded" for r in errors),
                "terminal_timeouts": sum(r.get("timeout", False) for r in finals.values()) +
                                     sum(r.get("timeout", False) and
                                         (r["logical_id"] not in finals or finals[r["logical_id"]]["status"] == "PASS")
                                         for r in terminal),
                "p50_ms": percentile(samples, 0.50), "p95_ms": percentile(samples, 0.95),
                "max_ms": samples[-1] if samples else None,
            }
        for row in ops_rows:
            if row["event"] in {"leader_loss_to_valid", "catch_up"}:
                report[row["event"] + "_ms"] = row["elapsed_ns"] / 1e6
        (self.args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def read_journal(path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            # The raw journal stays available if the child was interrupted during a write.
            continue
    return rows


def percentile(samples, proportion):
    return samples[math.ceil(len(samples) * proportion) - 1] if samples else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--operations", required=True, type=Path)
    parser.add_argument("--expected-leader", required=True, help="channel leader verified in strict metrics")
    parser.add_argument("--output", required=True, type=Path, help="new private evidence directory")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", args.run_id):
        parser.error("use a Linux controller and a lowercase run ID of up to 40 characters")
    args.client = args.client.resolve(strict=True)
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    run = Rehearsal(args, json.loads(args.inventory.read_text()), json.loads(args.operations.read_text()))
    run.log("deadlines_frozen", leader_seconds=60, settlement_seconds=60, outage_new_start_cutoff_seconds=570,
            outage_collection_cutoff_seconds=630, watchdog_seconds=660, outage_cap_seconds=720,
            catch_up_seconds=300)
    try:
        run.run()
    except (OSError, RuntimeError, TimeoutError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        run.log("rehearsal_failed", error=str(exc))
        print(f"Rehearsal failed: {exc}", file=sys.stderr)
        return 1
    finally:
        run.report()
    run.log("rehearsal_completed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
