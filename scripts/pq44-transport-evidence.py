# SPDX-License-Identifier: Apache-2.0

"""Validate PQ4.4 transport tests and retain allowlisted public diagnostics."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from pq_transport_evidence import check_events, record_executable, run_events


INVENTORY = Path(__file__).with_name("pq44-transport-inventory.json")
PUBLIC_OUTPUT = re.compile(
    r"^\s*(?:\w+\.go:\d+: )?(?:"
    r"PQ44 |B[34]-[PNR]\d+ |F02-(?:P02|N03|N04|R01) |F02 VM committed |"
    r"F02 revoked admin client_leaf=|F02 replacement admin endpoint=|.*Verified admin HTTPS (?:client|server) |"
    r".*Refused admin HTTPS client |.*Shim completed transaction tls |"
    r".*CCAAS (?:Connect|Disconnect) package=|.*TLS handshake error from |"
    r".*peer committed VALID |Error Trace:\s+\S+_test\.go:\d+)"
)


def retain_events(raw, public):
    with raw.open(encoding="utf-8") as source, public.open("w", encoding="utf-8") as dest:
        for line in source:
            event = json.loads(line)
            if event["Action"] == "output":
                if not PUBLIC_OUTPUT.match(event.get("Output", "")):
                    continue
            dest.write(line)


def report(suite, raw, rc, evidence):
    label, cases = suite["suite"], suite["cases"]
    required = {case["test"] for case in cases}
    if not required or len(required) != len(cases):
        raise ValueError(f"{label} has an empty or duplicate inventory")
    passing, errors = check_events(raw, required)
    if rc:
        errors.insert(0, f"test process exited {rc}")
    rows = [
        f"{'PASS' if case['test'] in passing else 'FAIL'} {case['test']}: {case['path']}"
        for case in cases
    ]
    summary = "\n".join(errors + rows) + "\n"
    (evidence / f"{label}-results.log").write_text(summary, encoding="utf-8")
    retain_events(raw, evidence / f"{label}.jsonl")
    print(summary, end="", flush=True)
    return bool(errors)


def build(env, binaries, provenance):
    for name, package, variable in (
        ("peer", "./cmd/peer", "PQ40E_MANAGED_PEER"),
        ("orderer", "./cmd/orderer", "PQ40E_MANAGED_ORDERER"),
        ("osnadmin", "./cmd/osnadmin", "PQ40B3_OSNADMIN"),
        ("ccaas", "./integration/pq3", "PQ40B3_CHAINCODE"),
    ):
        binary = binaries / name
        subprocess.run(["go", "build", "-mod=vendor", "-trimpath", "-o", binary, package], check=True)
        record_executable(binary, provenance)
        env[variable] = str(binary)
    builder = binaries / "builder"
    (builder / "bin").mkdir(parents=True)
    for phase in ("detect", "build", "release"):
        binary = builder / "bin" / phase
        subprocess.run(
            ["go", "build", "-trimpath", "-o", binary, f"./cmd/{phase}"],
            cwd="ccaas_builder", check=True,
        )
        record_executable(binary, provenance)
    env["PQ40B3_BUILDER"] = str(builder)
    env["PQ40B3_REQUIRED"] = "1"


def run(evidence, suites):
    env = os.environ.copy()
    failed = False
    with tempfile.TemporaryDirectory(prefix="pq44-transport-") as scratch, (
        evidence / "provenance.log"
    ).open("a", encoding="utf-8", buffering=1) as provenance:
        binaries = Path(scratch)
        build(env, binaries, provenance)
        for suite in suites:
            label, package = suite["suite"], suite["package"]
            names = {case["test"].split("/", 1)[0] for case in suite["cases"]}
            selector = "^(" + "|".join(re.escape(name) for name in sorted(names)) + ")$"
            binary = binaries / f"{label}.test"
            subprocess.run(
                ["go", "test", "-mod=vendor", "-race", "-trimpath", "-c", "-o", binary, package], check=True,
            )
            record_executable(binary, provenance)
            provenance.write(f"selector {label} {package} {selector}\n")
            if label == "managed":
                probe = binaries / "zero-match.jsonl"
                expected = {"PQ44IntentionalZeroMatch"}
                rc = run_events(package, binary, "^PQ44IntentionalZeroMatch$", "15s", probe, env)
                passing, errors = check_events(probe, expected)
                if rc or passing or errors != ["PQ44IntentionalZeroMatch never ran"]:
                    raise RuntimeError("zero-match probe did not prove missing coverage fails")
                retain_events(probe, evidence / "zero-match.jsonl")
                (evidence / "zero-match-results.log").write_text(errors[0] + "\n", encoding="utf-8")
            raw = binaries / f"{label}.jsonl"
            rc = run_events(package, binary, selector, suite["timeout"], raw, env)
            failed |= report(suite, raw, rc, evidence)
    return int(failed)


def main():
    mode, directory, *args = sys.argv[1:]
    evidence = Path(directory).resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    inventory_text = INVENTORY.read_text(encoding="utf-8")
    inventory = json.loads(inventory_text)
    (evidence / "required-inventory.json").write_text(inventory_text, encoding="utf-8")
    if mode == "vm":
        raw, rc = args
        suite, = (entry for entry in inventory if entry["suite"] == "f02-vm")
        return int(report(suite, Path(raw), int(rc), evidence))
    if mode != "native" or args:
        raise ValueError("expected native or vm evidence mode")
    return run(evidence, [entry for entry in inventory if entry["suite"] != "f02-vm"])


if __name__ == "__main__":
    sys.exit(main())
