# SPDX-License-Identifier: Apache-2.0

"""Run the required native cases and retain evidence for every attempt."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def record_executable(path, provenance):
    with path.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    line = f"sha256 {path.name} {digest}\n"
    print(line, end="", flush=True)
    provenance.write(line)


def check_events(path, required):
    seen = set()
    terminal = {}
    duplicates = set()
    package_result = None
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            event = json.loads(line)
            action, name = event["Action"], event.get("Test")
            if name is None:
                if action in {"pass", "fail", "skip"}:
                    package_result = action
                continue
            if action == "run":
                seen.add(name)
            elif action in {"pass", "fail", "skip"}:
                if name in terminal:
                    duplicates.add(name)
                terminal[name] = action
    passing = set()
    errors = []
    if package_result != "pass":
        errors.append(f"package result {package_result or 'missing'}")
    for name in sorted(required):
        if name not in seen:
            errors.append(f"{name} never ran")
        elif name in duplicates:
            errors.append(f"{name} produced multiple terminal events")
        elif terminal.get(name) != "pass":
            errors.append(f"{name} result {terminal.get(name, 'missing')}")
        else:
            passing.add(name)
    for name, action in sorted(terminal.items()):
        if action == "fail" and name not in required:
            errors.append(f"{name} failed")
    return passing, errors


def run_events(package, binary, selector, timeout, output, env):
    command = [
        "go", "tool", "test2json", "-t", "-p", package, str(binary),
        "-test.v=test2json", "-test.count=1", f"-test.timeout={timeout}",
        f"-test.run={selector}",
    ]
    with output.open("w", encoding="utf-8") as events:
        result = subprocess.run(command, cwd=package.removeprefix("./"), env=env, stdout=events, check=False)
    return result.returncode


def run(evidence_dir):
    evidence_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = evidence_dir.parent / "pq43-bin"
    bin_dir.mkdir(exist_ok=True)
    inventory_file = Path(__file__).with_name("pq43-transport-inventory.json")
    inventory_text = inventory_file.read_text(encoding="utf-8")
    inventory = json.loads(inventory_text)
    (evidence_dir / "required-inventory.json").write_text(inventory_text, encoding="utf-8")
    env = os.environ.copy()
    failed = False
    with (evidence_dir / "provenance.log").open("a", encoding="utf-8", buffering=1) as provenance:
        for name, variable in (
            ("peer", "PQ40E_MANAGED_PEER"),
            ("orderer", "PQ40E_MANAGED_ORDERER"),
            ("discover", "PQ40B2_MANAGED_DISCOVER"),
        ):
            binary = bin_dir / name
            subprocess.run(["go", "build", "-mod=vendor", "-trimpath", "-o", str(binary), f"./cmd/{name}"], check=True)
            record_executable(binary, provenance)
            env[variable] = str(binary)

        for suite in inventory:
            package, label, cases = suite["package"], suite["suite"], suite["cases"]
            required = {case["test"] for case in cases}
            if not required:
                raise ValueError(f"{label} has no required test cases")
            roots = {case.split("/", 1)[0] for case in required}
            selector = "^(" + "|".join(re.escape(name) for name in sorted(roots)) + ")$"
            binary = bin_dir / f"{label}.test"
            subprocess.run(
                ["go", "test", "-mod=vendor", "-race", "-trimpath", "-c", "-o", str(binary), package], check=True,
            )
            record_executable(binary, provenance)
            line = f"selector {label} {package} {selector}\n"
            provenance.write(line)
            if label == "managed":
                probe = evidence_dir / "zero-match.jsonl"
                rc = run_events(package, binary, "^PQ43IntentionalZeroMatch$", "15s", probe, env)
                # A broken executable is not a valid zero-match probe.
                expected = {"PQ43IntentionalZeroMatch"}
                passing, errors = check_events(probe, expected)
                if rc != 0 or passing or errors != ["PQ43IntentionalZeroMatch never ran"]:
                    raise RuntimeError("zero-match probe did not prove missing coverage fails")

            events = evidence_dir / f"{label}.jsonl"
            rc = run_events(package, binary, selector, suite["timeout"], events, env)
            passing, errors = check_events(events, required)
            if rc != 0:
                errors.insert(0, f"test process exited {rc}")
            report = evidence_dir / f"{label}-results.log"
            failed |= bool(errors)
            results = []
            for case in cases:
                status = "PASS" if case["test"] in passing else "FAIL"
                results.append(f"{status} {case['test']} [{case['layout']}] {case['lifecycle']}: {case['path']}")
            summary = "\n".join(errors + results) + "\n"
            report.write_text(summary, encoding="utf-8")
            print(f"{label}\n{summary}", flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(run(Path(sys.argv[1]).resolve()))
