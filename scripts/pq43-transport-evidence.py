# SPDX-License-Identifier: Apache-2.0

"""Run the required native cases and retain evidence for every attempt."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

from pq_transport_evidence import check_events, record_executable, run_events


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
