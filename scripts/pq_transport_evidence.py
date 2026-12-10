# SPDX-License-Identifier: Apache-2.0

"""Shared Go test provenance and event validation for transport evidence."""

import hashlib
import json
import subprocess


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
