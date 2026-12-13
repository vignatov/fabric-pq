#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect public PQ4.5 evidence from known test events."""

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile


FILES = (
    "bin/peer", "bin/orderer", "bin/pq-launcher", "bin/osnadmin", "bin/pq-rollout-supervisor",
    "bin/ccaas", "builder/bin/detect", "builder/bin/build", "builder/bin/release", "ccaas.tar.gz",
)
LIFECYCLE = (
    "fresh-genesis", "package-install", "b3-initial-ccaas", "pq45-peer-reload",
    "b3-rotated-ccaas", "b3-recovered-ccaas", "f02-member-0", "f02-member-1", "f02-member-2",
    "pq45-outage-0", "pq45-outage-1", "pq45-outage-2", "pq45-after-rollout", "f02-rejoin",
)
CONTROLS = {
    "mixed-peer-listeners": "TestPQ40B2ManagedTwoOrganizationTransaction/mixed-peer-listeners",
    "mixed-orderer-listeners": "TestPQ40B2ManagedTwoOrganizationTransaction/mixed-orderer-listeners",
    "baseline-peer-classical": "TestPQ40B2BaselineListenerRejectsCapabilityChannels/peer-classical-tls",
    "baseline-orderer-classical": "TestPQ40B2BaselineListenerRejectsCapabilityChannels/orderer",
}
OLDER = "45fd1e34520b8be6cd2a23897649209eb566ae1b"
UPSTREAM = "86c1172bec37e6590c6b1ae6f847833df48d65fc"
RECORD = re.compile(r"^\s*[^ \n]+\.go:\d+: PQ45_CASE ([a-z0-9-]+) (\{.*\})\s*$")
PUBLIC_VALUE = re.compile(r"[A-Za-z0-9:._-]{1,160}")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def tar_bytes(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for name, payload in entries.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
    return buffer.getvalue()


def candidate_hashes(root):
    return {name: digest(root / name) for name in FILES}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def build(root):
    code = tar_bytes({"connection.json": b'{"tls_required":true,"client_auth_required":false,"dial_timeout":"3s"}'})
    package = tar_bytes({"metadata.json": b'{"type":"ccaas","label":"b3-assets","path":""}', "code.tar.gz": code})
    (root / "ccaas.tar.gz").write_bytes(package)
    dependency_paths = ("go.mod", "go.sum", "vendor/modules.txt", "ccaas_builder/go.mod", "ccaas_builder/go.sum")
    environment = {
        "go": json.loads(command("go", "env", "-json", "GOVERSION", "GOOS", "GOARCH", "GOFIPS140",
                                 "GOTOOLCHAIN", "CGO_ENABLED", "GOFLAGS")),
        "os_release": platform.freedesktop_os_release()["PRETTY_NAME"],
        "kernel": platform.release(), "runner_image": os.environ.get("ImageVersion", ""),
        "flags": {"fabric": ["-mod=vendor", "-trimpath"], "builder": ["-mod=readonly", "-trimpath"]},
        "dependencies": {name: digest(Path(name)) for name in dependency_paths},
    }
    write_json(root / "build.json", {
        "commit": command("git", "rev-parse", "HEAD"), "tree": command("git", "rev-parse", "HEAD^{tree}"),
        "files": candidate_hashes(root), "environment": environment,
    })


def stage(record, root):
    candidate = json.loads(record.read_bytes())
    hashes = candidate_hashes(root)
    require(hashes == candidate["files"], "staged candidate bytes differ from build")
    print(json.dumps({"commit": candidate["commit"], "tree": candidate["tree"], "files": hashes}, sort_keys=True))


def locator():
    return {
        "commit": command("git", "rev-parse", "HEAD"), "tree": command("git", "rev-parse", "HEAD^{tree}"),
        "run": int(os.environ["GITHUB_RUN_ID"]), "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "job": int(os.environ["PQ45_JOB_ID"]),
    }


def verdicts(output, required, observed, successful):
    job = locator()
    write_json(output / "verdicts.json", [
        {**job, "case": case, "status": "pass" if case in observed else "missing",
         "details": observed.get(case, {})}
        for case in required
    ])
    require(successful and set(required) == observed.keys(), "required acceptance cases did not all pass")


def go_events(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def public_values(value):
    if type(value) in (int, bool):
        return True
    if isinstance(value, str):
        return PUBLIC_VALUE.fullmatch(value) is not None
    if isinstance(value, list):
        return all(map(public_values, value))
    return isinstance(value, dict) and all(PUBLIC_VALUE.fullmatch(key) and public_values(val)
                                           for key, val in value.items())


def lifecycle(output, scratch, status):
    events = go_events(scratch / "lifecycle.jsonl")
    controls = go_events(scratch / "controls.jsonl")
    seen = {}
    case_root = "TestPQ45CandidateLifecycle"
    case_status = [event["Action"] for event in events if event.get("Test") == case_root
                   and event["Action"] in ("pass", "fail", "skip")]
    milestone_records = {}
    locations = set()
    for event in events:
        output_line = event.get("Output", "")
        match = RECORD.fullmatch(output_line)
        if match and match[1] in LIFECYCLE:
            name, raw = match.groups()
            value = json.loads(raw)
            require(name not in milestone_records and public_values(value), f"invalid public record {name}")
            milestone_records[name] = value
        if "Error Trace:" in output_line:
            locations.update(re.findall(r"[A-Za-z0-9_]+_test\.go:\d+", output_line))
    if case_status == ["pass"]:
        seen.update(milestone_records)
    for name, test in CONTROLS.items():
        results = [item["Action"] for item in controls if item.get("Test") == test
                   and item["Action"] in ("pass", "fail", "skip")]
        if results == ["pass"]:
            seen[name] = {"test": test.replace("/", ":")}
    # No raw diagnostics are retained. These test names and states identify failed attempts.
    write_json(output / "attempt.json", {
        **locator(), "exit": status, "observations": milestone_records,
        "assertion_locations": sorted(locations),
        "outcomes": [{"test": e["Test"], "status": e["Action"]} for e in events + controls
                     if "Test" in e and e["Action"] in ("pass", "fail", "skip")],
    })
    verdicts(output, (*LIFECYCLE, *CONTROLS), seen, status == 0 and
             not any(e["Action"] == "skip" for e in events + controls))


def compatibility(output, report):
    specs = json.loads(report.read_bytes())[0]["SpecReports"]
    details = {}
    for product, revision, env in (("older", OLDER, "PACTWAY_OLDER"), ("upstream", UPSTREAM, "PACTWAY_UPSTREAM")):
        for role in ("peer", "orderer"):
            name = f"{product}-{role}"
            matches = [spec for spec in specs if spec["LeafNodeText"] == f"refuses {name}"]
            require(len(matches) == 1 and matches[0]["State"] == "passed", f"case {name} did not pass")
            actual = Path(os.environ[f"{env}_{role.upper()}"])
            details[name] = {"revision": revision, "sha256": digest(actual), "capability": "PactwayPQTransportV1"}
    write_json(output / "pq45-compatibility.json", details)


def pq3(output):
    details = json.loads((output / "pq45-compatibility.json").read_bytes())
    for label, profile in (("temporary", "rfc5612-test-only-v1"), ("permanent", "pactway-hybrid-certificate-v1")):
        paths = list((output / f"{label}-profile").glob("acceptance-*/report.md"))
        require(len(paths) == 1 and paths[0].stat().st_size > 0, f"missing report for {profile}")
        details[f"pq3-{label}"] = {"profile": profile, "report": paths[0].relative_to(output).as_posix(),
                                   "sha256": digest(paths[0])}
    verdicts(output, tuple(details), details, True)


if __name__ == "__main__":
    mode, *arguments = sys.argv[1:]
    if mode == "build":
        build(Path(arguments[0]))
    elif mode == "stage":
        stage(Path(arguments[0]), Path(arguments[1]))
    elif mode == "lifecycle":
        lifecycle(Path(arguments[0]), Path(arguments[1]), int(arguments[2]))
    elif mode == "compatibility":
        compatibility(Path(arguments[0]), Path(arguments[1]))
    elif mode == "pq3":
        pq3(Path(arguments[0]))
    else:
        raise SystemExit("unknown collection mode")
