#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Assemble unsigned PQ4.5 evidence from explicit GitHub run attempts."""

import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import zipfile


spec = importlib.util.spec_from_file_location("release_guard", Path(__file__).with_name("pq45-release-guard.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
CHECKOUT = re.compile(r"PQ45_CHECKOUT (\d+) (\d+) (\d+) ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{40})")


def attempt_locator(value):
    run, separator, attempt = value.partition(":")
    if not (separator and run.isdecimal() and attempt.isdecimal() and int(run) > 0 and int(attempt) > 0):
        raise argparse.ArgumentTypeError("expected positive RUN:ATTEMPT")
    return int(run), int(attempt)


def find_job(api, selected, expected, workflow, head, merge, equal):
    for run, attempt in selected:
        info = api.get(f"actions/runs/{run}/attempts/{attempt}")
        if info["head_sha"] != head or info["workflow_id"] != workflow["id"]:
            continue
        jobs = api.get(f"actions/runs/{run}/attempts/{attempt}/jobs?per_page=100")
        guard.require(jobs["total_count"] == len(jobs["jobs"]), "incomplete workflow jobs")
        for job in jobs["jobs"]:
            if job["name"] != expected["name"] or job["conclusion"] != "success":
                continue
            steps = {step["name"]: step["conclusion"] for step in job["steps"]}
            if not all(steps.get(name) == "success" for name in expected["steps"]):
                continue
            job_id = job["id"]
            log = api.get(f"actions/jobs/{job_id}/logs", raw=True).decode("utf-8", errors="replace")
            receipts = [match for match in CHECKOUT.findall(log)
                        if match[:3] == (str(run), str(attempt), str(job_id))]
            if not receipts:
                continue
            _, _, _, checkout, _, workflow_revision = receipts[-1]
            if checkout == head or (checkout == merge and equal and expected["class"] != "candidate-bytes"):
                return {"name": job["name"], "class": expected["class"], "run": run, "attempt": attempt,
                        "id": job_id, "checkout": checkout, "workflow_revision": workflow_revision,
                        "artifact": None}, log
    raise guard.Rejected(f"no eligible evidence in the selected attempts for {expected['name']}")


def download(api, output, job, log, stem):
    run, attempt, job_id = (str(job[field]) for field in ("run", "attempt", "id"))
    receipts = [(int(artifact), digest) for r, a, j, artifact, digest in guard.RECEIPT.findall(log)
                if (r, a, j) == (run, attempt, job_id)]
    guard.require(len(receipts) == 1, f"missing or ambiguous upload receipt for {job['name']}")
    artifact_id, digest = receipts[0]
    path = output / f"{artifact_id}.zip"
    if not path.exists():
        partial = path.with_suffix(".part")
        with partial.open("wb") as stream:
            subprocess.run(["gh", "api", "--method", "GET", f"{api.prefix}/actions/artifacts/{artifact_id}/zip"],
                           stdout=stream, check=True)
        partial.rename(path)
    return {"id": artifact_id, "sha256": digest, "name": f"{stem}-{run}-{attempt}"}, path


def matrix(output, manifest, repository):
    lines = [
        "# PQ4.5 acceptance matrix", "",
        f"Reviewed head {manifest['commit']} and tree {manifest['tree']}.",
        f"PR merge revision {manifest['merge']['commit']} and tree {manifest['merge']['tree']}.",
        "", "| Case or job | Evidence class | Run attempt | Job | Artifact |",
        "| --- | --- | --- | --- | --- |",
    ]
    base = f"https://github.com/{repository}/actions/runs"
    cases = {}
    for case in manifest["cases"]:
        cases.setdefault(case["job"], []).append(case["case"])
    for job in manifest["jobs"]:
        run, attempt, job_id = (job[field] for field in ("run", "attempt", "id"))
        artifact = job["artifact"]
        link = f"[{artifact}]({base}/{run}/artifacts/{artifact})" if artifact else "Job result"
        for label in cases.get(job_id, [job["name"]]):
            lines.append(f"| {label} | {job['class']} | [{run}/{attempt}]({base}/{run}/attempts/{attempt}) "
                         f"| [{job_id}]({base}/{run}/job/{job_id}) | {link} |")
    lines.extend(["", "## Attempts and dispositions", ""])
    for item in manifest["attempt_history"]:
        run, attempt = item["run"], item["attempt"]
        lines.append(f"- [Run {run}, attempt {attempt}]({base}/{run}/attempts/{attempt}) — {item['disposition']}")
    (output / "acceptance-matrix.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--merge", required=True)
    parser.add_argument("--credit", action="append", type=attempt_locator, required=True)
    parser.add_argument("--retain", action="append", default=[], type=attempt_locator)
    args = parser.parse_args()
    policy = guard.read_json(args.inventory.read_bytes())
    api = guard.GitHub(policy["repository"])
    head, merge = args.commit, args.merge
    tree, merge_tree = api.tree(head), api.tree(merge)
    args.output.mkdir(parents=True, exist_ok=True)
    artifact_dir = args.output / "artifacts"
    artifact_dir.mkdir(exist_ok=True)
    manifest = {"version": 1, "commit": head, "tree": tree, "merge": {"commit": merge, "tree": merge_tree},
                "jobs": [], "artifacts": [], "cases": [], "attempt_history": []}
    for key, expected in policy["jobs"].items():
        workflow = policy["workflows"][expected["workflow"]]
        job, log = find_job(api, args.credit, expected, workflow, head, merge, tree == merge_tree)
        manifest["jobs"].append({"key": key, **job})
        if "artifact" not in expected:
            continue
        artifact, path = download(api, artifact_dir, job, log, expected["artifact"])
        manifest["jobs"][-1]["artifact"] = artifact["id"]
        manifest["artifacts"].append(artifact)
        with zipfile.ZipFile(path) as archive:
            manifest["cases"].extend(guard.read_json(guard.read_member(archive, "verdicts.json")))
            if expected["class"] == "candidate-bytes":
                build = guard.read_json(guard.read_member(archive, "build.json"))
                manifest.update({"environment": build["environment"], "files": build["files"]})
    manifest["installed"] = guard.index(manifest["cases"], "case")["package-install"]["details"]
    selected = {(job["run"], job["attempt"]) for job in manifest["jobs"]}
    for run, attempt in dict.fromkeys(args.credit + args.retain):
        record = api.get(f"actions/runs/{run}/attempts/{attempt}")
        used = (run, attempt) in selected
        result = record["conclusion"] or record["status"]
        manifest["attempt_history"].append({"run": run, "attempt": attempt, "conclusion": result,
            "disposition": f"{result}. " + ("Selected successful jobs credited above." if used else "Retained for investigation.")})
    guard.verify(api, artifact_dir, manifest, policy, head, tree)
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    matrix(args.output, manifest, policy["repository"])
    print("Unsigned evidence assembled. The maintainer signature and independently pinned verification are pending.")


if __name__ == "__main__":
    main()
