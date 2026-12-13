#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PQ4.5 read-only verifier. Run from the independently pinned verifier distribution."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib


HEX = re.compile(r"[0-9a-f]{64}")
REV = re.compile(r"[0-9a-f]{40}")
RECEIPT = re.compile(r"PQ45_UPLOAD (\d+) (\d+) (\d+) (\d+) ([0-9a-f]{64})")
CANDIDATE_FILES = (
    "bin/peer", "bin/orderer", "bin/pq-launcher", "bin/osnadmin",
    "bin/pq-rollout-supervisor", "bin/ccaas", "builder/bin/detect",
    "builder/bin/build", "builder/bin/release", "ccaas.tar.gz",
)
MAX_JSON = 8 * 1024 * 1024


class Rejected(ValueError):
    """An evidence policy or integrity check failed."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON field {key}")
        result[key] = value
    return result


def read_json(raw):
    require(len(raw) <= MAX_JSON, "oversized JSON")
    return json.loads(raw, object_pairs_hook=unique_object)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def hash_stream(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def index(rows, field):
    indexed = {row[field]: row for row in rows}
    require(len(indexed) == len(rows), f"duplicate {field}")
    return indexed


def authenticate(raw, signature, public_key, fingerprint):
    # Hash canonical SubjectPublicKeyInfo DER, using the same input for verification.
    der = subprocess.check_output(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], input=public_key
    )
    require(der.startswith(bytes.fromhex("302a300506032b6570032100")) and len(der) == 44,
            "expected Ed25519 public key")
    require(HEX.fullmatch(fingerprint) and sha256(der) == fingerprint, "untrusted signer")
    require(len(signature) == 64, "invalid Ed25519 signature size")
    with tempfile.TemporaryDirectory() as work:
        inputs = {"public.der": der, "signature": signature, "manifest": raw}
        for name, content in inputs.items():
            (Path(work) / name).write_bytes(content)
        checked = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", "public.der", "-rawin", "-in", "manifest", "-sigfile", "signature"],
            cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
    require(checked.returncode == 0, "invalid manifest signature")


def tar_members(raw, expected):
    require(raw[:4] == bytes.fromhex("1f8b0800"), "unexpected CCAAS gzip header")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    expanded = decoder.decompress(raw, 128 * 1024)
    require(decoder.eof and not decoder.unused_data, "trailing or oversized CCAAS gzip content")
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        result = {}
        for member in archive:
            require(member.name in expected and member.name not in result
                    and member.isfile() and member.size <= 65536,
                    "unexpected CCAAS archive entry")
            result[member.name] = archive.extractfile(member).read()
        require(result.keys() == set(expected), "incomplete CCAAS archive")
    # Match the producer's complete USTAR stream, including headers and padding.
    canonical = io.BytesIO()
    with tarfile.open(fileobj=canonical, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, contents in result.items():
            member = tarfile.TarInfo(name)
            member.size = len(contents)
            archive.addfile(member, io.BytesIO(contents))
    require(expanded == canonical.getvalue(), "unexpected CCAAS tar metadata or trailing content")
    return result


def inspect_package(raw):
    outer = tar_members(raw, ("metadata.json", "code.tar.gz"))
    inner = tar_members(outer["code.tar.gz"], ("connection.json",))
    require(read_json(outer["metadata.json"]) == {"label": "b3-assets", "path": "", "type": "ccaas"},
            "unexpected CCAAS package metadata")
    require(read_json(inner["connection.json"]) ==
            {"tls_required": True, "client_auth_required": False, "dial_timeout": "3s"},
            "unexpected CCAAS connection metadata")
    # The complete allowlist above also excludes encoded or inline private material.
    return f"b3-assets:{sha256(raw)}"


class GitHub:
    def __init__(self, repo):
        require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo), "invalid repository")
        self.prefix = f"repos/{repo}"
        self.cache = {}

    def get(self, endpoint, raw=False):
        key = (endpoint, raw)
        if key not in self.cache:
            response = subprocess.check_output(
                ["gh", "api", "--method", "GET", f"{self.prefix}/{endpoint}" if endpoint else self.prefix]
            )
            self.cache[key] = response if raw else read_json(response)
        return self.cache[key]

    def tree(self, commit):
        require(REV.fullmatch(commit), "invalid Git revision")
        return self.get(f"git/commits/{commit}")["tree"]["sha"]

    def workflow_digest(self, revision, path):
        require(REV.fullmatch(revision), "invalid workflow revision")
        require(re.fullmatch(r"\.github/workflows/[a-z0-9_.-]+", path), "invalid workflow path")
        blob = self.get(f"contents/{path}?ref={revision}")
        require(blob["encoding"] == "base64", "unavailable workflow bytes")
        return sha256(base64.b64decode(blob["content"]))


def verify_job(api, repository_id, workflow, job, accepted):
    run, attempt, job_id = (job[field] for field in ("run", "attempt", "id"))
    require(all(type(value) is int and value > 0 for value in (run, attempt, job_id)),
            "invalid job locator")
    info = api.get(f"actions/runs/{run}/attempts/{attempt}")
    require(info["id"] == run and info["run_attempt"] == attempt
            and info["repository"]["id"] == repository_id
            and info["workflow_id"] == workflow["id"] and info["path"] == workflow["path"]
            and info["event"] in ("push", "pull_request") and info["head_sha"] == accepted["head"],
            f"unapproved workflow run for {job['name']}")
    jobs = api.get(f"actions/runs/{run}/attempts/{attempt}/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]), "incomplete Actions job list")
    actual = index(jobs["jobs"], "id").get(job_id)
    require(actual and actual["name"] == job["name"] and actual["conclusion"] == "success",
            f"missing or unsuccessful job {job['name']}")
    for name in accepted["steps"]:
        conclusions = [step["conclusion"] for step in actual["steps"] if step["name"] == name]
        require(conclusions == ["success"], f"missing or unsuccessful step {name}")
    execution = job["checkout"]
    require(execution == accepted["head"] or
            (execution == accepted["merge"] and accepted["same_tree"] and info["event"] == "pull_request"),
            f"unattributable checkout in {job['name']}")
    definition = job["workflow_revision"]
    expected_definition = accepted["merge"] if info["event"] == "pull_request" else accepted["head"]
    require(definition == expected_definition, "unexpected workflow revision")
    require(api.workflow_digest(definition, workflow["path"]) == workflow["sha256"],
            f"unapproved workflow definition for {job['name']}")
    log = api.get(f"actions/jobs/{job_id}/logs", raw=True).decode("utf-8", errors="replace")
    locator = f"{run} {attempt} {job_id}"
    require(f"PQ45_CHECKOUT {locator} {execution} {api.tree(execution)} {definition}" in log,
            f"missing checkout receipt in {job['name']}")
    return log


def verify_artifact(api, root, artifact, job, log, repository_id, head):
    artifact_id = artifact["id"]
    require(type(artifact_id) is int and artifact_id > 0, "invalid artifact locator")
    digest = artifact["sha256"]
    require(HEX.fullmatch(digest), "invalid artifact digest")
    candidate_receipt = (str(job["run"]), str(job["attempt"]), str(job["id"]), str(artifact_id), digest)
    require(RECEIPT.findall(log).count(candidate_receipt) == 1, "missing or duplicate attempt upload receipt")
    remote = api.get(f"actions/artifacts/{artifact_id}")
    run = remote["workflow_run"]
    require(remote["id"] == artifact_id and remote["name"] == artifact["name"] and
            remote["digest"] == "sha256:" + digest and run["id"] == job["run"] and
            run["repository_id"] == repository_id and run["head_sha"] == head, "artifact metadata mismatch")
    path = root / f"{artifact_id}.zip"
    with path.open("rb") as stream:
        require(hash_stream(stream) == digest, "modified artifact archive")
    return path


def read_member(archive, filename, maximum=MAX_JSON):
    require(archive.namelist().count(filename) == 1, f"missing or duplicate {filename}")
    require(archive.getinfo(filename).file_size <= maximum, f"oversized {filename}")
    return archive.read(filename)


def verify_candidate(archive_path, manifest):
    with zipfile.ZipFile(archive_path) as archive:
        for member in ("build.json", "staging.json"):
            observed = read_json(read_member(archive, member))
            expected = {key: manifest[key] for key in ("commit", "tree", "files")}
            if member == "build.json":
                expected["environment"] = manifest["environment"]
            require(observed == expected, f"candidate {member} does not match manifest")
        require(set(manifest["files"]) == set(CANDIDATE_FILES), "incomplete candidate file set")
        for name, digest in manifest["files"].items():
            require(HEX.fullmatch(digest) and archive.namelist().count(name) == 1,
                    f"invalid candidate digest or entry for {name}")
            with archive.open(name) as stream:
                require(hash_stream(stream) == digest, f"modified candidate file {name}")
        package_id = inspect_package(read_member(archive, "ccaas.tar.gz"))
        installed = manifest["installed"]
        require(installed == {"SampleOrg": package_id, "SecondOrg": package_id}, "incorrect installed package IDs")


def verify(api, root, manifest, policy, commit, tree):
    require(manifest["version"] == policy["version"] == 1, "unsupported evidence version")
    require(REV.fullmatch(commit) and REV.fullmatch(tree)
            and manifest["commit"] == commit and manifest["tree"] == tree and api.tree(commit) == tree,
            "wrong candidate commit or tree")
    merge = manifest["merge"]
    merge_tree = api.tree(merge["commit"])
    require(merge_tree == merge["tree"], "wrong merge tree")
    require(commit in [parent["sha"] for parent in api.get(f"git/commits/{merge['commit']}")["parents"]],
            "merge revision does not identify candidate as a parent")
    repository_id = policy["repository_id"]
    require(api.get("")["id"] == repository_id, "wrong GitHub repository")
    requirements = policy["jobs"]
    jobs = index(manifest["jobs"], "key")
    require(jobs.keys() == requirements.keys(), "missing or extra jobs")
    artifacts = index(manifest["artifacts"], "id")
    require({job["artifact"] for job in jobs.values() if job["artifact"] is not None} == artifacts.keys(),
            "unreferenced or missing artifacts")
    require(len(artifacts) == sum(job["artifact"] is not None for job in jobs.values()),
            "artifact reused across jobs")
    observations = {}
    for key, job in jobs.items():
        expected = requirements[key]
        require(job["name"] == expected["name"] and job["class"] == expected["class"],
                f"incorrect job or evidence class for {key}")
        workflow = policy["workflows"][expected["workflow"]]
        log = verify_job(api, repository_id, workflow, job, {
            "head": commit, "merge": merge["commit"], "same_tree": merge_tree == tree, "steps": expected["steps"],
        })
        stem = expected.get("artifact")
        if stem is None:
            require(job["artifact"] is None, "unexpected regression artifact")
            continue
        artifact = artifacts[job["artifact"]]
        require(artifact["name"] == f"{stem}-{job['run']}-{job['attempt']}", "wrong attempt artifact name")
        archive_path = verify_artifact(api, root, artifact, job, log, repository_id, commit)
        if expected["class"] == "candidate-bytes":
            require(job["checkout"] == commit, "candidate lifecycle requires exact head")
            verify_candidate(archive_path, manifest)
        with zipfile.ZipFile(archive_path) as archive:
            records = read_json(read_member(archive, "verdicts.json"))
            if key == "pq3":
                for profile, alias in (("rfc5612-test-only-v1", "temporary"),
                                       ("pactway-hybrid-certificate-v1", "permanent")):
                    report = index(records, "case")["pq3-" + alias]["details"]
                    require(report["profile"] == profile and
                            re.fullmatch(alias + r"-profile/acceptance-[a-zA-Z0-9._-]+/report\.md", report["report"]) and
                            sha256(read_member(archive, report["report"])) == report["sha256"],
                            "invalid PQ3 profile report")
        observed = index(records, "case")
        require(observed.keys() == set(expected["cases"]), f"missing or extra case in {key}")
        for case, record in observed.items():
            require(case not in observations and record["status"] == "pass"
                    and record["commit"] == job["checkout"] and record["tree"] == tree
                    and record["run"] == job["run"] and record["attempt"] == job["attempt"]
                    and record["job"] == job["id"], f"invalid or unsuccessful case {case}")
            observations[case] = record
    if "candidate" in requirements:
        verify_lifecycle(manifest, observations)
    signed_cases = index(manifest["cases"], "case")
    require(signed_cases == observations, "signed verdicts differ from retained evidence")



def verify_lifecycle(manifest, observed):
    def details(case):
        return observed[case]["details"]

    require(details("package-install") == manifest["installed"], "package verdict differs from installed IDs")
    genesis = details("fresh-genesis")
    require(genesis["block"] == 0 and genesis["capability"] == "PactwayPQTransportV1"
            and HEX.fullmatch(genesis["block_hash"]) and genesis["peer_orgs"] == 2 and genesis["orderers"] == 3,
            "invalid fresh genesis observation")
    names = (
        "b3-initial-ccaas", "pq45-peer-reload", "b3-rotated-ccaas", "b3-recovered-ccaas",
        "pq45-outage-0", "pq45-outage-1", "pq45-outage-2", "pq45-after-rollout",
    )
    transactions = [details(name) for name in names]
    ids = set()
    previous = 0
    for tx in transactions:
        hashes = tx["peer_hashes"]
        require(HEX.fullmatch(tx["txid"]) and tx["txid"] not in ids
                and type(tx["block"]) is int and tx["block"] > previous
                and hashes.keys() == {"SampleOrg", "SecondOrg"}
                and HEX.fullmatch(hashes["SampleOrg"]) and hashes["SampleOrg"] == hashes["SecondOrg"],
                "invalid or inconsistent committed transaction evidence")
        previous = tx["block"]
        ids.add(tx["txid"])
    for i in range(3):
        outage = details(f"f02-member-{i}")
        require(outage["block"] == details(f"pq45-outage-{i}")["block"]
                and outage["quorum"] == 2 and outage["remote_tls_refusal"] is True
                and HEX.fullmatch(outage["retired_admin_leaf"]) and HEX.fullmatch(outage["replacement_server_leaf"]),
                "invalid per-member F02 evidence")
    rejoin = details("f02-rejoin")
    require(rejoin["members"] == 3 and rejoin["blocks"] == [tx["block"] for tx in transactions[-4:]]
            and rejoin["hashes"] == [tx["peer_hashes"]["SampleOrg"] for tx in transactions[-4:]],
            "rejoined orderers do not match peer block hashes")
    for label, revision in (
            ("older", "45fd1e34520b8be6cd2a23897649209eb566ae1b"),
            ("upstream", "86c1172bec37e6590c6b1ae6f847833df48d65fc")):
        for role in ("peer", "orderer"):
            refusal = details(f"{label}-{role}")
            require(refusal["revision"] == revision and HEX.fullmatch(refusal["sha256"])
                    and refusal["capability"] == "PactwayPQTransportV1",
                    "wrong pinned refusal executable")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "signature", "public-key", "inventory", "artifacts"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("fingerprint", "inventory-sha256", "commit", "tree"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        policy_raw = args.inventory.read_bytes()
        require(sha256(policy_raw) == args.inventory_sha256, "untrusted inventory")
        raw = args.manifest.read_bytes()
        require(len(raw) <= MAX_JSON, "oversized manifest")
        authenticate(raw, args.signature.read_bytes(), args.public_key.read_bytes(), args.fingerprint)
        manifest, policy = read_json(raw), read_json(policy_raw)
        verify(GitHub(policy["repository"]), args.artifacts, manifest, policy, args.commit, args.tree)
        print(f"PQ4.5 evidence verified commit={args.commit} tree={args.tree} manifest_sha256={sha256(raw)}")
    except (ValueError, KeyError, OSError, TypeError, AttributeError, subprocess.CalledProcessError,
            zipfile.BadZipFile, tarfile.TarError, zlib.error) as exc:
        print(f"PQ4.5 evidence rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
