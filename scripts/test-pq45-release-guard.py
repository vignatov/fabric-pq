#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = sibling("pq45-release-guard")
collect = sibling("pq45-collect")
HEAD, TREE, MERGE = "1" * 40, "2" * 40, "3" * 40
REPO, RUN, ATTEMPT, JOB, ARTIFACT = 1, 2, 3, 4, 5
WORKFLOW = {"id": 6, "path": ".github/workflows/build.yml", "sha256": "a" * 64}
CASE = "fresh-transaction"


class FakeGitHub:
    def __init__(self):
        self.workflow = WORKFLOW.copy()
        self.responses = {
            "": {"id": REPO},
            f"git/commits/{MERGE}": {"parents": [{"sha": HEAD}]},
            f"actions/runs/{RUN}/attempts/{ATTEMPT}": {
                "id": RUN, "run_attempt": ATTEMPT, "repository": {"id": REPO},
                "workflow_id": WORKFLOW["id"], "path": WORKFLOW["path"], "event": "pull_request",
                "head_sha": HEAD,
            },
            f"actions/runs/{RUN}/attempts/{ATTEMPT}/jobs?per_page=100": {
                "total_count": 1, "jobs": [{"id": JOB, "name": "Build", "conclusion": "success",
                                          "steps": [{"name": "Test", "conclusion": "success"}]}],
            },
        }

    def get(self, path, raw=False):
        return self.responses[path]

    def tree(self, commit):
        return {HEAD: TREE, MERGE: TREE}[commit]

    def workflow_digest(self, revision, path):
        return self.workflow["sha256"]


class ReleaseGuardTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root / f"{ARTIFACT}.zip"
        self.api = FakeGitHub()
        self.policy = {
            "version": 1, "repository_id": REPO, "workflows": {"verify": WORKFLOW},
            "jobs": {"build": {"workflow": "verify", "name": "Build", "class": "candidate-bytes",
                               "steps": ["Test"], "cases": [CASE], "artifact": "candidate"}},
        }
        code = collect.tar_bytes({"connection.json": b'{"tls_required":true,"client_auth_required":false,"dial_timeout":"3s"}'})
        package = collect.tar_bytes({"metadata.json": b'{"label":"b3-assets","path":"","type":"ccaas"}', "code.tar.gz": code})
        self.files = {name: name.encode() for name in guard.CANDIDATE_FILES}
        self.files["ccaas.tar.gz"] = package
        self.installed = {name: f"b3-assets:{guard.sha256(package)}" for name in ("SampleOrg", "SecondOrg")}
        self.job = {"key": "build", "name": "Build", "class": "candidate-bytes", "run": RUN,
                    "attempt": ATTEMPT, "id": JOB, "checkout": HEAD, "workflow_revision": MERGE,
                    "artifact": ARTIFACT}
        self.case = {"case": CASE, "commit": HEAD, "tree": TREE, "run": RUN, "attempt": ATTEMPT,
                     "job": JOB, "status": "pass"}
        self.manifest = {
            "version": 1, "commit": HEAD, "tree": TREE, "merge": {"commit": MERGE, "tree": TREE},
            "environment": {"go": "test-fixture"}, "files": {n: guard.sha256(v) for n, v in self.files.items()},
            "installed": self.installed, "jobs": [self.job], "artifacts": [],
            "cases": [self.case],
        }
        self.make_archive()

    def make_archive(self, records=None, staged=None):
        base = {key: self.manifest[key] for key in ("commit", "tree", "files")}
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr("build.json", json.dumps({**base, "environment": self.manifest["environment"]}))
            archive.writestr("staging.json", json.dumps(staged or base))
            archive.writestr("verdicts.json", json.dumps([self.case] if records is None else records))
            for name, content in self.files.items():
                archive.writestr(name, content)
        digest = guard.sha256(self.archive.read_bytes())
        name = f"candidate-{RUN}-{ATTEMPT}"
        self.manifest["artifacts"] = [{"id": ARTIFACT, "name": name, "sha256": digest}]
        self.api.responses[f"actions/artifacts/{ARTIFACT}"] = {
            "id": ARTIFACT, "name": name, "digest": "sha256:" + digest,
            "workflow_run": {"id": RUN, "repository_id": REPO, "head_sha": HEAD},
        }
        self.api.responses[f"actions/jobs/{JOB}/logs"] = (
            f"PQ45_CHECKOUT {RUN} {ATTEMPT} {JOB} {HEAD} {TREE} {MERGE}\n"
            f"PQ45_UPLOAD {RUN} {ATTEMPT} {JOB} {ARTIFACT} {digest}\n"
        ).encode()

    def verify(self, expected_commit=HEAD, expected_tree=TREE):
        guard.verify(self.api, self.root, self.manifest, self.policy, expected_commit, expected_tree)

    def test_valid_bundle(self):
        self.verify()

    def test_wrong_candidate(self):
        with self.assertRaisesRegex(guard.Rejected, "wrong candidate"):
            self.verify(expected_commit=MERGE)
        with self.assertRaisesRegex(guard.Rejected, "wrong candidate"):
            self.verify(expected_tree=HEAD)

    def test_altered_executables_and_package(self):
        for name in ("bin/peer", "ccaas.tar.gz"):
            with self.subTest(name=name):
                original = self.files[name]
                self.files[name] += b"changed"
                self.make_archive()
                with self.assertRaisesRegex(guard.Rejected, "modified candidate"):
                    self.verify()
                self.files[name] = original

    def test_nested_private_material(self):
        package = collect.tar_bytes({
            "metadata.json": b'{"label":"b3-assets","path":"","type":"ccaas"}',
            "code.tar.gz": collect.tar_bytes({"connection.json": b'{"client_key":"private"}'}),
        })
        with self.assertRaisesRegex(guard.Rejected, "unexpected CCAAS connection"):
            guard.inspect_package(package)

    def test_private_data_after_nested_gzip_member(self):
        code = collect.tar_bytes({"connection.json": b'{"tls_required":true,"client_auth_required":false,"dial_timeout":"3s"}'})
        package = collect.tar_bytes({
            "metadata.json": b'{"label":"b3-assets","path":"","type":"ccaas"}',
            "code.tar.gz": code + b"hidden material",
        })
        with self.assertRaisesRegex(guard.Rejected, "trailing or oversized CCAAS gzip"):
            guard.inspect_package(package)

    def test_modified_archive(self):
        with self.archive.open("ab") as output:
            output.write(b"changed")
        with self.assertRaisesRegex(guard.Rejected, "modified artifact"):
            self.verify()

    def test_staged_bytes_differ(self):
        self.make_archive(staged={"files": {}})
        with self.assertRaisesRegex(guard.Rejected, "staging.json"):
            self.verify()

    def test_case_status_and_completeness(self):
        for records in ([], [self.case, self.case], [{**self.case, "status": "skip"}],
                        [{**self.case, "status": "fail"}], [{**self.case, "attempt": ATTEMPT - 1}]):
            with self.subTest(records=records):
                self.make_archive(records)
                with self.assertRaises(guard.Rejected):
                    self.verify()

    def test_unsigned_or_unapproved_workflow_identity(self):
        self.api.workflow["sha256"] = "b" * 64
        with self.assertRaisesRegex(guard.Rejected, "unapproved workflow definition"):
            self.verify()
        self.api.responses[f"actions/runs/{RUN}/attempts/{ATTEMPT}"]["workflow_id"] += 1
        with self.assertRaisesRegex(guard.Rejected, "unapproved workflow run"):
            self.verify()

    def test_successful_attempt_cannot_reuse_artifact(self):
        endpoint = f"actions/jobs/{JOB}/logs"
        self.api.responses[endpoint] = self.api.responses[endpoint].replace(
            f"PQ45_UPLOAD {RUN} {ATTEMPT}".encode(), f"PQ45_UPLOAD {RUN} {ATTEMPT - 1}".encode()
        )
        with self.assertRaisesRegex(guard.Rejected, "attempt upload receipt"):
            self.verify()

    def test_invalid_signature_and_untrusted_fingerprint(self):
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)
        key, public, signature, manifest = (self.root / p for p in ("key", "public", "signature", "manifest"))
        manifest.write_bytes(json.dumps(copy.deepcopy(self.manifest), sort_keys=True).encode())
        subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
        subprocess.run([openssl, "pkey", "-in", key, "-pubout", "-out", public], check=True)
        subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", key, "-rawin",
                        "-in", manifest, "-out", signature], check=True)
        der = subprocess.check_output([openssl, "pkey", "-pubin", "-in", public, "-outform", "DER"])
        fingerprint = guard.sha256(der)
        raw, signed, signer = manifest.read_bytes(), signature.read_bytes(), public.read_bytes()
        guard.authenticate(raw, signed, signer, fingerprint)
        with self.assertRaisesRegex(guard.Rejected, "untrusted signer"):
            guard.authenticate(raw, signed, signer, "0" * 64)
        with self.assertRaisesRegex(guard.Rejected, "invalid manifest signature"):
            guard.authenticate(raw + b" ", signed, signer, fingerprint)


if __name__ == "__main__":
    unittest.main()
