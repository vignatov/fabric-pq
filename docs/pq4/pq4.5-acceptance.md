# PQ4.5 release candidate acceptance

PQ4.5 tracks a single Linux amd64 candidate from the draft PR head. The
candidate job builds once and rehashes the staged executables and CCAAS
package before launch. The same fresh protected channel exercises both
organizations, live peer reload, CCAAS replacement and the real F02
supervisor rollout on three Raft orderers. The job retains public verdicts,
the build and staging records, and the exact candidate files. PQ3 and
ordinary Verify Build jobs provide source regression evidence.

The [required inventory](../../scripts/pq45-required-inventory.json) lists
the candidate cases, PQ3 profiles, pinned compatibility refusals and full
Verify Build coverage. The acceptance matrix records reviewed head and PR
merge revision separately. A regression checkout on the merge revision
counts only when its Git tree equals the reviewed head tree.

## Assemble and sign

Use Python 3.11 or newer, GitHub CLI with repository and Actions read access,
and OpenSSL 3. List the selected attempts in priority order. Add exact-head
push attempts when the PR merge tree differs. Retain unsuccessful or
superseded attempts with repeatable --retain options.

~~~bash
python3 -B scripts/pq45-assemble.py --inventory /trusted/inventory.json \
  --commit "$REVIEWED_HEAD" --merge "$PR_MERGE_REVISION" --output "$EVIDENCE" \
  --credit "$VERIFY_RUN_ATTEMPT" --credit "$PQ3_RUN_ATTEMPT" \
  --retain "$FAILED_RUN_ATTEMPT"
~~~

Each attempt uses RUN:ATTEMPT. The assembler checks the job and upload
receipts, downloads the archives and creates manifest.json and
acceptance-matrix.md. The maintainer signs the exact manifest bytes with
a dedicated Ed25519 key kept outside CI and the evidence directory.

~~~bash
openssl pkeyutl -sign -rawin -inkey "$MAINTAINER_KEY" \
  -in "$EVIDENCE/manifest.json" -out "$EVIDENCE/manifest.sig"
~~~

## Verify during draft review

Use the independently reviewed verifier and inventory. Pin both by an
out-of-band authenticated commit or SHA-256 digest. Obtain the maintainer's
Ed25519 public key and SHA-256 fingerprint of its SubjectPublicKeyInfo DER
out of band. Use the independently selected candidate commit and tree.

Run the pinned verifier locally while the PR is draft. PR CI runs the
disposable-key verifier tests. Give the verifier read-only Actions access,
and supply archives and the signed manifest as data.

~~~bash
python3 -B /trusted/pq45-release-guard.py \
  --inventory /trusted/inventory.json --inventory-sha256 "$INVENTORY_SHA256" \
  --commit "$REVIEWED_HEAD" --tree "$REVIEWED_TREE" \
  --manifest "$EVIDENCE/manifest.json" --signature "$EVIDENCE/manifest.sig" \
  --public-key /trusted/maintainer-public.pem --fingerprint "$SIGNER_FINGERPRINT" \
  --artifacts "$EVIDENCE/artifacts"
~~~

Record the verifier and inventory pins, signer fingerprint, signed manifest
digest, guard result and generated acceptance matrix in the draft. Independent
PQ4.5 acceptance remains a separate decision. **PQ41-F01 remains open** pending
a separately authenticated approval record. Scope is the fresh managed Raft launch.
