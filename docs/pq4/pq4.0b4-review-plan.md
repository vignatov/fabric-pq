# PQ4.0B.4 review plan

> Historical review plan retained. The later owner-confirmed PQ4.1
> continuation and final-approval provenance gap are recorded in
> [pq4.1-gap-analysis.md](pq4.1-gap-analysis.md#administrative-baseline);
> PQ4.1 still requires its own independent review.

Use the PR #22 integration merge and exact validation revisions recorded in the [evidence matrix](pq4.0b4-evidence-matrix.json). The managed deployment uses Ubuntu 24.04, Go 1.27.4, signed enrollment, a fresh authorized `PactwayPQTransportV1` channel, three Raft orderers, two peer organizations, strict independent CCAAS and strict native `osnadmin`. The F02 deployment uses one trusted VM and the approved systemd units, executable identities and durable rollout state from PR #23.

## Assurance

1. Trace each invariant through its policy owner, trust boundary, commit and publication path, error handling, and restart. Review shared listener/credential cloning, independent constructors, TLS verification, transport reservations and drain ordering, CCAAS package and registration identity binding, admin pin selection and Raft replay.
2. Read raw tests and job logs before importing predecessor observations. Record source and tree, run, attempt, job, artifact digest, build commands, dependencies, executable hashes, role, DER leaf fingerprint, handshake and observed operation. Check the actual shell status propagation and distinguish fixture, component and native evidence.
3. Run the B.4 process selection against native binaries and reconcile every P/N/R case. Require matched transaction ID and exact Fabric block across peers and orderers, valid peer delivery, reason-specific refusal, and fresh authenticated service after recovery for the relevant cases.

## Coverage and handoff

Use the B.1 capability and older-binary evidence, B.2 lifecycle and endpoint attribution, B.3 deployed service transport, B.4 publication, F02, PQ3, legacy chaincode, and PQ4.0C/D/E checks. For every matrix row, trace the implementation, pin the results and source tree, classify the evidence, and record limits and a proposed disposition. A test result can support several rows only when its assertions cover each claim.

From a clean checkout on Ubuntu 24.04 with the pinned toolchain, run `bash scripts/pq40b4-acceptance.sh /tmp/pq40b4-evidence`. It rebuilds and hashes the deployed executables and records public process observations. The separate `bash scripts/run-pq40b4-f02-vm.sh` job builds the five F02 executables and requires a disposable Ubuntu systemd VM with root for the three-orderer fixture. Confirm the exact push head and the checkout tree used by the PR run, full Verify Build and PQ3, and process provenance for both native jobs. Preserve each failed, skipped, canceled and successful attempt. For F02 distinguish a local client load error, an unavailable server and a remote alert for a valid old client. Require exact durable blocks and authenticated membership observations for quorum claims. The write and fsync fault injection remains component evidence.

A reviewer separate from implementation assesses the completed matrix, findings, exclusions, and exact-head checks. Record the reviewer and immutable decision on the review PR when received. The repository-owner conversation comments record bounded technical assessment. The gate remains INCOMPLETE while any mandatory proof or the final independent disposition is pending. Route confirmed production defects through separate remediation. PQ4.1 remains unauthorized.
