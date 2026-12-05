# PQ4.0B.4 review plan

Use the exact merged tree recorded in the [evidence matrix](pq4.0b4-evidence-matrix.json) as the frozen implementation. The assessed deployment is Ubuntu 24.04, Go 1.27.4, managed enrollment, a fresh authorized `PactwayPQTransportV1` channel, three Raft orderers, two peer organizations, strict independent CCAAS, strict native `osnadmin`, and authenticated policy, checkpoint and supervisor state.

## Assurance

1. Trace each invariant through its policy owner, trust boundary, commit and publication path, error handling, and restart. Review shared listener/credential cloning, independent constructors, TLS verification, transport reservations and drain ordering, CCAAS package and registration identity binding, admin pin selection and Raft replay.
2. Read raw tests and job logs before importing predecessor observations. Record source and tree, run, attempt, job, artifact digest, build commands, dependencies, executable hashes, role, DER leaf fingerprint, handshake and observed operation. Check the actual shell status propagation and distinguish fixture, component and native evidence.
3. Run the B.4 process selection against native binaries and reconcile every P/N/R case. Require matched transaction ID and exact Fabric block across peers and orderers, valid peer delivery, reason-specific refusal, and fresh authenticated service after recovery for the relevant cases.

## Coverage and handoff

Use the existing B.1 capability/older-binary, B.2 lifecycle, B.3 service transport, PQ3, legacy chaincode, and PQ4.0C/D/E checks. The new process test concentrates on overlapping authorized channel and local CCAAS publication. Record any remaining active-operation, package binding, or supervisor evidence separately. A test result can support several rows only when its assertions cover each claim.

From a clean checkout on Ubuntu 24.04 with the pinned toolchain, run `bash scripts/pq40b4-acceptance.sh /tmp/pq40b4-evidence`. It rebuilds the deployed executables, hashes them and records the result and public process observations. Review both its process summary and the full Verify Build and PQ3 workflows. Keep the first outcome and subsequent attempts. A rejected handshake must identify its cause. Require durable blocks and membership observations for quorum claims.

A separate reviewer assesses the completed matrix, findings, exclusions, and exact-head checks. Record the reviewer and immutable decision on the review PR. Acceptance requires all mandatory proofs and no outstanding P1/P2 finding. Route findings that require implementation changes through separate remediation. PQ4.1 requires its own architectural decision.
