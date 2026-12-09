# PQ4.2 findings

## Summary

The PQ4.2 source/evidence audit found the existing channel update, local policy,
dual authorization, durable activation, replay and shared-transport controls
implemented within their documented bounded model. It did not find a
capability-removal or downgrade path after authentic genesis.

The original audit found a blocking fresh-genesis classification gap. Protected state had
enough information to authenticate an exact baseline genesis and its current
config, but not to prove that this baseline genesis is a historical PQ4.0E
exception rather than a newly protected baseline channel.

PR #26 is independently reviewed, accepted and merged. It closes that gap with
an exact signed legacy roster, durable monotonic classification and
peer/orderer/join/snapshot/recovery enforcement. The final F01 acceptance note
is [recorded on PR #26](https://github.com/vignatov/fabric-pq/pull/26#issuecomment-7520562002).

## Findings register

| ID | Severity | Status | Finding, boundary and closure |
| --- | --- | --- | --- |
| PQ42-F01 | Security-assurance P1 | CLOSED / INDEPENDENTLY ACCEPTED AND MERGED | Fresh and legacy protected genesis now have an authenticated, monotonic per-channel classification. Fresh capability-less genesis fails closed; exact legacy roster entries bind network, node, channel, authentic block zero and migration checkpoint. The durable lock is established after authenticated bootstrap and journal/checkpoint reconciliation and before checkpoint completion/publication. P2 key separation and P3 lock ordering were also reviewed and closed. |
| PQ42-F02 | Assurance P2 | CLOSED BY REUSED EVIDENCE | Capability presence is immutable after genesis. `Bundle.ValidateNew`, native peer/orderer capability-change tests and recovery quarantine cover removal, late introduction and unsupported/conflicting capability state. F01 now supplies the inverse genesis-presence property. |
| PQ42-F03 | Assurance P2 | CLOSED BY REUSED EVIDENCE | Dual authorization is enforced by `verifyFabric` and `verifyOperator`; operator state binds exact policy/checkpoint and config sequence/digest, and Fabric-invalid or operator-invalid candidates do not publish a protected generation. |
| PQ42-F04 | Assurance P2 | CLOSED BY REUSED EVIDENCE | Journal/checkpoint, native commit, publication and recovery order retains fail-closed behavior through peer/orderer and Raft fault cases. Complete privileged-host rollback remains outside the trust model. |
| PQ42-F05 | Assurance P2 | CLOSED IN BOUNDED SCOPE | Real approved-capability process tests identify older Pactway and upstream peer/orderer refusal. Unknown-name tests and client/CLI compatibility observations are not substituted for that evidence. |
| PQ42-F06 | Governance P2 | OPEN / INHERITED | PQ4.1 is merged, but its committed `PQ41-F01` records no accessible independently authenticated final approval. The project owner authorized bounded PQ4.2 continuation; this does not convert that authority into independent attestation. |
| PQ42-F07 | Scope P3 | ACCEPTED LIMITATION | Baseline SmartBFT, mixed/listener behavior and protected Raft are covered. Protected SmartBFT certification is not claimed. |
| PQ42-F08 | Scope P3 | ACCEPTED LIMITATION | The endpoint profile authenticates ML-DSA-65 endpoint leaves while preserving ordinary X.509 validation. It does not certify a complete quantum-resistant issuer chain. |
| PQ42-F09 | Scope P3 | ACCEPTED LIMITATION | Managed development protection assumes the trusted provisioner, Linux host/service manager and operator-protected state. Complete host rollback, competing privileged process, production key custody and distributed supervisor guarantees are excluded. |
| PQ42-F10 | Evidence P3 | CLOSED FOR INTEGRATED HEAD / FINAL REVIEW PENDING | PR #26 and PR #25 exact-head Verify Build/PQ3 evidence passed and is retained with the PR body workflow/job/attempt identities, executable hashes, artifacts and any retries. It remains separate from PQ4.1/B.4 evidence. |

## Blocking assessment

There is no remaining blocking PQ4.2 production-code finding from the accepted
F01 scope.

The inherited `PQ42-F06` administrative provenance gap and the F01 operational
requirement for an externally approved real historical cohort remain explicit.
They are not permission to infer channel age from a newly signed assertion.

The integrated PQ4.2 technical result is **complete within the documented
boundary, pending final independent milestone review**. PQ4.3 remains blocked
until that review is recorded.
