# PQ4.2 findings

## Summary

The PQ4.2 source/evidence audit found the existing channel update, local policy,
dual authorization, durable activation, replay and shared-transport controls
implemented within their documented bounded model. It did not find a
capability-removal or downgrade path after authentic genesis.

It did find a blocking fresh-genesis classification gap. Protected state has
enough information to authenticate an exact baseline genesis and its current
config, but not to prove that this baseline genesis is a historical PQ4.0E
exception rather than a newly protected baseline channel.

## Findings register

| ID | Severity | Status | Finding, boundary and closure |
| --- | --- | --- | --- |
| PQ42-F01 | Security-assurance P1 | OPEN / BLOCKING | Fresh and legacy protected genesis are not cryptographically classified. `Policy.Authenticate` authenticates network/node/profile/version/channel sequence/digest; `Store` checkpoints that policy; `VerifyGenesis` pins an exact block identity. `Channel.VerifyCapabilityBinding`, recovery and peer/orderer validators require only capability immutability, and `validateProtectedPeerConfig` does not require capability presence. The same signed baseline state therefore admits either an intended PQ4.0E legacy channel or an unrelated newly protected baseline channel. Minimum closure: separately review and implement an authenticated, per-channel, monotonic fresh/legacy class bound through enrollment/policy, genesis, checkpoint/journal, join/snapshot and peer/orderer recovery. Fresh must require `PactwayPQTransportV1`; legacy must have explicit independently approved exemption. |
| PQ42-F02 | Assurance P2 | CLOSED BY REUSED EVIDENCE | Capability presence is immutable after genesis. `Bundle.ValidateNew`, native peer/orderer capability-change tests and recovery quarantine cover removal, late introduction and unsupported/conflicting capability state. This does not close PQ42-F01. |
| PQ42-F03 | Assurance P2 | CLOSED BY REUSED EVIDENCE | Dual authorization is enforced by `verifyFabric` and `verifyOperator`; operator state binds exact policy/checkpoint and config sequence/digest, and Fabric-invalid or operator-invalid candidates do not publish a protected generation. |
| PQ42-F04 | Assurance P2 | CLOSED BY REUSED EVIDENCE | Journal/checkpoint, native commit, publication and recovery order retains fail-closed behavior through peer/orderer and Raft fault cases. Complete privileged-host rollback remains outside the trust model. |
| PQ42-F05 | Assurance P2 | CLOSED IN BOUNDED SCOPE | Real approved-capability process tests identify older Pactway and upstream peer/orderer refusal. Unknown-name tests and client/CLI compatibility observations are not substituted for that evidence. |
| PQ42-F06 | Governance P2 | OPEN / INHERITED | PQ4.1 is merged, but its committed `PQ41-F01` records no accessible independently authenticated final approval. The project owner authorized bounded PQ4.2 continuation; this does not convert that authority into independent attestation. |
| PQ42-F07 | Scope P3 | ACCEPTED LIMITATION | Baseline SmartBFT, mixed/listener behavior and protected Raft are covered. Protected SmartBFT certification is not claimed. |
| PQ42-F08 | Scope P3 | ACCEPTED LIMITATION | The endpoint profile authenticates ML-DSA-65 endpoint leaves while preserving ordinary X.509 validation. It does not certify a complete quantum-resistant issuer chain. |
| PQ42-F09 | Scope P3 | ACCEPTED LIMITATION | Managed development protection assumes the trusted provisioner, Linux host/service manager and operator-protected state. Complete host rollback, competing privileged process, production key custody and distributed supervisor guarantees are excluded. |
| PQ42-F10 | Evidence P3 | PENDING FINAL HEAD | Final PQ4.2 CI, exact executable hashes, artifact identities and any retries must be recorded without relabeling PQ4.1/B.4 evidence. Current Windows preparation did not run Go tests locally. |

## Blocking assessment

There is one blocking technical finding: `PQ42-F01`.

The current behavior is not a silent downgrade after channel creation, and it
does not invalidate existing legacy protected recovery. It is a missing
classification authority at fresh protected onboarding. Because the objective
requires the capability to originate from genesis for every newly protected
channel, the assurance package cannot narrow the claim or infer the historical
classification from a baseline block shape.

The correct PQ4.2 result is **B — incomplete** pending a separately reviewed
remediation and its exact-head evidence.

