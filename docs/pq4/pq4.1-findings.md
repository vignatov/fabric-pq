# PQ4.1 findings

## Summary

The PQ4.1 source audit did not identify a production bootstrap, policy,
listener or recovery defect. The controls required by PQ41-I01 through
PQ41-I10 exist in the merged PQ4.0E/B implementation and have bounded
component, native-process or VM evidence.

No second enrollment, transport-policy or transport-controller change is
required. No consensus change is required.

## Findings register

| ID | Severity | Status | Finding, boundary and closure |
| --- | --- | --- | --- |
| PQ41-F01 | Administrative P2 | OPEN / evidence provenance | The initiating PQ4.1 task states that the project owner confirmed the final PQ4.0B review passed, but the accessible repository/GitHub record contains technical bounded acceptance comments and no durable separately authenticated overall approval reference. Record this exactly; do not manufacture an independent GitHub approval from merge, CI or PR comments. Minimum closure: add the actual durable external decision record, reviewer identity, reviewed source/tree, scope and evidence reference if made available, or retain this provenance limitation in the final disposition. This is not a production transport defect. |
| PQ41-F02 | Assurance P1 | CLOSED | Exact head `c93bbe5977c91126d77d6530889aafb68e2ff1d5` passed push and PR Verify Build 24/24 on attempt 1, with successful B.1–B.4, F02 VM, PQ4.0C/D/E, unit/race, private-data and SmartBFT jobs. Push and PR PQ3 passed their complete temporary/permanent profile acceptance stages. No required B.1–B.4/F02 test was skipped; the 16 skipped specs in the narrow PQ3 Ginkgo compatibility selector are unrelated to that selector and are not counted as evidence. [Acceptance result](pq4.1-acceptance.md#exact-head-result) |
| PQ41-F03 | Documentation P3 | RESOLVED IN PQ4.1 | Original architecture/gate documents still carried earlier INCOMPLETE and unauthorized status in current-status locations after PR #22 merged. Current PQ4.1 work reconciles those locations while preserving the historical conclusions, failures, retries and bounded scope. |
| PQ41-F04 | Assurance P3 | ACCEPTED LIMITATION | `pactway-pq-tls-v1` verifies ML-DSA-65 endpoint leaves while preserving ordinary X.509 path/hostname/validity/usage checks. It does not prove or require quantum-resistant CA/intermediate signatures. This limitation is in scope and must not be widened into a whole-chain post-quantum certification claim. |
| PQ41-F05 | Deployment P2 | ACCEPTED BOUNDARY | Authenticated managed startup depends on the provisioner, root-owned service definition and protected executable/state locations. A competing unmanaged process with complete trusted-host access is outside the approved development model. This is not a reason to infer protection from an arbitrary legacy ledger. |
| PQ41-F06 | Assurance P3 | ACCEPTED LIMITATION | Protected SmartBFT is not enabled. The evidence covers baseline SmartBFT channels on managed strict listeners and protected Raft behavior. Preserve that distinction. |

## Historical findings retained

The B.1–B.4 findings registers and their failed/retired attempts remain
authoritative historical records:

- [B.4 findings](pq4.0b4-findings.md)
- [B.4 acceptance](pq4.0b4-acceptance.md)
- [F02 findings](pq4.0b4-f02-findings.md)
- [B.2 acceptance](pq4.0b2-acceptance.md)
- [B.3 acceptance](pq4.0b3-acceptance.md)

PQ4.1 does not silently convert their prior states, rerun failures or bounded
decisions into passes. A final owner/PQ4.1 assessment may reference them only
with their original scope and immutable source/evidence identity.

## Blocking assessment

There is no confirmed production security blocker. PQ41-F02 is closed by
exact-head evidence. PQ41-F01 is a governance provenance gap that may limit
how broadly the PQ4.0B approval is represented.

The source/evidence disposition is **A — ready for independent acceptance**.
The provenance limitation must remain visible and separate from independent
security approval.
