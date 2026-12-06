# PQ4.0B.4 acceptance

**Overall bounded development gate: INCOMPLETE.** This report records the B.4 assessment at the frozen implementation and the evidence still needed for the independent decision.

| Category | Decision | Evidence and open work |
| --- | --- | --- |
| Capability and downgrade enforcement | INCOMPLETE | B.1 verifies actual capability and unsupported-binary refusal. Complete the independent exact-revision evidence reconciliation. |
| Peer/orderer strict transport | INCOMPLETE | Native B.4 matched a signed transaction at both peers and all three orderers. Review of the mandatory endpoint inventory is pending. |
| CCAAS and administration | INCOMPLETE | Pass 3 accepted deployed CCAAS package and endpoint binding evidence. Native B.3 passed the healthy three-member roll. The rollout supervisor’s mandatory directory policy and durable stop after failed readiness remain open. |
| Revocation and generation retirement | INCOMPLETE | Pass 3 accepted the combined source, component and native evidence for peer publication scheduling and refusal of held CCAAS application work within the bounded claim. Final matrix disposition is pending. |
| Authenticated recovery and Raft safety | INCOMPLETE | Native B.4 recovered the exact committed configuration and prior asset after failed publication. Independent disposition of replay and quorum evidence is pending. |
| Baseline compatibility | INCOMPLETE | PQ3 and private-data passed on the review revision. The frozen-merge private-data timeout remains in the historical record. Independent disposition is pending. |
| Overall bounded PQ4.0B security gate | INCOMPLETE | Mandatory proof and independent disposition are pending. |

## Frozen implementation and observed evidence

The first-parent history on main is B.3 `c659bae6de5fd1c7bb9689f8d79d1143e6de1892`, B.2 `095a7500c03e1515811578bf0e492fca71ddda48`, B.1 `f1c033d6361a496c7c9ab0400614cbda2b4e5715`, with intervening development evidence. B.1/B.2 merge trees match their reviewed heads. B.3 merge tree `bc626c28e1725a761f2f77d2f33fa1d1bff9cbc1` matches PR head `212570ef87864fd6423357bbbb02c409278a933b`. The diff from reviewed `e4e97514d9fc407e58015015f43e8e41726cf208` to the merge changes only the historical gate report and B.3 acceptance document. [Merged source](https://github.com/vignatov/fabric-pq/commit/c659bae6de5fd1c7bb9689f8d79d1143e6de1892)

- B.1 established authenticated capability admission and older-binary refusal against the actual genesis. Preserve the authenticated launch boundary for legacy enrolled channels. [B.1 assessment](https://github.com/vignatov/fabric-pq/pull/18#issuecomment-7256454824)
- The merged B.2 job records native peer/orderer transport, trust rotation, process and component recovery, and baseline SmartBFT transport and delivery. [B.2 merged job](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/job/145502154351)
- The merged B.3 job records an actual process PASS, Bash `-o pipefail`, and strict CCAAS transactions. The admin roll advanced through all three members and observed commits at blocks 9–14. The evidence artifact records executable SHA-256 values, service identities and handshake data. [B.3 merged job](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/job/145502154806) · [B.3 merged artifact](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/artifacts/15909481692)
- Exact-merge PQ3 isolated acceptance passed. The private-data job failed on the same revision. A passing dedicated job supplies only its own evidence. [PQ3](https://github.com/vignatov/fabric-pq/actions/runs/47465799394/attempts/1) · [Private-data attempt](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/job/145503290741)

## B.4 validation history

The initial branch run at `1a9e7425f6e7d249580b6613ac2e41fbd4e15014` returned exit 1. It correlated both peer events and all three orderer headers for CCAAS transactions in blocks 6 and 7, then stopped before the overlapping handoff verdict. The initial log projection omitted the failing assertion location. Source inspection showed the harness had expected an application response while the shared listener was fenced before TLS dispatch. The follow-up checks retirement on an established Deliver stream and active close on a reachable socket, with strict operations as a liveness control. The initial result supplies no process pass. [Initial B.4 job](https://github.com/vignatov/fabric-pq/actions/runs/47469187351/job/145513348197)

The next run at `fae525d3a5fd5da162a9f789466ed04834d63899` served the exact authorized configuration in block 8 on all three orderers. The affected peer did not emit the expected publication reservation trace during the held handoff, and the job failed before recovery. The retained case verifies externally observable fencing and exact recovery across the transition. Local publication scheduling remains an independent proof item in B4-N02. [Second B.4 job](https://github.com/vignatov/fabric-pq/actions/runs/47469635639/job/145514816705)


### Native process evidence

On `3b6f30d631e878deb72217dd4319f2bee5c6c008`, `TestPQ40B4ManagedCCAASPublication` passed with exit 0. Both peers reported VALID for CCAAS transactions in blocks 6, 7 and 9, and all three orderers served identical block headers containing the exact signed transaction for each. The network committed the sequence-3 trust change in block 8 while the affected peer retired its held Deliver and CCAAS streams and refused new connections on its fenced listener. The separate operations listener established that the peer stayed live. The stale CCAAS service failed authentication. After supervised restart on the replacement, the peer served the exact new configuration, recovered the previous asset, and both peers committed again. Local queue scheduling and an active CCAAS application invocation across the fence remain distinct proof obligations. [Native B.4 job](https://github.com/vignatov/fabric-pq/actions/runs/47470451068/job/145517483613) · [B.4 artifact](https://github.com/vignatov/fabric-pq/actions/runs/47470451068/artifacts/15911800665)

The merged private-data retry passed all 14 specs on attempt 2. Keep the original failure visible and require the full workflow on the final review head. [Frozen merge attempt 2](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/attempts/2) · [Private-data retry](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/job/145513513735)

### Review revision CI

The push job on `f88a20349e758deb0fae5704a2ae92578ed1774b` repeated the native B.4 result with process exit 0, an identical signed transaction at all three orderers, two VALID peer outcomes, continued listener fencing, and authenticated recovery. The PR job ran the synthetic merge `ff5544ba7385cdca872e18ef840daa2fa1bd24e2` with the same source tree `1856cbedb7b96318d1ce46a0c90da4134624c8af` and passed. The matrix records the push run’s exact executable digests. [Push job](https://github.com/vignatov/fabric-pq/actions/runs/47470709039/job/145518355762) · [Push artifact](https://github.com/vignatov/fabric-pq/actions/runs/47470709039/artifacts/15911772224) · [PR job](https://github.com/vignatov/fabric-pq/actions/runs/47470714842/job/145518374141)

The same push revision passed the B.3 native three-orderer admin roll, the Linux feasibility package containing the package and endpoint mismatch checks, and PQ3 isolated acceptance. The package and endpoint assertions exercise runtime registration at the component boundary. [B.3 job](https://github.com/vignatov/fabric-pq/actions/runs/47470709039/job/145518355715) · [PQ3 job](https://github.com/vignatov/fabric-pq/actions/runs/47470708941/job/145518355391)

The exact push revision and its same-tree PR merge each passed all 23 Verify Build jobs on attempt 1, including all 14 private-data specs, plus PQ3 isolated acceptance. No failure on that revision required a harness correction. This record pins the tested source revision. The evidence-only update has its own checks, tracked on PR #22. The overall decision remains INCOMPLETE pending the open proof items and independent review. [Exact-head Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47470709039/attempts/1) · [PR Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47470714842/attempts/1) · [PR PQ3](https://github.com/vignatov/fabric-pq/actions/runs/47470714928/attempts/1)

### Reviewer follow-up harness

The initial follow-up on `44a3540149c6a5400d56a4bb0884989ae6c95069` passed both controlled component tests. The native peer rejected the held application proposal before the old CCAAS process returned success, and it rejected the unprovisioned installed package. The conflicting-address fixture failed earlier during installation. Inspection showed that omitting the timeout causes the stock builder to marshal an empty duration in its released descriptor. The corrected fixture supplies an explicit timeout so it reaches the intended runtime boundary. Basic Checks also reported a formatting issue in the negative-case declarations. The overall initial follow-up result remains FAIL. [Native and component job](https://github.com/vignatov/fabric-pq/actions/runs/47479736721/job/145547576230) · [Basic Checks](https://github.com/vignatov/fabric-pq/actions/runs/47479736721/job/145547576090)

### Pass 3 review

At `8ae05b0ee0335c3e2bac26a3cb2236776d8fa376`, the reviewer accepted the F01 and F04 evidence within the tested deployment. For F01, the source ties both publication paths to the same worker reservation. The controlled tests observed queue ordering and rejected late completions under each cancellation condition. In the native test, the peer refused the held CCAAS proposal before the old service returned success and recovered the exact committed configuration and prior asset with the unendorsed write absent. For F04, the deployed peer invoked both installed definitions. The managed runtime rejected the unprovisioned package and the conflicting endpoint before registration, and neither invocation yielded an endorsement. [Pass 3 review](https://github.com/vignatov/fabric-pq/pull/22#issuecomment-7448624021) · [Native and component job](https://github.com/vignatov/fabric-pq/actions/runs/47480120343/job/145548804622) · [Evidence artifact](https://github.com/vignatov/fabric-pq/actions/runs/47480120343/artifacts/15916275535)

All 23 Verify Build jobs and PQ3 passed on the reviewed push and same-tree PR merge. The matrix records the immutable evidence for the reviewed source. [Push Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47480120343) · [PR Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47480124424) · [Push PQ3](https://github.com/vignatov/fabric-pq/actions/runs/47480120401) · [PR PQ3](https://github.com/vignatov/fabric-pq/actions/runs/47480124376)

F02 remains INCOMPLETE. B.3 demonstrates staged-marker refusal and a healthy strict admin roll. PQ4.0E demonstrates signed startup through the installed systemd unit. The outstanding proof is a durable failed-readiness decision by the assessed rollout supervisor, including refusal to rotate member 2 after supervisor restart until strict member 1 recovery and quorum commitment. See F02 in the [findings](pq4.0b4-findings.md) for the required deployment evidence. Final independent disposition of the 31 rows remains pending.

## Reconciliation of the historical gate

| Historical findings | Current evidence and limit |
| --- | --- |
| Missing bootstrap policy, invalid signature, conflicting checkpoint or node/network, and inconsistent capability (negative 1–4, 9) | C/D/E and B.1 supply managed enrollment, native admission and restart evidence. Recheck I01 and B4-N04/N09 on the frozen source and actual deployment. |
| Actual capability/local agreement/join, Fabric-authorized weakening, and older-binary refusal (negative 10–11) | B.1 resolves the earlier capability implementation and binary provenance gaps in its bounded scope. |
| Clone/restart downgrade, native listener and outbound constructors, and shared-listener coverage (negative 13–14) | B.2 resolves the earlier peer/orderer lifecycle and native transport gaps for the exercised paths. B.4 tracks combined service publication and full endpoint attribution separately. |
| Strict CCAAS, strict admin and private key distribution (negative 12) | B.3 supplies native service and admin evidence plus package validation. Pass 3 accepted the deployed package and endpoint mismatch evidence. The supervisor’s failed-readiness decision remains open. |
| Peer snapshot provenance | The separate [PQ4.0E development decision](pq4.0e-development-decision.md) accepts the controlled provisioning boundary. This evidence applies to bounded provenance. |
| Baseline Raft rollback characterization | The historical panic remains a historical observation. Complete trusted-host rollback is outside the claim. B4-R06 separately requires authenticated fresh replay and checks for incorrect readiness. |
| Full CI and independent review | The review revision passed Verify Build and PQ3. Independent review is pending. Prior masked, skipped, canceled and failed attempts retain their original status. |

## Claim and limits

The required profile is `pactway-pq-tls-v1`: TLS 1.3, X25519MLKEM768, verified ML-DSA-65 leaves, required mutual TLS, ordinary X.509 path, hostname, validity and usage checks, and refusal of resumption or weaker profiles. Trusted Linux service management, credential storage and enrollment provisioning are in scope.

The decision excludes privileged-host compromise, complete trusted-host rollback, universal protection against competing unmanaged startup without enrollment evidence, quantum-resistant CA or intermediate signatures, protected SmartBFT activation, arbitrary external clients or SDKs, and production certification. Acceptance of B.1–B.3 stays bounded to their documented reviews. PQ4.1 remains unauthorized.
