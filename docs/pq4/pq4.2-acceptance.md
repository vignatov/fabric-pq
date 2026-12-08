# PQ4.2 acceptance: authenticated channel binding and downgrade prevention

## Proposed disposition

**Disposition B — PQ4.2 incomplete.**

The audit and existing tests establish the capability update rule, dual
authorization, exact config identity, replay resistance, durable activation,
recovery, multi-channel isolation, shared strict transport and bounded
unsupported-binary refusal. They do not establish PQ42-I01.

The current signed state can bind a capability-less genesis to the strict
profile. That is required for an existing PQ4.0E protected channel, but no
authenticated per-channel value distinguishes such a legacy channel from an
unrelated baseline genesis newly selected for protection. The mandatory
fresh-genesis capability requirement therefore remains unproved.

This is the implementation team's proposed technical assessment. It is not
an independent reviewer decision, GitHub approval or milestone acceptance.

## Baseline and environment

| Property | Value |
| --- | --- |
| Repository | `vignatov/fabric-pq` |
| PQ4.1 merge | `5cac821a67e67ba3ee0d6b0d8306ec0de60f74b7` |
| PQ4.1 PR head | `1f84c0617305d8e698c1979a0aefd21a96368ee0` |
| Shared tree | `3c5b414c5381d9ca07d1603e23e390ae24c2fdb8` |
| Required execution platform | Ubuntu 24.04 |
| Required toolchain | Go 1.27.4, vendored, `GOFIPS140=off` |
| Production code changes in this assessment | None |
| Independent PQ4.1 approval | Not recorded; owner-authorized bounded continuation only |
| PQ41 approval-provenance limitation | `PQ41-F01` remains open |

The implementation workspace is Windows and does not contain a Go executable,
so this source-evidence preparation did not run or relabel local Go tests.
The mandatory Ubuntu/Go 1.27.4 exact-head runs must be the PQ4.2 PR/branch
workflows. Existing PQ4.1/B.4 artifacts are referenced only at their immutable
source revisions.

## Reused evidence

| Boundary | Existing attributable evidence |
| --- | --- |
| Distinct capability and update immutability | `TestPQ40B1TransportCapabilityIsGenesisOnly`, `TestPQ40B1OrdererRejectsFabricAuthorizedCapabilityChanges`, `TestPQ40B1RecoveryQuarantinesRemovedCapability` |
| Fresh positive capability genesis | `TestPQ40B1AuthenticatedFreshGenesis`, `TestPQ40B1ManagedPeerRestart`, `TestPQ40B1ManagedOrdererRestart` |
| Policy and transition identity | `TestAuthenticate`, `TestVerifyOperatorTransition`, `TestNodeSpecificAuthorizationDoesNotCrossNodes` |
| Dual authorization and quarantine | PQ4.0C peer/orderer activation cases for missing/invalid Fabric and operator approval |
| Durable activation and faults | peer/orderer uncertain commit, checkpoint failure, crash recovery and transport fence tests |
| Three-orderer/Raft recovery | `TestPQ40B2ManagedThreeOrderers`, `TestPQ40B4ManagedStaleQuorumRead`, PQ4.0D replay and follower tests |
| Baseline and mixed listener | `TestPQ40B2BaselineListenerRejectsCapabilityChannels`, `TestPQ40B2ManagedConcurrentMixedTransportUpdates` |
| Legacy protected behavior | `TestPQ40EManagedPeerRestart`, `TestPQ40EManagedOrdererRestart` and PQ4.0E protected lifecycle/join tests |
| Unsupported historical peer/orderer | Real `PactwayPQTransportV1` cases in `integration/msp/pq4_capability_feasibility_test.go` for identified older Pactway and upstream executables |
| Prior exact-head regression | PQ4.1 final PR head Verify Build runs 47945385754/47945394146 and PQ3 runs 47945385736/47945393321, all recorded as attempt 1 at their existing revisions |

The immutable cross-milestone source/evidence identities, executable hashes and
scope limitations remain in
[pq4.0b4-evidence-matrix.json](pq4.0b4-evidence-matrix.json) and
[pq4.1-acceptance.md](pq4.1-acceptance.md).

## Positive cases

| Case | Result | Observable basis and blocker |
| --- | --- | --- |
| PQ42-P01 Fresh protected channel | PARTIAL | Native fixtures demonstrate a valid real-capability genesis and strict protected serving. The inverse failure case — a newly provisioned protected baseline genesis must be refused — is not represented by authenticated legacy/fresh state. |
| PQ42-P02 Authorized configuration update | OBSERVED / REUSED | Peer/orderer activation tests show Fabric and operator approval, admission fence, native commit, checkpoint and publication. |
| PQ42-P03 Three-orderer agreement | OBSERVED / REUSED | Managed three-orderer and B.4 replay evidence serve the same resulting committed blocks over strict TLS. |
| PQ42-P04 Protected and baseline channels | OBSERVED / REUSED | Mixed fixtures retain strict shared-listener behavior for the protected/baseline topology. |
| PQ42-P05 Restart after authorized transition | OBSERVED / REUSED | Managed peer/orderer, transport publication and F02 evidence reconcile and recover approved state. |
| PQ42-P06 Legacy protected compatibility | OBSERVED; BOUNDARY INCOMPLETE | PQ4.0E baseline-genesis fixtures recover under signed protected state. Runtime state does not authenticate why the channel is legacy. |

## Negative cases

| Case | Result | Observable basis and blocker |
| --- | --- | --- |
| PQ42-N01 Capability removed | PASS / REUSED | Fabric-authorized removal and recovery conflict are rejected/quarantined. |
| PQ42-N02 Late capability introduction | PASS / REUSED | `Bundle.ValidateNew` rejects a post-genesis add. |
| PQ42-N03 Unsupported capability software | PASS / BOUNDED | Exact identified older/upstream peer/orderer binaries reject the actual approved capability. |
| PQ42-N04 Fabric-valid, operator-invalid | PASS / REUSED | Missing, invalid and stale local authorization prevents protected activation. |
| PQ42-N05 Operator-valid, Fabric-invalid | PASS / REUSED | Fabric authorization fails before the operator stage/native commit. |
| PQ42-N06 Wrong identity | PASS / REUSED | Wrong network/node/channel/sequence/digest cases fail. |
| PQ42-N07 Replay or rollback | PASS / BOUNDED | Stale/replayed transition state is rejected; complete trusted-host rollback is excluded. |
| PQ42-N08 Interrupted commit | PASS / REUSED | Uncertain commit tests recover exact ledger outcome and keep admission closed. |
| PQ42-N09 Interrupted checkpoint publication | PASS / REUSED | Fault/restart cases avoid premature protected publication. |
| PQ42-N10 Conflicting ledger | PASS / REUSED | Ledger/journal/checkpoint mismatch refuses or quarantines. |
| PQ42-N11 Cross-channel mutation | PASS / REUSED | Transition verification rejects unrelated binding changes. |
| PQ42-N12 Weaker shared transport | PASS / REUSED | Mixed-node strict probes refuse weak TLS and preserve strict protected traffic. |
| PQ42-N13 Unsupported/conflicting version | PASS / BOUNDED | Capability provider rejects unknown/conflicting values; an unknown test name is not used as real-capability binary proof. |

## Invariant closure

| Invariant | Proposed technical result |
| --- | --- |
| PQ42-I01 Genesis binding | **FAIL / MISSING** |
| PQ42-I02 Capability immutability | PASS, bounded to the selected authentic genesis |
| PQ42-I03 Fabric authorization | PASS |
| PQ42-I04 Independent operator authorization | PASS |
| PQ42-I05 Exact binding agreement | PASS for policy/config values; I01 separately owns genesis class |
| PQ42-I06 Monotonic progression | PASS within supported freshness model |
| PQ42-I07 Durable activation | PASS |
| PQ42-I08 Multi-channel isolation | PASS |
| PQ42-I09 Unsupported software refusal | PASS for exact peer/orderer evidence |
| PQ42-I10 Recovery and baseline continuity | PARTIAL; unclassified legacy exemption blocks closure |

## Exact-head validation requirements

The PQ4.2 draft PR must not be marked ready until the separately reviewed
genesis classification remediation is available. After that, the final PR
head must execute and retain:

1. explicit PQ4.2 capability/genesis and remediation tests;
2. race-enabled policy, transition, journal and fence tests;
3. B.1 real-capability and unsupported-binary checks;
4. B.2 strict transport and mixed-channel lifecycle;
5. B.3 CCAAS and administration;
6. B.4 native cross-milestone acceptance;
7. F02 supervisor acceptance and VM evidence;
8. PQ4.0C activation, PQ4.0D Raft quarantine/replay and PQ4.0E recovery;
9. accepted PQ4.1 regressions;
10. PQ3 isolated acceptance;
11. baseline Raft and SmartBFT compatibility;
12. private-data integration; and
13. full Verify Build.

Final run IDs, job/attempt IDs, exact selectors, exit codes and executable
hashes must be recorded in the draft PR description. A retry cannot erase the
earlier attempt.

## Independent review checklist

The independent reviewer must still determine whether:

1. the required capability originates from authentic genesis for every fresh
   protected channel;
2. the signed state can distinguish and bind an explicit legacy exception;
3. Fabric policy cannot add/remove the capability;
4. local policy agrees with the committed channel identity, sequence and
   digest;
5. Fabric and operator authorization are both mandatory;
6. versions cannot be replayed or weakened;
7. an unrelated transition cannot change another channel;
8. commit/recovery/publication cannot expose an unauthorized generation;
9. baseline compatibility cannot create a protected downgrade;
10. unsupported executable behavior is attributable to exact process
    revisions/hashes.

## Completion decision

PQ4.2 is **INCOMPLETE**. The only blocking technical property is the lack of
authenticated fresh/legacy genesis classification, tracked as `PQ42-F01`.
PQ4.3 must remain blocked. This assessment does not narrow the requirement and
does not convert reused prior evidence into independent acceptance.
