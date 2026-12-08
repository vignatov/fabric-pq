# PQ4.2 acceptance: authenticated channel binding and downgrade prevention

## Proposed integrated disposition

**Technically complete — pending final independent PQ4.2 acceptance.**

The audit and existing tests establish the capability update rule, dual
authorization, exact config identity, replay resistance, durable activation,
recovery, multi-channel isolation, shared strict transport and bounded
unsupported-binary refusal. The independently reviewed PR #26 remediation adds
and accepts the previously missing `PQ42-I01` genesis-classification property.

A protected capability-less genesis is now accepted only through an exact
signed, frozen legacy-roster entry. A fresh protected baseline genesis fails
closed. Historical age is not cryptographically proved by the signature; a
real deployment must separately approve and retain its historical cohort and
cutover identity.

This is the implementation team's proposed technical assessment. PQ42-F01 has
an independent acceptance decision; final PQ4.2 milestone acceptance remains
separate and must address `PQ41-F01`.

## Baseline and environment

| Property | Value |
| --- | --- |
| Repository | `vignatov/fabric-pq` |
| PQ4.1 merge | `5cac821a67e67ba3ee0d6b0d8306ec0de60f74b7` |
| PQ4.1 PR head | `1f84c0617305d8e698c1979a0aefd21a96368ee0` |
| Shared tree | `3c5b414c5381d9ca07d1603e23e390ae24c2fdb8` |
| Accepted F01 PR head | `115c242b0342e4b3b8d30dec93bd57dc464530ef` |
| Accepted F01 tree | `76a1d82252444e24d4b267870ad32dc4e7651220` |
| PR #26 merge | `1f5be3951f724a33144be83382e734aaa1f99f92` |
| Required execution platform | Ubuntu 24.04 |
| Required toolchain | Go 1.27.4, vendored, `GOFIPS140=off` |
| Production code changes in this assessment | Authenticated fresh/legacy classification from merged PR #26 |
| Independent PQ4.1 approval | Not recorded; owner-authorized bounded continuation only |
| PQ41 approval-provenance limitation | `PQ41-F01` remains open |

Focused integrated tests run in Ubuntu 24.04 through WSL with Go 1.27.4 and
`GOFIPS140=off`. The PR #25 exact-head hosted workflow remains the final
attribution source. Existing PQ4.1/B.4 artifacts are referenced only at their
immutable source revisions.

## Reused evidence

| Boundary | Existing attributable evidence |
| --- | --- |
| Distinct capability and update immutability | `TestPQ40B1TransportCapabilityIsGenesisOnly`, `TestPQ40B1OrdererRejectsFabricAuthorizedCapabilityChanges`, `TestPQ40B1RecoveryQuarantinesRemovedCapability` |
| Fresh positive capability genesis | `TestPQ40B1AuthenticatedFreshGenesis`, `TestPQ40B1ManagedPeerRestart`, `TestPQ40B1ManagedOrdererRestart` |
| Authenticated fresh/legacy classification | `TestPQ42F01FreshProtectedGenesisRequiresCapability`, `TestPQ42F01AuthenticatedLegacyGenesisSurvivesRestart`, `TestPQ42F01JournalCheckpointConflictDoesNotLockClassification`, `TestPQ42F01CommitPendingRecoveryLocksAfterCheckpointValidation` |
| Native classification refusal/legacy restart | `PQ42F01-N01-unclassified-baseline-genesis` peer/orderer subcases and signed PQ4.0E managed restarts |
| Accepted F01 exact-head validation | PR #26 push/PR Verify Build runs 48064623605/48064637550 passed 24/24, and push/PR PQ3 runs 48064623421/48064637337 passed; [final acceptance](https://github.com/vignatov/fabric-pq/pull/26#issuecomment-7520562002) records the reviewed disposition. |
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
| PQ42-P01 Fresh protected channel | PASS | Real-capability positive operation passes, and component/native F01 cases reject a newly protected capability-less genesis before activation. |
| PQ42-P02 Authorized configuration update | OBSERVED / REUSED | Peer/orderer activation tests show Fabric and operator approval, admission fence, native commit, checkpoint and publication. |
| PQ42-P03 Three-orderer agreement | OBSERVED / REUSED | Managed three-orderer and B.4 replay evidence serve the same resulting committed blocks over strict TLS. |
| PQ42-P04 Protected and baseline channels | OBSERVED / REUSED | Mixed fixtures retain strict shared-listener behavior for the protected/baseline topology. |
| PQ42-P05 Restart after authorized transition | OBSERVED / REUSED | Managed peer/orderer, transport publication and F02 evidence reconcile and recover approved state. |
| PQ42-P06 Legacy protected compatibility | PASS WITH HISTORICAL-APPROVAL BOUNDARY | Exact signed legacy-roster fixtures recover in component and native managed peer/orderer tests; missing, wrong and reclassified entries fail closed. A real cohort still requires external cutover approval. |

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
| PQ42-I01 Genesis binding | PASS; independently reviewed and accepted in PR #26 |
| PQ42-I02 Capability immutability | PASS, bounded to the selected authentic genesis |
| PQ42-I03 Fabric authorization | PASS |
| PQ42-I04 Independent operator authorization | PASS |
| PQ42-I05 Exact binding agreement | PASS for policy/config values and authenticated fresh/legacy class |
| PQ42-I06 Monotonic progression | PASS within supported freshness model |
| PQ42-I07 Durable activation | PASS |
| PQ42-I08 Multi-channel isolation | PASS |
| PQ42-I09 Unsupported software refusal | PASS for exact peer/orderer evidence |
| PQ42-I10 Recovery and baseline continuity | PASS with explicit historical-cohort limitation |

## Exact-head validation requirements

PR #26 exact-head evidence is integrated and accepted. The PR #25 final
integrated head must execute and retain:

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

Push and PR integrated Verify Build completed 24/24, and both PQ3 workflows
passed. Their exact run/job/attempt identities and retained artifacts are
recorded in the PR #25 body.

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

PQ4.2 is **technically complete within the documented boundary**. `PQ42-F01`
is independently accepted and merged; the integrated PR awaits final PQ4.2
review. `PQ41-F01` remains an inherited administrative approval-provenance
limitation, and the external historical-cohort approval remains deployment
evidence. PQ4.3 stays blocked until independent final PQ4.2 acceptance.
