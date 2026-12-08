# PQ4.2 gap analysis: authenticated channel binding and downgrade prevention

## Administrative baseline

PQ4.2 starts from merged `main` commit
`5cac821a67e67ba3ee0d6b0d8306ec0de60f74b7`, tree
`3c5b414c5381d9ca07d1603e23e390ae24c2fdb8`. That merge contains PR #24
head `1f84c0617305d8e698c1979a0aefd21a96368ee0`, with the same tree, and the
previously accepted PQ4.0B.4 and F02 implementations.

The owner authorized bounded PQ4.2 engineering continuation, but the accessible
record does not contain a separately authenticated independent PQ4.1 approval.
The final PR #24 technical review explicitly requested such a distinct decision
and said not to authorize PQ4.2 from the author-account comment. This audit
therefore describes PQ4.1 as merged and technically supported for continuation;
it preserves `PQ41-F01` and does not claim independent PQ4.1 acceptance.

## Governing requirement

The required guarantee is:

> Add a distinct versioned transport capability, authenticated channel/update
> checks, local-policy agreement and downgrade rejection.

The existing B.1, C, D and E controls already implement most of that guarantee.
The PQ4.2 audit did not add or redesign a capability, policy authority,
activation journal or coordinator.

The audit found one blocking assurance gap. The authenticated policy contains a
channel configuration sequence and digest, the checkpoint authenticates that
policy, and the state directory pins an exact genesis block identity. None of
those records carries an authenticated, per-channel classification that
distinguishes:

- a newly protected channel, which must contain
  `PactwayPQTransportV1` at authentic genesis; from
- a historically protected PQ4.0E channel, whose original baseline genesis is
  intentionally grandfathered.

The peer, orderer, snapshot and recovery validators therefore accept either
genesis capability state when the channel is present in the authenticated
policy. This preserves the legacy case but does not enforce the fresh-genesis
requirement for newly provisioned protected channels.

## Requirement matrix

| Requirement | Implementation | Existing evidence | Coverage | Assessment | Security gap | Required action | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1. Fresh-genesis capability selection | `PactwayPQTransportV1` is defined in [`common/capabilities/channel.go`](../../common/capabilities/channel.go). Peer/orderer reject an unmanaged capability genesis in [`core/peer/peer.go`](../../core/peer/peer.go) and [`orderer/common/multichannel/registrar.go`](../../orderer/common/multichannel/registrar.go). `Channel.AuthorizeGenesis` in [`activation/orderer.go`](../../internal/pkg/pqtransport/activation/orderer.go) authenticates the exact genesis anchor and matching signed policy, but not the fresh/legacy class. | `TestPQ40B1AuthenticatedFreshGenesis`, `TestPQ40B1ManagedPeerRestart`, `TestPQ40B1ManagedOrdererRestart`, and the real-capability B.1 acceptance. | Component and native process | **Partial / blocking** | A valid authenticated policy and exact baseline genesis can establish a new protected binding exactly as an intended PQ4.0E legacy binding. No signed record says that a baseline genesis is grandfathered rather than newly protected. | Prepare a minimal separate remediation that adds an authenticated, monotonic per-channel genesis class and enforces capability presence for the fresh class while retaining explicit legacy bindings. Do not alter the accepted mechanism inside this PQ4.2 PR. | Every newly protected channel demonstrably requires the real capability at authentic block 0, while only separately authenticated legacy bindings may omit it. |
| 2. Permanent capability retention | [`Bundle.ValidateNew`](../../common/channelconfig/bundle.go) rejects any change in `PQTransportRequired`. Peer and orderer protected activation call `verifyFabric` before commit; recovery compares authentic genesis capability state with current committed config. | `TestPQ40B1TransportCapabilityIsGenesisOnly`, `TestPQ40B1OrdererRejectsFabricAuthorizedCapabilityChanges`, `TestPQ40B1RecoveryQuarantinesRemovedCapability`, B.1 native restart evidence. | Component and native process | **Implemented** | No gap found for a channel once its authentic genesis capability state is selected. | Reuse; add PQ4.2 attribution rather than duplicate controls. | Removal, addition after baseline genesis, or replacement/unsupported capability selection is rejected before protected activation. |
| 3. Unsupported capability and binary refusal | Channel-provider recognition and supported-capability validation reject unknown capabilities. Managed channels also require authenticated enrollment. Baseline process tests refuse capability-bearing channels. | `TestPQ40B2BaselineListenerRejectsCapabilityChannels`; `integration/msp/pq4_capability_feasibility_test.go` tests `PactwayPQTransportV1` against pinned older Pactway and verified upstream peer/orderer executables. PQ4.0B.1/PQ4.1 exact-head run records. | Actual peer/orderer process; historical binaries identified by environment-provided revision/hash | **Implemented with bounded scope** | The unknown-name feasibility test is not treated as proof of the approved capability. No arbitrary historical CLI/SDK coverage is claimed. | Reuse and preserve exact executable revisions/hashes in final review evidence. | The actual approved capability is refused by exact identified unsupported peer/orderer binaries and unmanaged baseline processes. |
| 4. Authenticated channel identity | `Policy.Authenticate` binds network/node, policy version and digest. `Channel.config` requires the envelope's `ChannelId`; `TransitionDocument` independently binds network, node and channel. | `TestAuthenticate`; wrong-network/wrong-channel peer activation cases; `TestNodeSpecificAuthorizationDoesNotCrossNodes`; PQ4.0E provenance/join tests. | Component; native process for managed fixtures | **Implemented** | No channel-identity substitution gap found. | Reuse and retain the test selectors. | A policy or transition cannot be reused by another channel, node or network. |
| 5. Local policy/checkpoint agreement | [`Store.AuthenticateRegistry`](../../internal/pkg/pqtransport/activation/store.go) authenticates checkpointed policy with the provisioned signer, network and node and rejects unbound durable records. `Channel.match` requires exact current sequence/digest. Recovery separately verifies the committed block and exact authenticated genesis anchor. | `TestAuthenticate`, registry tests, `TestPQ40B1AuthenticatedFreshGenesis`, managed policy-conflict and restart fixtures, B.4 source/evidence. | Component and native process | **Implemented for identified bindings** | The agreement is exact, but it cannot classify an authenticated baseline genesis as legacy versus fresh. | Reuse the exact-match controls; closure of requirement 1 must add the authenticated genesis class. | Checkpoint, policy, channel ID, sequence and config digest agree with actual committed config and authentic genesis evidence. |
| 6. Fabric configuration authorization | `Channel.verifyFabric` first runs the prior bundle's `ConfigtxValidator().Validate`, then `Bundle.ValidateNew`, then the peer/orderer resource validator. | Missing-Fabric-signature activation cases; orderer proposal/update tests; B.1 Fabric-authorized capability-change rejection. | Component and native process | **Implemented** | No operator signature can substitute for Fabric policy. | Reuse; cite the actual rejection boundary. | Fabric-invalid changes do not enter native config commit, even with valid local authorization. |
| 7. Independent operator authorization | `Channel.verifyOperator` authenticates the previous policy, matches the committed previous configuration, verifies the separately signed transition and replacement policy, checks the proposed checkpoint and matches the next config. Staged peer and orderer paths load approval only from operator-protected state. | `TestVerifyOperatorTransition`, peer activation cases for missing/invalid/skipped/wrong operator authorization, `PrepareOrdererProposal`, B.2/B.4 native update cases. | Component and native process | **Implemented** | No Fabric-valid protected update can activate without the exact independently signed transition. | Reuse; add a PQ4.2 attribution row. | Missing or invalid operator authorization leaves the protected generation closed/quarantined and does not publish it. |
| 8. Configuration sequence and digest progression | `VerifyOperatorTransition` requires policy version and channel sequence to advance by exactly one, binds previous policy digest, next policy digest and deterministic config digest, and refuses unrelated binding changes. `apply` also binds the native successor block to the ledger tip. | `TestVerifyOperatorTransition` replay/wrong-checkpoint/skipped-sequence/digest cases; orderer replay; peer committed-without-preparation recovery. | Component and native process | **Implemented** | No sequence/digest progression defect found. Complete rollback of all operator-protected host state remains outside the threat model. | Reuse and preserve bounded-host rollback statement. | Stale, duplicated, reordered or replayed authorizations cannot create an accepted generation. |
| 9. Multi-channel isolation | `VerifyOperatorTransition` requires unchanged bindings for every non-target channel. The activation store has one serialized journal and channel-specific quorum gates; shared transport publication is coordinated separately. | Unrelated-binding test in `transition_test.go`; mixed protected/baseline peer publication tests; `TestPQ40B2ManagedConcurrentMixedTransportUpdates`. | Component and native process | **Implemented** | Failure classification still requires distinction between a channel quarantine and node-wide policy/checkpoint failure. Existing code does that at `quarantine` versus `quarantineNode`. | Reuse; record the exact failure-owner classification. | A transition cannot mutate another binding; unrelated baseline work cannot weaken the shared protected listener. |
| 10. Partial commit and restart recovery | Activation writes `PREPARED`, fences/closes admission, marks `COMMIT_PENDING`, invokes native commit, verifies actual committed config, syncs state, advances checkpoint, publishes, marks `ACTIVE` and opens admission. Recovery reconciles journal, ledger, policy and checkpoint. | PQ4.0C activation tests; peer/orderer uncertain-commit tests; `TestPQ40D...`; `TestPQ40B4ManagedStaleQuorumRead`; managed restart and F02 VM evidence. | Component, native process and VM | **Implemented within the stated host model** | No new recovery gap identified. Complete trusted-host rollback is excluded. | Reuse; retain exact fault and attempt identities. | Any interruption remains closed/quarantined until actual ledger, transition, checkpoint and journal state reconcile. |
| 11. Baseline and legacy protected compatibility | Unmanaged channels retain normal Fabric startup. PQ4.0E protected fixtures intentionally use baseline genesis and still recover under signed enrollment/checkpoint state. Capability-bearing channels cannot be used without managed protection. | `TestPQ40EManagedPeerRestart`, `TestPQ40EManagedOrdererRestart`, `TestPQ40EMixed...`, `TestPQ40B2BaselineListenerRejectsCapabilityChannels`, PQ3 and baseline Raft/SmartBFT acceptance. | Component, native process and VM | **Partial / blocking** | Current state supports legacy and baseline behavior but lacks an authenticated distinction between a legacy protected baseline channel and an unrelated/fresh baseline channel selected by a new policy. | Close with the requirement-1 remediation. Do not migrate or weaken legacy channels. | Explicit legacy bindings continue unchanged; independently authorized baseline channels remain baseline; newly protected channels cannot use the legacy exemption. |
| 12. Shared transport floor and downgrade prevention | Managed peer/orderer choose one authenticated node transport policy. Protected and baseline publication coordination fences shared transport workers and publishes only after durable commit/checkpoint. Strict profile selection is fixed to `pactway-pq-tls-v1`. | B.2 mixed update/strict handshake tests, `TestPQ40B2ManagedConcurrentMixedTransportUpdates`, `TestPQ40B4ManagedStaleQuorumRead`, B.3 and F02 strict endpoint evidence. | Component, native process and VM | **Implemented** | No listener-floor downgrade found. Protected SmartBFT, arbitrary clients and whole-chain PQ certification remain excluded. | Reuse. | Baseline operation on a shared listener cannot create a weaker handshake path; strict connections remain available after successful recovery. |

## PQ42 invariant assessment

| Invariant | Proposed assessment | Basis |
| --- | --- | --- |
| PQ42-I01 Genesis binding | **MISSING** | Positive capability genesis is exercised, but no authenticated fresh/legacy class enforces the inverse: a newly protected baseline genesis cannot be provisioned. |
| PQ42-I02 Capability immutability | Implemented | Bundle validation and native peer/orderer/recovery checks reject later add/remove/replacement. |
| PQ42-I03 Fabric authorization | Implemented | `verifyFabric` runs before operator lookup and native commit. |
| PQ42-I04 Independent operator authorization | Implemented | Exact separately signed transition and replacement policy are required before protected activation. |
| PQ42-I05 Exact binding agreement | Implemented after exclusion of the unclassified genesis class | Network/node/channel/sequence/digest/checkpoint matching is present. |
| PQ42-I06 Monotonic progression | Implemented | Version, sequence, digest and block-order checks refuse replay/skip/rollback within the supported host freshness model. |
| PQ42-I07 Durable activation | Implemented | Journal, admission fence, commit verification, durable checkpoint and publication/recovery ordering are present. |
| PQ42-I08 Multi-channel isolation | Implemented | Operator verification forbids unrelated policy binding mutations; shared transport coordination preserves listener floor. |
| PQ42-I09 Unsupported software refusal | Implemented in bounded peer/orderer scope | Actual real-capability older/upstream process evidence; no arbitrary CLI/SDK claim. |
| PQ42-I10 Recovery and baseline continuity | Partial, blocked by I01 | Authorized recovery and baseline/legacy behavior exist, but an unrelated baseline genesis lacks authenticated exclusion from the legacy class. |

## Positive cases

| Case | Proposed status | Evidence / remaining criterion |
| --- | --- | --- |
| PQ42-P01 Fresh protected channel | Partial | B.1/B.2 prove a capability-bearing genesis can operate through authenticated policy and strict serving. I01 is not proven in the inverse because capability-less genesis is also provisionable as protected. |
| PQ42-P02 Authorized configuration update | Implemented / evidence reuse | Peer/orderer activation and managed mixed-update fixtures cover dual authorization, pre-commit fence, commit, checkpoint and publication. |
| PQ42-P03 Three-orderer agreement | Implemented / evidence reuse | `TestPQ40B2ManagedThreeOrderers` and B.4 stale-read test cover identical committed configuration across three Raft orderers. |
| PQ42-P04 Protected and baseline channels | Implemented | Mixed-listener fixtures preserve strict shared transport while allowing an authorized baseline channel. |
| PQ42-P05 Restart after authorized transition | Implemented | Managed peer/orderer restart, publication failure, B.4 and F02 evidence reconnect the approved checkpoint and committed config. |
| PQ42-P06 Legacy protected compatibility | Implemented at runtime; classification incomplete | PQ4.0E tests intentionally provision baseline genesis and recover it, but there is no authenticated marker restricting that exemption to historical channels. |

## Negative cases

| Case | Proposed status | Evidence / limitation |
| --- | --- | --- |
| PQ42-N01 Capability removed | Implemented | Bundle and orderer/recovery tests reject removal. |
| PQ42-N02 Late capability introduction | Implemented | Genesis-only bundle validation rejects adding capability to an existing baseline channel. |
| PQ42-N03 Unsupported software | Implemented in bounded scope | Real `PactwayPQTransportV1` older/upstream peer/orderer process evidence; exact binaries and revisions required. |
| PQ42-N04 Fabric-valid, operator-invalid | Implemented | Missing/invalid/stale operator authorization quarantines before protected publication. |
| PQ42-N05 Operator-valid, Fabric-invalid | Implemented | Configtx validation occurs before local authorization/native commit. |
| PQ42-N06 Wrong identity | Implemented | Policy and transition tests reject wrong network, node, channel, sequence and digest. |
| PQ42-N07 Replay or rollback | Implemented within supported host boundary | Previous/new policy/version/digest and journal checks reject replay; complete trusted-host rollback is excluded. |
| PQ42-N08 Interrupted commit | Implemented | Peer/orderer uncertain-commit and crash tests keep admission closed and recover ledger/checkpoint. |
| PQ42-N09 Interrupted checkpoint publication | Implemented | Checkpoint/publication fault tests retain closed/quarantined admission until reconciliation. |
| PQ42-N10 Conflicting ledger | Implemented | Recovery checks committed block identity/config versus journal/checkpoint and refuses conflicting state. |
| PQ42-N11 Cross-channel mutation | Implemented | Operator-transition verifier rejects unrelated binding changes. |
| PQ42-N12 Weaker shared transport | Implemented | Managed mixed fixtures and B.2/B.3 strict TLS observations reject weak shared-listener paths. |
| PQ42-N13 Unsupported/conflicting capability version | Implemented for capability/config parser; native scope explicit | Unknown/conflicting values are unsupported; only the exact approved capability is used to claim older-binary refusal. |

## Required remediation boundary

The missing fresh/legacy classification is a property of signed channel
provisioning and protected genesis admission, not of the TLS transport or Raft
implementation. A remediation must:

1. make the class a separately authenticated, per-channel, immutable part of
   protected bootstrap/provisioning state;
2. require `PactwayPQTransportV1` for every `fresh` class at block 0;
3. require explicit, independently approved evidence for every `legacy` class;
4. bind the class through checkpoint/journal recovery, peer/orderer join and
   snapshot restoration;
5. reject attempts to relabel a fresh capability channel as legacy or a legacy
   binding as a new exemption; and
6. preserve currently accepted PQ4.0E enrolled channels without adding a silent
   migration or capability fallback.

Because this changes an accepted policy/provisioning trust boundary, the
minimal production fix requires a separately reviewed remediation proposal.
PQ4.2 must not silently implement it.

## Completion assessment

**Disposition B — PQ4.2 incomplete.**

Nine invariants have adequate existing bounded implementation evidence.
PQ42-I01 is not established, and PQ42-I10 remains partial because an unrelated
capability-less baseline genesis cannot be distinguished from an explicitly
authorized historical protected genesis. No exact genesis-boundary claim can
be made until a reviewed authenticated fresh/legacy classification exists.

