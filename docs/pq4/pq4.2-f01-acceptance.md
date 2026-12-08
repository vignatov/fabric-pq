# PQ42-F01 acceptance: authenticated fresh and legacy genesis classification

## Independent technical disposition

The remediation implementation closes the source-level `PQ42-F01` gap.
Independent technical acceptance was recorded for PR #26 final head
`115c242b0342e4b3b8d30dec93bd57dc464530ef`, tree
`76a1d82252444e24d4b267870ad32dc4e7651220`, and PR #26 merged into `main` as
`1f5be3951f724a33144be83382e734aaa1f99f92`.
[Final acceptance note](https://github.com/vignatov/fabric-pq/pull/26#issuecomment-7520562002)

No new trust root, policy schema, activation coordinator or consensus path was
introduced. Fresh protected channels are accepted only with
`PactwayPQTransportV1`. A capability-less channel is accepted only through an
exact independently signed legacy roster entry, and the roster identity is
frozen in protected activation state at first authentic genesis verification.

## Environment and source

| Property | Value |
| --- | --- |
| Base | merged `main` `5cac821a67e67ba3ee0d6b0d8306ec0de60f74b7`, tree `3c5b414c5381d9ca07d1603e23e390ae24c2fdb8` |
| Implementation platform | Ubuntu 24.04 / Linux-amd64 through WSL for focused validation; final CI is hosted Ubuntu 24.04 |
| Go | 1.27.4, vendored, `GOFIPS140=off` |
| F01 PR | #26, independently reviewed, accepted and merged |
| Integrated PQ4.2 PR | #25, updated from merged PR #26 and retained in draft for final milestone review |
| Production design | [pq4.2-f01-design.md](pq4.2-f01-design.md) |

Final-head GitHub workflow/run/job/attempt/artifact identities, binary hashes,
classification fingerprints and the exact source commit/tree are recorded in
the merged F01 PR description. Superseded, canceled and retried
attempts are retained separately.

## Implemented controls

1. The signed enrollment manifest optionally pins a `LegacyAllowlist` path and
   digest.
2. The existing provisioner ML-DSA-65 authority signs the
   `fabric-pq/legacy-genesis-roster/v1` envelope.
3. Each roster entry binds network, node, channel, exact genesis hash,
   authenticated migration checkpoint version/digest, class, cutover ID and
   roster version.
4. The roster is rejected unless it matches enrollment identity, all entries
   are policy-bound, its provisioning key is independent of the
   policy/checkpoint signer, and its file is outside protected runtime state.
5. The activation store rejects a changed roster/cutover on restart and writes
   a fresh-only lock for nodes with no historical exception, only after
   authenticated genesis/config/policy validation succeeds and before protected
   transport publication.
6. Peer and orderer reject fresh capability-less configuration before initial
   ledger creation; exact block/hash classification is checked before
   activation.
7. Join, snapshot, managed startup and recovery reuse the same controller
   classification check.
8. Existing Fabric/operator authorization, capability immutability, journal,
   checkpoint and transport mechanisms are unchanged.

## Positive cases

| Case | Result | Observable evidence |
| --- | --- | --- |
| F01-P01 Fresh protected genesis | PASS | `TestPQ42F01FreshProtectedGenesisRequiresCapability` accepts exact capability genesis without a roster. Existing B.1 managed peer/orderer restart tests pass with the real capability. |
| F01-P02 Approved legacy genesis | PASS | `TestPQ42F01AuthenticatedLegacyGenesisSurvivesRestart` verifies an exact signed roster and baseline block. |
| F01-P03 Legacy managed restart | PASS | `TestPQ40EManagedPeerRestart` and `TestPQ40EManagedOrdererRestart` now use signed legacy evidence and recover. |
| F01-P04 Authorized update preserves class | PASS | `TestPQ42F01AuthorizedUpdatePreservesClassification` covers fresh and explicitly classified legacy successor config blocks. |

## Negative cases

| Case | Result | Observable evidence |
| --- | --- | --- |
| F01-N01 Newly protected baseline without capability | PASS | Component test and native `PQ42F01-N01-unclassified-baseline-genesis` peer/orderer subcases reject the real baseline channel. Peer is rejected before ledger creation; orderer refuses protected channel startup. |
| F01-N02 Missing/unapproved exception | PASS | Unclassified baseline, wrong provisioning-authority signature and valid signatures from the reused policy key are rejected. `TestPQ42F01LegacyExceptionRequiresIndependentPolicySigner` exercises the same-key case without snapshot authority. |
| F01-N03 Wrong network/node/channel/genesis | PASS | `TestPQ42F01LegacyExceptionRejectsWrongIdentityOrCheckpoint` rejects each mismatch. |
| F01-N04 Post-cutover addition/reclassification | PASS | `TestPQ42F01LegacyCutoverCannotBeReclassified` rejects changed cutover and adding a roster to an established fresh-only node. |
| F01-N05 Replay/stale classification | PASS | Stale checkpoint evidence is rejected at first durable cutover; existing replay/rollback tests remain green. |
| F01-N06 Snapshot/join bypass | PASS | `TestPQ42F01JoinAndSnapshotBootstrapRejectUnclassifiedGenesis`; existing PQ4.0E signed join/snapshot positive tests now carry exact legacy evidence. |
| F01-N07 Conflicting restart classification | PASS | Registry open or channel recovery refuses a changed durable cutover and does not reopen protected admission. |
| F01-N08 Unmanaged baseline continuity | PASS / REUSED | Existing baseline peer/orderer, PQ3, Raft and SmartBFT controls remain unchanged. |
| F01-N09 Capability add/remove remains prohibited | PASS / REUSED | Existing B.1 bundle, native peer/orderer and recovery tests remain green. |

Additional review regression: `TestPQ42F01BootstrapValidationFailureDoesNotLockClassification`
verifies that failed bootstrap validation writes no durable classification and
that a corrected authorized retry establishes one unchanged lock.
`TestPQ42F01RecoveryPolicyFailureDoesNotLockClassification` verifies the same
no-premature-lock property for restart reconciliation.
`TestPQ42F01JournalCheckpointConflictDoesNotLockClassification` exercises the
committed-block-matches-journal branch for `active` and `commitPending`: an
authenticated checkpoint outside the journal transition is rejected with no
classification lock, closed admission and no transport publication.
`TestPQ42F01CommitPendingRecoveryLocksAfterCheckpointValidation` recovers from
both authenticated checkpoint positions and observes the lock durable at the
ledger/checkpoint boundary and again before publication; a subsequent recovery
preserves identical classification bytes.

## Focused validation

Validated with Go 1.27.4 / `GOFIPS140=off`:

```text
go test -race -count=1 ./internal/pkg/pqtransport/...
go test -race -count=1 ./core/peer -run '^(TestPQ40B1PeerActivation|TestPQ40ECreateChannelRecoversProtectedResources|TestPQ40EMixedPeerPublicationFailureAndRestart)$'
go test -race -count=1 ./orderer/common/multichannel -run '^(TestPQ40B1ProtectedOrdererActivation|TestPQ40B1ManagedOrdererNonGenesisPromotion|TestPQ40EManagedOrdererNonGenesisPromotion|TestPQ40EOrdererCallbacksWaitForAuthorization)$'
go test -count=1 ./core/peer -run '^TestPQ40'
go test -count=1 ./orderer/common/multichannel -run '^TestPQ40'
go test -count=1 ./orderer/consensus/etcdraft -run '^Test(PQ40|RetiredConfigProposal)'
go test -race -count=1 -v -run '^TestPQ42F01' ./internal/pkg/pqtransport/enrollment ./internal/pkg/pqtransport/activation/testfixture ./core/peer ./orderer/common/multichannel
```

Native process evidence:

```text
go build ./cmd/peer
go build ./cmd/orderer
go test -v -timeout=12m -run '^TestPQ40(E|B1)Managed(Orderer|Peer)Restart$' ./cmd/pq-launcher
go test -race -v -timeout=18m -run '^(TestPQ40B1Managed(Peer|Orderer)Restart|TestPQ40B2ManagedThreeOrderers|TestPQ40B2ManagedConcurrentMixedTransportUpdates|TestPQ40B2BaselineListenerRejectsCapabilityChannels)$' ./cmd/pq-launcher
go test -race -v -timeout=12m -run '^TestPQ40B4ManagedStaleQuorumRead$' ./cmd/pq-launcher
```

The native F01 peer subcase observes the real peer CLI reject channel join with
`fresh protected genesis requires PactwayPQTransportV1`. The orderer subcase
starts the actual managed orderer and observes protected-channel refusal while
the later signed legacy case restarts successfully.

## Integrated PQ4.2 regression

The final integrated PR #25 head must additionally run and retain:

- full Verify Build;
- B.3 CCAAS/administration;
- B.4 and F02 VM;
- PQ4.0C/D/E and PQ4.1 regression coverage;
- PQ3 isolated acceptance;
- baseline Raft/SmartBFT and private data;
- all newly added selectors explicitly; and
- exact-head CI attempt/job/artifact/binary provenance.

Those integrated checks passed on the PR #25 reconciliation head: push and PR
Verify Build completed 24/24, and both PQ3 workflows passed. Exact workflow,
job and attempt identities are retained in the PR #25 body so the records
remain externally attributable without self-referential source-tree IDs.

## Integrated handoff

F01 review and merge are complete:

1. PR #25 incorporates `1f5be395…` and the accepted F01 evidence.
2. `PQ42-F01` is closed; the external cohort-approval limitation remains
   explicit.
3. All ten PQ4.2 invariants and P/N cases are reconciled as technically
   complete within the documented boundary.
4. Exact-head integrated PQ4.2 validation is rerun.
5. Final independent PQ4.2 acceptance is requested before any PQ4.3 work.
