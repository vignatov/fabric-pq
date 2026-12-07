# PQ4.1 acceptance: bootstrap and shared transport policy

## Disposition

**Current PQ4.1 disposition: ready for exact-head validation and independent
review; not independently approved.** The source audit in
[pq4.1-gap-analysis.md](pq4.1-gap-analysis.md) found all mandatory controls
implemented in the merged PQ4.0E/B source and found no production-code gap.
Final disposition remains pending the exact-head PQ4.1 validation recorded
below.

The PQ4.0B administrative gate is closed for PQ4.1 continuation from the
project owner's confirmation in the initiating task. The accessible GitHub
record, exact reviewed tree, scope and unavailable durable final-approval
reference are reconciled in the [gap analysis](pq4.1-gap-analysis.md#administrative-baseline).
That governance provenance limitation is not converted into a formal GitHub
approval or production certification.

## Source and environment

| Property | Required value |
| --- | --- |
| Base | `9bc6ba359d6f0bf23c3d298783f7c60849bb76fd` |
| Base tree | `54230b1d5cad7ec683b72a6a0fe7cc7c7ab0c303` |
| F02 predecessor | `2db85ee23f1defb9af2709725038fec53ff30bec` |
| OS | Ubuntu 24.04 |
| Go | 1.27.4 |
| Module mode | vendored |
| Go FIPS mode | `GOFIPS140=off` |
| Exact PQ4.1 head | Pending final documentation commit |

## Reused evidence

The PQ4.1 branch makes no production-code change. It reuses these reviewed
component and process sources rather than creating duplicate fixtures:

- B.1 capability and older native executable checks.
- B.2 strict listener/client cloning, managed peer/orderer, shared listener,
  restart, rotation, Gossip, Gateway, Deliver, CCAAS shim and baseline
  SmartBFT controls.
- B.3 independently provisioned CCAAS and administration policy.
- B.4 mixed-listener refusal, stale/quorum-read recovery, native CCAAS
  publication, and all cross-milestone exact-head verification.
- F02 executable/systemd/enrollment verification and durable rollout recovery.
- PQ4.0C/D/E activation, replay, snapshot and bootstrap proofs.
- PQ3 isolated and baseline compatibility controls.

Relevant immutable evidence is catalogued in
[pq4.0b4-evidence-matrix.json](pq4.0b4-evidence-matrix.json). A successful
aggregate CI job is used only to locate the attributable component/process
proof, not as a substitute for the proof itself.

## Positive acceptance

| Case | Fixture and observable behavior | Source/test selector | Status |
| --- | --- | --- | --- |
| PQ41-P01 Approved protected peer startup | Native managed peer authenticates enrollment/checkpoint, starts strict shared listener, and accepts authorized traffic over TLS 1.3/X25519MLKEM768 with a verified ML-DSA-65 peer. | `go test -mod=vendor -race -count=1 -v -run '^TestPQ40B1ManagedPeerRestart$' ./cmd/pq-launcher`; B.2 two-organization and CCAAS native cases | Reused evidence; exact-head rerun pending |
| PQ41-P02 Approved protected orderer startup | Three managed Raft orderers authenticate enrollment, start strict general/cluster/admin/operations paths and serve matching committed config. | `go test -mod=vendor -race -count=1 -v -run '^TestPQ40B2ManagedThreeOrderers$' ./cmd/pq-launcher` | Reused evidence; exact-head rerun pending |
| PQ41-P03 Shared protected/baseline listener | Protected and baseline channels both operate on the node-wide strict listener; the baseline channel does not create a weaker TLS path. | `TestPQ40B2ManagedConcurrentMixedTransportUpdates`, `TestPQ40B2ManagedTwoOrganizationTransaction`, `managed_mixed_updates_linux_test.go` weak-client assertions | Reused evidence; exact-head rerun pending |
| PQ41-P04 Authorized restart | Restart preserves/reestablishes the same or authenticated successor checkpoint, strict identity and transport generation through the managed path. | `TestPQ40B1ManagedPeerRestart`, `TestPQ40B1ManagedOrdererRestart`, `TestPQ40B2ManagedTrustPublicationFailure`, B.3 CCAAS restart, F02 VM | Reused evidence; exact-head rerun pending |
| PQ41-P05 Unmanaged baseline | A separate baseline deployment starts with no PQ selection and keeps classical Fabric behavior. | `TestPQ40B2BaselineListenerRejectsCapabilityChannels`, PQ3 isolated workflow and baseline SmartBFT tests | Reused evidence; exact-head rerun pending |

## Negative acceptance

| Case | Required refusal and existing proof |
| --- | --- |
| PQ41-N01 Missing enrollment | `TestProtectedLauncherBlocksBeforeExecuting`, `TestProtectedEnrollmentRequiresRuntimeState`, systemd and process restart checks fail before child/service readiness when authority, manifest, history or checkpoint is missing. |
| PQ41-N02 Invalid signed history | `TestEnrollmentManifestAndHistory` and managed process rejection exercise modified history, node/network/generation mismatch, wrong manifest digest and corrupt signature. |
| PQ41-N03 Weaker TLS | Managed peer/orderer fixtures refuse TLS 1.2, X25519-only exchange, classical or incompatible endpoint leaves, and missing client identity where required. `internal/pkg/comm/pq_creds_test.go` supplies focused profile checks. |
| PQ41-N04 Shared-listener downgrade | B4-N03/B.2 mixed fixtures attempt weak handshakes against peer endpoints while serving both protected and baseline work through the strict floor. |
| PQ41-N05 Conflicting checkpoint | `managed_policy_conflict_linux_test.go` and native B4-N04 restart cases persist quarantine/refusal and verify protected block-file immutability. |
| PQ41-N06 Unsafe policy update | B.1 capability-removal/replacement and activation transition tests reject unauthorized, stale, replayed and weakened channel/local policy changes. |
| PQ41-N07 Credential fallback | Managed publication-failure/restart, CCAAS staged-selector conflict and F02 blocked cases refuse missing, stale or incompatible service snapshots rather than selecting an older credential. |
| PQ41-N08 Alternative endpoint | B.3 admin/operations/CCAAS fixtures reject weak or missing identities on independent endpoints. The managed startup configuration also forbids profiling. |
| PQ41-N09 Unsupported runtime | B.1 actual native binary refusal and the legacy Go strict-profile tests reject the actual capability/profile. Managed enrollment also rejects unsupported executable/command selection. |
| PQ41-N10 Baseline isolation | Baseline capability and PQ3 controls prove a strict-policy failure in a protected deployment does not weaken or disable a separately authorized baseline-only network. |

Skipped process fixtures are not acceptance. Each exact-head invocation must
print an executed test and exit zero; environment prerequisites that are
missing make the case unproven.

## Focused PQ4.1 validation plan

Run these focused groups before the full regression:

```text
go test -mod=vendor -race -count=1 ./internal/pkg/pqtransport/... ./internal/pkg/comm
go test -mod=vendor -race -count=1 ./core/peer ./core/chaincode/extcc ./internal/pkg/gateway
go test -mod=vendor -race -count=1 ./orderer/common/multichannel ./orderer/common/server ./orderer/consensus/etcdraft
go test -mod=vendor -race -count=1 ./common/fabhttp ./internal/osnadmin ./cmd/osnadmin
```

Build native executables and run the exact process selectors already defined
by the Verify Build workflow:

```text
PQ40E_MANAGED_PEER="$peer" PQ40E_MANAGED_ORDERER="$orderer" \
go test -mod=vendor -race -count=1 -v \
  -run '^(TestPQ40B1Managed(Peer|Orderer)Restart|TestPQ40B2Managed(ThreeOrderers|SeparateRaftListener|TwoOrganizationTransaction|ConcurrentMixedTransportUpdates|TrustPublicationFailure|PeerTLSRotation)|TestPQ40B2BaselineListenerRejectsCapabilityChannels)$' \
  ./cmd/pq-launcher
```

Run the dedicated B.3 CCAAS/admin, B.4 native/stale-read and F02 VM jobs from
[`.github/workflows/verify-build.yml`](../../.github/workflows/verify-build.yml)
with their supplied executable, fixture and artifact settings. Do not replace
the long-running process/VM fixtures with component-only commands.

## Required regression

The final branch head must have:

- B.1 capability checks;
- B.2 transport lifecycle and managed native tests;
- B.3 CCAAS/administration and its retained artifact;
- B.4 cross-milestone native acceptance;
- F02 supervisor component and VM acceptance;
- affected PQ4.0C/D/E suites;
- PQ3 isolated acceptance;
- baseline Raft and SmartBFT compatibility;
- relevant private-data integration;
- Basic Checks, vet, unit and all integration jobs in Verify Build; and
- race-enabled focused tests for affected concurrent code.

Retain attempt and job identity even for retries. A later pass does not erase
an earlier failure.

## Exact-head result

Pending. The final update must identify:

- source commit/tree and workflow event;
- Go/OS and `GOFIPS140`;
- peer, orderer, launcher, osnadmin, CCAAS and instrumented executable hashes;
- selected checkpoint version/digest/profile;
- listener role and public server/client certificate fingerprints;
- process/service identity where relevant;
- exact test exits and skipped-test count; and
- workflow run/attempt/job/artifact references.

## Completion decision

If exact-head validation is green and the technical evidence remains
attributable, PQ4.1 can receive disposition **A — ready for independent
acceptance**. Any unsupported mandatory invariant produces disposition
**B — incomplete** with the precise missing proof, affected boundary and
minimum remediation.

This document never grants independent approval. The final deliverable is a
draft PR requesting that review.
