# PQ4.1 acceptance: bootstrap and shared transport policy

## Disposition

**Disposition A — ready for independent PQ4.1 acceptance.** The source audit in
[pq4.1-gap-analysis.md](pq4.1-gap-analysis.md) found all mandatory controls
implemented in the merged PQ4.0E/B source and found no production-code gap.
Exact-head focused, native, VM, compatibility and full CI validation passed
on the PQ4.1 source commit recorded below. This disposition is a request for
independent review, not independent approval.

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
| Validated PQ4.1 source head | `c93bbe5977c91126d77d6530889aafb68e2ff1d5` |
| Validated tree | `f6dd2c56b19c387973950a5258d00f0d8228189b` |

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
| PQ41-P01 Approved protected peer startup | Native managed peer authenticates enrollment/checkpoint, starts strict shared listener, and accepts authorized traffic over TLS 1.3/X25519MLKEM768 with a verified ML-DSA-65 peer. | `TestPQ40B1ManagedPeerRestart`; B.2 two-organization and B.4 CCAAS native cases | PASS; exact-head push job [147047076151](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047076151) and B.4 [147047076120](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047076120) |
| PQ41-P02 Approved protected orderer startup | Three managed Raft orderers authenticate enrollment, start strict general/cluster/admin/operations paths and serve matching committed config. | `TestPQ40B2ManagedThreeOrderers` | PASS; exact-head B.2 [147047075928](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047075928) |
| PQ41-P03 Shared protected/baseline listener | Protected and baseline channels both operate on the node-wide strict listener; the baseline channel does not create a weaker TLS path. | `TestPQ40B2ManagedConcurrentMixedTransportUpdates`, `TestPQ40B2ManagedTwoOrganizationTransaction` | PASS; exact-head B.2 [147047075928](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047075928) |
| PQ41-P04 Authorized restart | Restart preserves/reestablishes the same or authenticated successor checkpoint, strict identity and transport generation through the managed path. | B.1 peer/orderer restart, B.2 trust failure/restart, B.3 CCAAS recovery, F02 VM | PASS; exact-head B.1, B.2 and F02 jobs plus VM artifact below |
| PQ41-P05 Unmanaged baseline | A separate baseline deployment starts with no PQ selection and keeps classical Fabric behavior. | `TestPQ40B2BaselineListenerRejectsCapabilityChannels`, PQ3 and baseline SmartBFT | PASS; exact-head B.2, PQ3 and [SmartBFT integration job 147048690499](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147048690499) |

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

The validated source is `c93bbe5977c91126d77d6530889aafb68e2ff1d5`, tree
`f6dd2c56b19c387973950a5258d00f0d8228189b`. Both workflow events completed
with attempt 1, no retry and no failed job:

| Event | Result | Run |
| --- | --- | --- |
| Push Verify Build | 24/24 jobs PASS | [47938967695](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/attempts/1) |
| PR Verify Build | 24/24 jobs PASS | [47938977700](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/attempts/1) |
| Push PQ3 | PASS | [47938967745](https://github.com/vignatov/fabric-pq/actions/runs/47938967745/attempts/1) |
| PR PQ3 | PASS | [47938977758](https://github.com/vignatov/fabric-pq/actions/runs/47938977758/attempts/1) |

The required process/component jobs passed:

| Boundary | Push job | PR job |
| --- | --- | --- |
| B.1 capability/native refusal | [147047076151](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047076151) | [147047111083](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/job/147047111083) |
| B.2 transport lifecycle | [147047075928](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047075928) | [147047111070](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/job/147047111070) |
| B.3 CCAAS/admin | [147047075934](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047075934) | [147047111060](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/job/147047111060) |
| B.4 cross-milestone | [147047076120](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047076120) | [147047111230](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/job/147047111230) |
| F02 supervisor/VM | [147047075885](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147047075885) | [147047111210](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/job/147047111210) |
| Unit/race, private data and SmartBFT | [147048690182](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147048690182), [147048690508](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147048690508), [147048690499](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/job/147048690499) | corresponding PR jobs in run 47938977700 |

The Ubuntu 24.04/Go 1.27.4/Linux-amd64 jobs recorded `GOFIPS140=off`.
The B.4 artifact recorded `test_exit=0`. The F02 native VM test passed in
1189.58s and the B.3/B.4 process suites emitted `PASS`. No required B.1–B.4 or
F02 test was skipped. The B.2 log phrase about skipping the stored capability
ledger is the intended native baseline control, not a Go test skip.

PQ3's focused unsupported-binary selector executed two required compatibility
specs; 16 unrelated specs were skipped by that Ginkgo focus and are not counted
as evidence. The separate temporary-profile and permanent-profile PQ3
acceptance stages both completed every listed gate and produced PASS reports.

### Exact-head provenance and public identity

The retained push B.4 provenance artifact records:

| Artifact/executable | SHA-256 |
| --- | --- |
| peer | `1687358a3c3595314a7d691c224d7905d24fdf764aa94eda277f27468e4e73c6` |
| orderer | `8a79742667d0098af05f27ee7f0cb6a2bae504e69dc166f3307eb607ed2b691e` |
| osnadmin | `ca2498186aa5cadbb5321bd43c5022107c8929ce9a99cfb85ae683f1db89670f` |
| CCAAS | `a15356094932c86869f73cb05d5f9f5fee7c0538a3ff437d6154c6383d1ed410` |
| launcher | `c7d6e69e11fcd2a1d52324ae70e4c1e7576de8bf02eb60b4208d1d81244a8632` |
| rollout supervisor | `6c3a4ffabe76dc584a3e129f607b020da6cd241e9497c60e37c1c912066e6a15` |
| CCAAS builder build/detect/release | `d0d8bf7611348f601e9c8945fb79e97f7ed3795eb20d6e213b2e25e61aaa47d2` / `0f0cf2daaac79c892758abb423067f53e3fd84f6251ab3f838a46c978fea644f` / `6b1f3d7d3ae9d70b11dced52cb066b93e05dfac09d7428b2f54cf57ed77b6a1a` |
| F02 VM test executable | `f85517ee2177bcf34900eaab01accf6e84bd621db7d45584695d020c0b90710b` |

Representative attributed public observations:

- B.4 peer listener: `SampleOrg` server leaf
  `5770bbd6b51fa4ae00fbe4fcea2e6f665856f01bbe49b32f7ef57f99cd5fd4eb`;
  client leaf
  `a14db2544616a91a01efc2dec039416d3a01c2c9652e9f3c86cc40bb34b90255`.
- B.4 orderer general/Deliver listener leaves:
  `8f90934c2c6b4df44d528fdb9403aeae0d5a3c04bfc2bb93dd92090b89dbfbda`,
  `debbce1b46f2c6cd3f1fd14a0bdf7e64f283f3dae79acd03e7ee941005ef5a15`
  and `8d2ba10ccf404ced000b474b9f5cfa19f6272c3181b2c0f6edf8405b0b425905`.
- B.3 peer policy checkpoint 1 used `pactway-pq-tls-v1` with observed digest
  `eb5530a88f6cbbe5a30559d76493c668caa3e7d87a5c59970eb08e92a148a120`
  or the second enrolled node digest
  `8bb48b18fbaf66d1546af82aa8eaa769f781395bfbdc71c3a06ff8ae7a364427`.
- F02 member roles and server leaves are retained for all three sequential
  replacement members; representative verified member-0 server leaf
  `0e4466d4d19bbb9815bc1e4d469206a63ff465372c532f3f63cb6fbe032288c4`
  committed block 1 and later recovery verified leaf
  `af11c598f9ae84820087b8794ed1c22f2bca601bb0954fd7fda73b16fcaf4b99`
  committed block 4.

All retained positive observations used TLS 1.3, X25519MLKEM768, verified
ML-DSA-65 and `resumed=false`. Addresses/roles are attributed in the artifacts;
they are intentionally ephemeral and are not global service identities.

Retained artifacts:

- Push B.4: [16113129282](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/artifacts/16113129282)
- Push F02 VM: [16115500511](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/artifacts/16115500511)
- Push B.3 service: [16114465291](https://github.com/vignatov/fabric-pq/actions/runs/47938967695/artifacts/16114465291)
- Push PQ3: [16113894442](https://github.com/vignatov/fabric-pq/actions/runs/47938967745/artifacts/16113894442)
- PR B.4: [16111673835](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/artifacts/16111673835)
- PR F02 VM: [16115292524](https://github.com/vignatov/fabric-pq/actions/runs/47938977700/artifacts/16115292524)
- PR PQ3: [16113879712](https://github.com/vignatov/fabric-pq/actions/runs/47938977758/artifacts/16113879712)

## Completion decision

Validation and technical attribution are complete, so PQ4.1 receives
disposition **A — ready for independent acceptance**. The only unresolved item
is PQ41-F01, the explicitly recorded final-approval provenance gap; it is not
a production transport blocker and does not authorize independent acceptance.

This document never grants independent approval. The final deliverable is a
draft PR requesting that review.
