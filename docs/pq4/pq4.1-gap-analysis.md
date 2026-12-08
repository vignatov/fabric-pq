# PQ4.1 gap analysis: bootstrap and shared transport policy

## Administrative baseline

PQ4.1 begins at `main` merge commit
`9bc6ba359d6f0bf23c3d298783f7c60849bb76fd`, tree
`54230b1d5cad7ec683b72a6a0fe7cc7c7ab0c303`. Its parent is
`2db85ee23f1defb9af2709725038fec53ff30bec`, the merged F02 supervisor.
The PQ4.0B.4 merge tree matches the final reviewed PR #22 head
`b7294879ed8ddd69c0204f2ff39a564a7bc952ae`.

The project owner has confirmed in the initiating PQ4.1 authorization that the
final PQ4.0B security review passed. The accessible GitHub record identifies
the technical reviewer as `vignatov`, the reviewed source and tree above, and
the bounded disposition that the B4-R06 evidence closed the remaining
mandatory proof item. No new production transport or consensus change was
included in that final review. The reviewer comment explicitly stated that it
was not, by itself, the separately authenticated independent sign-off:

- [B4-R06 closure review](https://github.com/vignatov/fabric-pq/pull/22#issuecomment-7495669614)
- [Final F02 bounded review](https://github.com/vignatov/fabric-pq/pull/23#issuecomment-7470438622)
- [PQ4.0B merge](https://github.com/vignatov/fabric-pq/commit/9bc6ba359d6f0bf23c3d298783f7c60849bb76fd)

No separately authenticated final-approval record outside GitHub is available
in the repository or this development session. Accordingly, the gate is
administratively reconciled for PQ4.1 continuation from the project owner's
confirmation, while the missing durable reviewer-signature/reference is
preserved as a provenance gap. This does not erase the earlier INCOMPLETE
decisions, failed attempts or bounded technical scopes.

## Governing requirement

PQ4.1's original guarantee is:

> Add strict configuration validation and policy loading before `comm` or HTTP
> listeners become ready; preserve classical constructors and behaviour when
> PQ4 is not selected.

The audit found the guarantee implemented by the existing managed-enrollment,
activation, transport-publication and service-credential layers. PQ4.1 does not
need a second bootstrap scheme, policy engine or transport controller.

## Gap matrix

| Requirement | Exact original PQ4.1 guarantee | Existing implementation | Existing evidence | Assessment | Gap | Action | Acceptance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1. Authenticated bootstrap authority | A protected node must reject missing, corrupt, mismatched or unauthorized enrollment before protected network services become available. Legacy ledger contents alone do not select protection. | [`cmd/pq-launcher/main.go`](../../cmd/pq-launcher/main.go) verifies signed evidence and authenticates protected state before `exec`. The child independently calls `LoadManaged` in [`enrollment/managed.go`](../../internal/pkg/pqtransport/enrollment/managed.go) and rejects a conflicting executable, command or node kind in peer/orderer startup. | `TestProtectedLauncherBlocksBeforeExecuting`, `TestProtectedEnrollmentRequiresRuntimeState`, `TestEnrollmentManifestAndHistory`, managed systemd startup and restart fixtures. The B.4 exact-head source/evidence is retained in [pq4.0b4-acceptance.md](pq4.0b4-acceptance.md). | Implemented within the approved trusted provisioner/service-manager boundary. | No production gap. The operating-system boundary remains an explicit deployment prerequisite, not a Fabric property. | Reuse and document. | Missing/corrupt/mismatched authority, manifest or history prevents child execution or node startup; an independently valid baseline manifest remains baseline-only. |
| 2. Signed enrollment and history validation | Independently signed manifest and protected history must bind generation, network, node and exact manifest; protected enrollment cannot return to baseline. | [`Verify`](../../internal/pkg/pqtransport/enrollment/enrollment.go) verifies canonical ML-DSA-65 envelopes, digest, identity, generation, mode and protected history. | `TestEnrollmentManifestAndHistory`, `TestProtectedLauncherBlocksBeforeExecuting`, protected subprocess rejection in `managed_publication_failure_linux_test.go`, and the signed disposable-VM fixture. | Implemented. | No production gap. | Reuse; add a PQ4.1 attribution row rather than duplicate enrollment code. | Tampering, replay against a different history, or removal of protected history fails before the peer/orderer executable serves. |
| 3. Protected node/network identity binding | The effective policy, checkpoint and protected channel must be bound to the approved network and node, and the runtime must match the signed executable, arguments and ledger root. | [`policy.Authenticate`](../../internal/pkg/pqtransport/policy.go) binds network/node/profile/version/digest; [`LoadManaged`](../../internal/pkg/pqtransport/enrollment/managed.go), `NodeKind`, `samePath`, and `CheckLedgerRoot` bind the child, command and state locations. | `TestNodeSpecificAuthorizationDoesNotCrossNodes`, `TestAuthenticate`, managed peer/orderer restart tests, and `managed_policy_conflict_linux_test.go`. | Implemented. | No production gap. | Reuse and document the separation between enrollment identity and Fabric MSP identity. | A node-specific policy, signer, command, executable or ledger path cannot be used by another enrolled node; conflicts quarantine/refuse the protected channel. |
| 4. Missing or conflicting local checkpoint | Missing, stale, modified or conflicting protected checkpoint state must fail closed and must not permit policy weakening. | [`activation.Store.AuthenticateRegistry`](../../internal/pkg/pqtransport/activation/store.go) requires the checkpoint, signed policy and every referenced durable record to match; unbound/quarantined state is rejected. | `TestAuthenticate`, `TestProtectedEnrollmentRequiresRuntimeState`, protected state journal/recovery tests, `TestPQ40B1ManagedPeerRestart`, `TestPQ40B1ManagedOrdererRestart`, and B4-N04 native conflict fixtures. | Implemented. | No production gap. | Reuse; preserve the B4 block-file immutability evidence. | No checkpoint, stale policy version/digest, node quarantine or unbound durable record can establish a serving protected generation. |
| 5. Strict TLS policy selection before listener readiness | The exact `pactway-pq-tls-v1` floor must be selected and validated before a protected `comm` or HTTP listener accepts an application request. | Managed peer/orderer startup assigns the authenticated policy before constructing servers. [`comm.NewGRPCServerFromListener`](../../internal/pkg/comm/server.go) validates the policy, endpoint leaf and TLS config before gRPC serving. [`fabhttp.Server.Listen`](../../common/fabhttp/server.go) calls strict [`TLS.Config`](../../common/fabhttp/tls.go) before opening its TCP listener. | Strict peer/orderer process startup, `TestStrictCommListenerRestart`, `TestPQ40EStrictStreamRevocationUnblocksSend`, `TestPQ40B3ManagedCCAASAndAdmin`, operations probes, and disposable-VM service tests. | Implemented. | No production gap. TCP bind can occur before application serving, but strict policy validation precedes gRPC/HTTP readiness and no application request can traverse an unconfigured handshake. | Reuse and document the readiness boundary. | TLS 1.3, X25519MLKEM768, fresh verified ML-DSA-65 endpoint chain and no resumption are fixed before the corresponding listener reports or serves requests. |
| 6. Shared-listener strongest-policy behavior | If any protected channel uses a listener, that entire listener must use the strict profile; a baseline channel must not offer a weak bypass. | The managed peer/orderer passes one authenticated registry policy to the node-wide listener, while channel admission remains channel-specific. Baseline trust publication is serialized with protected publication in [`peer_transport_group.go`](../../internal/pkg/pqtransport/activation/peer_transport_group.go) and the managed orderer worker. | `TestPQ40B2ManagedConcurrentMixedTransportUpdates`, `TestPQ40B2ManagedTwoOrganizationTransaction`, mixed-listener weak-TLS probes, and the B4-P01/B4-N03 logs in [pq4.0b4-acceptance.md](pq4.0b4-acceptance.md). | Implemented. | No production gap. | Reuse the native mixed-channel fixtures; do not create per-channel TLS profiles. | A baseline operation on a listener also hosting a protected channel succeeds only through the same strict handshake; TLS 1.2, X25519-only and incompatible endpoint identities are refused. |
| 7. Independent HTTP listener policy | Operations, administration and other independent HTTP paths must not be weaker than the protected node policy. | Peer/orderer operations and orderer administration receive the policy in node startup. `fabhttp.TLS` requires TLS, client authentication and roots in strict mode. `osnadmin` independently selects strict TLS from the trusted launch environment. | `TestPQ40B3ManagedCCAASAndAdmin`, B3/B4 operations and admin probes, `TestRevokedClientProbeRequiresRemoteTLSRefusal`, and the F02 disposable-VM test. | Implemented. | No production gap. Independently constructed diagnostics/profiling are disabled for managed startup. | Reuse B.3 and F02 evidence. | Admin and operations reject missing/classical client identities and weak TLS; redirects, time shifts and alternate strict configurations remain refused where applicable. |
| 8. Client and server transport configuration cloning | Mutable roots, keys, certificate slices and TLS configuration must not be shared in a way that permits a stale or external mutation to weaken strict mode. | [`ClientConfig.Clone`](../../internal/pkg/comm/config.go) deep-copies mutable TLS material; `TLSConfig.Config`, server credential `Clone`, `ClientTLSConfig` and `ServerTLSConfig` use cloned configs. Policy and authenticated callbacks remain immutable. | `TestClientConfigClone`, `TestStrictClientConfigCloneIsolatesTLSMaterial`, `TestStrictServerCredentialsClone`, root-publication staging tests and process rotation fixtures. | Implemented. | No production gap. | Reuse and retain race-enabled clone/root publication checks. | Mutating a source/destination client config or rotating published roots cannot remove strict TLS settings or expose the active configuration mid-publication. |
| 9. Rejection of unsafe policy transitions | Protected channel capability and local policy cannot be removed or weakened; authorized non-weakening changes remain possible. | Capability freshness is validated in [`common/channelconfig/bundle.go`](../../common/channelconfig/bundle.go) and activation recovery. [`activation.Channel.verifyOperator`](../../internal/pkg/pqtransport/activation/activation.go) verifies Fabric and separately signed local transitions before commit/checkpoint advancement. | B.1 capability tests, `TestPQ40B1RecoveryQuarantinesRemovedCapability`, `TestPQ40B1OrdererRejectsFabricAuthorizedCapabilityChanges`, transition tests, and managed native mixed updates. | Implemented. | No production gap. | Reuse capability and activation evidence. | Removal/weakening, replay, sequence/digest conflict or unauthorized local transition is rejected/quarantined; an authorized non-weakening config change commits. |
| 10. Restart and recovery of authenticated transport state | Restart must retain the exact approved checkpoint or an authenticated non-weakening successor, and uncertainty must require managed recovery. | Managed peer/orderer startup reauthenticates policy and ledger state. Activation recovery rechecks checkpoint, genesis, journal, committed config and world state. The F02 supervisor verifies systemd, enrollment, executable and credential identity before continuation. | Managed peer/orderer restart, `TestPQ40B2ManagedTrustPublicationFailure`, `TestPQ40B4ManagedStaleQuorumRead`, CCAAS publication/restart, F02 VM evidence, and B.4 exact-head artifacts. | Implemented within the single-VM/supported managed deployment scope. | No production gap. Distributed/multi-host rollback and complete privileged-host compromise remain out of scope. | Reuse B.2/B.4/F02; capture public fingerprints and process identity in the PQ4.1 acceptance run. | Authorized restart selects the same policy or approved successor and same strict profile; missing history, stale service selection, incompatible checkpoint or unapproved previous snapshot fails or remains blocked. |
| 11. Classical baseline compatibility | With no protected enrollment and no strict selection, supported classical Fabric behavior and baseline Raft/SmartBFT continue unchanged. | All strict behavior is conditional on `TransportPolicy != nil` or the explicit standalone environment profile. Unmanaged `LoadManaged` returns nil, and capability-bearing ledgers are rejected rather than inferred as protected. | `TestPQ40B2BaselineListenerRejectsCapabilityChannels`, baseline TLS 1.2 controls, PQ3 isolated acceptance, baseline Raft and baseline SmartBFT transport/delivery fixtures. | Implemented. | No production gap. | Reuse; keep baseline and protected processes isolated in the acceptance report. | A baseline-only network starts and serves its existing protocol without PQ enrollment; a protected-policy failure does not alter that separate baseline deployment. |
| 12. Unsupported executable and runtime refusal | An older/unsupported peer, orderer, CLI or chaincode runtime must refuse the protected capability or strict profile rather than silently use a weaker transport. | The actual channel capability rejects unsupported config on native binaries. Standalone strict selection refuses profiles on Go builds before 1.27. The launcher restricts protected execution to the signed peer/orderer command at the approved absolute path. | B.1 actual peer/orderer process refusal, [`cmd/pq-launcher/baseline_capability_linux_test.go`](../../cmd/pq-launcher/baseline_capability_linux_test.go), Go 1.25.2 strict-profile tests in `third_party/fabric-chaincode-go`, and manifest `NodeKind` tests. | Implemented within the deployed approved-executable path. | No runtime fallback gap. Executable hash provenance remains evidence/systemd enforcement; the manifest is path-based, not a second software measurement system. | Reuse B.1 and standalone legacy-toolchain tests; record executable hashes in exact-head acceptance. | Unsupported software rejects the channel/profile and yields no protected service; the managed launcher executes only its approved peer/orderer entry point. |

## Required-invariant assessment

| Invariant | Assessment | Evidence owner |
| --- | --- | --- |
| PQ41-I01 Authenticated bootstrap | Satisfied within the approved provisioner/service-manager trust boundary. | Launcher, enrollment and managed systemd |
| PQ41-I02 Policy before readiness | Satisfied. | Peer/orderer startup, `comm`, `fabhttp` |
| PQ41-I03 Strongest shared listener | Satisfied. | Peer/orderer transport workers and B.2 mixed fixtures |
| PQ41-I04 Protected endpoint profile | Satisfied for endpoint leaves; normal classical CA/intermediate PKI remains explicitly unclaimed. | `pqtls`, `comm`, `fabhttp`, CCAAS/admin fixtures |
| PQ41-I05 Immutable trusted inputs | Satisfied through authenticated policy/checkpoint, deep clones and operator-protected service state. | Enrollment, policy, activation, service credentials |
| PQ41-I06 Fail-closed restart | Satisfied for supported managed restart and bounded F02 rollout. | Managed node lifecycle, activation recovery, supervisor |
| PQ41-I07 No downgrade | Satisfied for capability, policy version/digest and operator transitions. | Channel config and activation |
| PQ41-I08 Baseline compatibility | Satisfied and isolated. | Unmanaged constructors and B.1/B.2/PQ3 controls |
| PQ41-I09 No alternate-listener bypass | Satisfied for inventoried operations, administration, CCAAS and shared gRPC routes. | B.3 service policy controls |
| PQ41-I10 Restart/audit provenance | Satisfied. The exact-head B.4/F02/PQ3 artifacts retain the selected policy, source/process identity, executable hashes, listener role and public credential fingerprints. | B.4/F02 artifacts and the PQ4.1 acceptance run |

## Assessment summary

No genuine production implementation gap was found. The remaining work is:

1. retain the administrative approval's explicit provenance limitation;
2. request independent PQ4.1 review; and
3. keep future production certification outside this bounded milestone.

The exact-head execution, public hashes, certificate fingerprints and
job/artifact identities are recorded in
[pq4.1-acceptance.md](pq4.1-acceptance.md#exact-head-result).

This is a documentation-and-validation-only milestone. A new code path would
duplicate the reviewed PQ4.0E/B controls and weaken attribution rather than
close a security gap.
