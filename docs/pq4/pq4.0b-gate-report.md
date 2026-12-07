# PQ4.0B gate report: historical evaluation reconciled

**Current administrative cross-milestone decision: CLOSED for bounded PQ4.1
continuation, owner-confirmed after PR #22.** The B.4/F02 source, exact reviewed
tree and technical evidence are identified in
[the PQ4.1 reconciliation](pq4.1-gap-analysis.md#administrative-baseline).
The durable separately authenticated final-approval reference is not accessible
in this repository and remains a documented provenance limitation. It must not
be represented as a GitHub approval.

The sections and findings below preserve the earlier INCOMPLETE evaluation
history, failed attempts, retries and bounded scopes. They are not erased by
the later administrative authorization. PQ4.1 still requires its own
independent acceptance. [Current B.4 assessment](#current-pq40b4-assessment)

> Historical PQ4.0E status statements in this report describe earlier
> checkpoints. The [PQ4.0E development decision](pq4.0e-development-decision.md)
> records the later bounded disposition. See the current administrative
> reconciliation above.

PQ4.0E demonstrates authenticated managed startup, bounded channel admission
and staging. Production verification and the broader network transport proof
remain open. [PQ4.0E status and service inventory](pq4.0e-status.md)

**Recommendation: stop for architecture review; do not accept or merge the
gate.** The focused `comm` and signed-policy components are not a protected
Pactway network. `PactwayPQTransportV1` is the selected name and
fresh-genesis-only contract. Capability implementation and its independent
acceptance evidence are under development; recognition alone does not prove
transport enforcement. The existing enrollment capability and baseline
behavior remain separate.

> The recommendation is the original historical checkpoint. Current status is
> stated at the top of this report.

## Evidence provenance

- Base commit: `4a3a45f0cd3b5d6005d996a92cb1ae30801bc3a7`. The local tests
  below ran on a dirty worktree based on this commit, with the PQ4.0B component
  and lifecycle-test changes present. They are not evidence for the base
  commit alone.
- Environment: WSL Ubuntu 24.04, Linux amd64, Go 1.27.4, `GOFIPS140=off`,
  vendored dependencies and `GOFLAGS=-buildvcs=false`.
- CI head: `1d5721572a5d3a7150d29ae2ae48dfc1a767ae60`, Go 1.27.4
  (`linux/amd64`). GitHub Actions run
  [45066471753](https://github.com/vignatov/fabric-pq/actions/runs/45066471753)
  completed successfully, including Basic Checks, PQ4.0 Feasibility, the
  PQ4.0B component checks, unit tests and all Verify Build integration jobs.
  PQ3 isolated acceptance run
  [45066471774](https://github.com/vignatov/fabric-pq/actions/runs/45066471774)
  also completed successfully; both temporary and permanent profile
  acceptance steps and protected-evidence verification passed.
- CI status above means the configured workflows passed; it does not upgrade
  any network-wide PQ4 proof below from INCOMPLETE.
- No peer, orderer, `osnadmin` or chaincode-server binary was built or
  identified for these PQ4.0B component results. The Go test binaries were
  ephemeral and their hashes were not recorded. Binary provenance for the
  required live-network and unsupported-binary proofs is **INCOMPLETE**.
- The policy verifier receives the trusted signer, checkpoint and
  network/node identity from its caller. The test creates ephemeral keys; it
  does not demonstrate protected on-disk provisioning, durable freshness or
  restart recovery. Complete privileged-host rollback is excluded from the
  isolated-development threat model.

## Component observations

An actual Fabric `comm` server and the `comm.ClientConfig` constructor
completed gRPC health requests under an authenticated test policy. On both a
server-authenticated listener and an mTLS listener, the client observed
TLS 1.3, X25519MLKEM768 and a normally verified ML-DSA-65 server leaf.
The mTLS listener also observed a verified ML-DSA-65 client leaf. The
server-only listener did not authenticate a TLS client. Test certificates
were issued by an ephemeral ML-DSA-65 CA. The tests constrain the endpoint
leaf key, not CA or intermediate key/signature algorithms; this is not proof
of a quantum-resistant PKI path. No TLS secrets or private keys were recorded.

Both listener variants rejected TLS 1.2 with an unsupported-version
diagnostic and X25519-only key exchange with a no-common-key-exchange
diagnostic. The mTLS listener rejected a classical client identity and a
missing client certificate with their respective diagnostics. A strict client
rejected a classical server identity, wrong hostname and untrusted CA.
Replacing the strict server's identity with a classical certificate caused
subsequent handshakes to fail. A separate test performed actual handshakes
through both original and cloned server credentials and confirmed that neither
accepted TLS 1.2 or classical-only key exchange. Recreating the component
listener on the same address with the same in-memory policy again negotiated
TLS 1.3 and X25519MLKEM768 with a verified ML-DSA-65 server, and rejected an
X25519-only client with a key-exchange diagnostic. This is not a process
restart or a demonstration that the policy is reloaded from protected state.

The operator-transition verifier rejects tested stale, replayed, skipped,
conflicting, unauthorized and weakened transitions and leaves the current
in-memory policy unchanged. Its candidate is a synthetic protobuf, not an
authenticated Fabric update. The verifier does not prepare a durable
transition, verify Fabric authorization, commit a checkpoint, or recover
after a crash.

## Required proof matrix

Each result applies to the **requested gate**, not merely the component test.

| Required proof | Result | Evidence or missing work |
| --- | --- | --- |
| Actual Fabric `comm` listener rejects TLS 1.2 and classical KEM | PASS | Component test and cause-specific server diagnostics above. |
| Approved ML-DSA server identity and hybrid KEM | PASS | Verified chain, endpoint key, TLS version and group on the component listener. |
| Required mTLS and classical/missing client rejection | PASS | Component mTLS listener only; endpoint-specific proofs remain below. |
| Signed bootstrap before actual node readiness and protected checkpoint | PASS (managed-process scope) | PQ4.0E native peer/orderer startup and disposable-VM evidence authenticate enrollment and protected checkpoint before managed service readiness; this is not network-wide PQ4 transport acceptance. |
| Identity binding and stale/conflicting bootstrap rejection | PASS (managed-process scope) | PQ4.0E launcher, registry and restart tests bind signed manifest/history, node/network identity, pinned signer and protected checkpoint; complete privileged-host rollback remains excluded. |
| Independently established peer snapshot-state provenance | INCOMPLETE for PQ4.0E acceptance; bounded implementation and local source-control demonstration present | PQ4.0E.2 checks exporter evidence against provisioner-controlled pins and stages exact bytes. PQ4.0E.3 adds signed pre-export authorization, restricted Ledger A/B access, native ledger opening, and separate importer execution; final-head hosted evidence and independent review remain pending in the [PQ4.0E.3 report](pq4.0e3-development-gate.md). This does not implement or prove PQ4.0B network transport enforcement. |
| No downgrade through clones, credentials and restarts | INCOMPLETE | PQ4.0E exercises managed restart and strict selected listeners, but not every credential factory, all connection lifetimes, or unsupported old binaries under a real PQ4 capability. |
| Actual authenticated capability, local agreement and channel join | INCOMPLETE | Capability and managed-admission implementation require complete native lifecycle, compatibility and final-head evidence. |
| Fabric-authorized downgrade or removal rejected | INCOMPLETE | No actual PQ4 channel or authenticated configuration update. |
| Authorized non-weakening Fabric and operator transition, durable recovery | PASS (native lifecycle scope) | PQ4.0C/D/E exercise real Fabric configuration authorization, separate operator authorization, durable activation recovery and native peer/orderer lifecycle paths; a distributed PQ4 network and transport-wide policy remain unproved. |
| Older peer and orderer reject the actual capability | INCOMPLETE | No actual capability or binary provenance for this proof. Earlier unknown-name evidence is not a substitute. |
| Actual peer and orderer listeners and outbound constructors | INCOMPLETE | No node startup, transport-policy propagation or process-level handshake test. |
| Shared listener serving a PQ4-required channel | INCOMPLETE | PQ4.0E mixed-channel process tests exercise selected managed listeners; the full listener, outbound-constructor and channel-routing inventory is not covered. |
| Real CCAAS metadata, strict mTLS and registration | INCOMPLETE | Existing CCAAS component remains a baseline feasibility test, not strict policy enforcement. |
| Actual orderer administration and `osnadmin` strict mTLS | INCOMPLETE | Existing HTTP feasibility components are not an orderer listener or strict `osnadmin` integration. |
| No private keys in distributable CCAAS packages | INCOMPLETE | No strict CCAAS package was created or examined. |
| PQ3.5 temporary/permanent acceptance | PASS | The PQ3 isolated acceptance workflow passed both `rfc5612-test-only-v1` and `pactway-hybrid-certificate-v1`, including protected-evidence verification, on its tested head; see run [45066471774](https://github.com/vignatov/fabric-pq/actions/runs/45066471774). |
| Existing PQ4.0 regression | PASS | Full feasibility package passed locally with the component changes. |
| Baseline Raft rollback characterization | INCOMPLETE | Not rerun for this worktree; its earlier observed panic is not PQ4 protection. |
| Dedicated full acceptance CI and independent review | INCOMPLETE | Historical Verify Build, PQ4.0 Feasibility, PQ4.0B Component Checks and PQ3 isolated acceptance runs passed on their tested heads. Current PQ4.0E.2 results are in the [acceptance report](pq4.0e2-acceptance.md). The PQ4.0B workflow covers components only; full network acceptance and independent review have not occurred. |

### Negative-case accounting

| Required case | Gate result | Current boundary |
| --- | --- | --- |
| 1. Missing bootstrap policy | INCOMPLETE | In-memory verifier rejects it; node startup is not wired. |
| 2. Invalid signature | INCOMPLETE | Verifier rejection tested; node startup is not wired. |
| 3. Stale/conflicting checkpoint | INCOMPLETE | In-memory verifier rejection tested; protected durable state is absent. |
| 4. Wrong network/node | INCOMPLETE | Verifier rejection tested; independent node provisioning is absent. |
| 5. Classical-only KEM | PASS | Real strict `comm` listener and cloned credentials reject with key-exchange diagnostics. |
| 6. TLS 1.2 | PASS | Real strict `comm` listener and cloned credentials reject with version diagnostics. |
| 7. Classical-only endpoint identity | PASS | Component strict client and mTLS server reject classical identities. |
| 8. Missing required client identity | PASS | Component mTLS server rejects a missing client certificate. |
| 9. Missing/inconsistent channel capability | INCOMPLETE | Capability and binding checks require complete adversarial and recovery evidence. |
| 10. Authorized configuration weakening PQ4 | INCOMPLETE | No Fabric-authorized PQ4 configuration update tested. |
| 11. Unsupported peer and orderer | INCOMPLETE | No actual new capability or recorded binaries. |
| 12. Plaintext CCAAS metadata | INCOMPLETE | The earlier plaintext guard is test-only, not runtime enforcement. |
| 13. Policy loss on restart or credential recreation | INCOMPLETE | Credential clone/replacement and component listener recreation are tested; process restart and policy persistence are not. |
| 14. Weak client on a shared strict listener | INCOMPLETE | Component listener rejects weak clients but serves no hosted channel. |

## PQ4.0E.1 authenticated provenance update

The follow-up implementation adds a complete-history verifier and signing
helpers that require a successful replay from the registry's protected genesis
to a supported non-genesis configuration block. It uses Fabric's historical
block-signature verifier and configuration authorization, checks Raft metadata
using the native validator, and matches the result to the authenticated
Pactway policy/checkpoint. The verifier rejects an unauthorized intermediate
configuration even if the target block is well-formed.

Peer snapshot state provenance is not established by history replay or
import-time hash checks alone. PQ4.0E.2 implements a separate trusted-exporter
evidence flow, and PQ4.0E.3 demonstrates source-path authorization under
disposable-VM controls. This PQ4.0B report still records the transport gate as
**INCOMPLETE** because no PQ4.0B capability or network-wide enforcement proof
is added by that provisioning work.

Focused Fabric-history and anchor-issuance tests pass on Windows/amd64, and
the exact Linux race and vet commands pass locally in a disposable Go
container. The Linux protected-registry test, managed non-genesis orderer
join/promotion, and managed peer snapshot issuance/import/recovery integration
also pass locally. The hosted PQ4.0E.1 job passed on commit `1b47d8bf0`, but
Basic Checks failed and full unit/integration checks were skipped. Subsequent
PQ4.0E.2 hosted full-matrix and VM evidence, and the initial review, are
recorded in the [acceptance report](pq4.0e2-acceptance.md). Later-head checks,
trusted-provisioning evidence and follow-up review remain required. Therefore
PQ4.0E.1 acceptance remains **INCOMPLETE**; neither this update nor the
existing PQ4.0E process evidence closes PQ4.0B.

## PQ4.0E.2 snapshot evidence update

The peer snapshot signing API now requires an opaque staged-export result;
there is no raw-metadata signing overload. The exporter signature uses the
domain `fabric-pq/snapshot-export/v1` plus a NUL separator and binds the
network, channel, independently approved exporter and source ledger, trusted
genesis, verified target/configuration and source-history identities, both
native metadata byte hashes, the complete payload inventory, and
`pactway-pq-tls-v1`. Provisioning must supply the exporter key and expected
source-ledger identity from outside the snapshot package.

The peer approval uses the explicit `fabric-pq/peer-snapshot/v2` domain and
format. It binds the export-evidence digest and the approved exporter identity,
source-ledger identity and public key. The importer validates the sidecar,
checks the exact metadata and payload inventory, stages only approved native
files and retains the sidecar in protected state. Restart requires the same
evidence; absent or conflicting evidence keeps the channel closed. There is no
fallback to a v1 peer snapshot anchor. Managed protected snapshot-export RPCs
remain rejected; no remote export bypass was introduced.

The development trust boundary explicitly includes the approved exporter
process, its source ledger, the trusted provisioner/operator, and the isolated
host filesystem. A compromised trusted exporter can authenticate false state;
hashes do not prove that snapshot world state was derived from Fabric history.
See [PQ4.0E.2 trusted snapshot export](pq4.0e2-snapshot-provenance.md).

The focused Linux race-enabled native test exercises real Fabric snapshot
generation, approval, import and restart;
it rejects a self-consistent payload substitution with recomputed native
hashes but no fresh trusted-exporter approval, as well as altered metadata,
payload, exporter evidence, unexpected/missing files, symlinks, non-regular
entries, an unapproved exporter key, a wrong operator key, legacy v1 approval,
and missing evidence after restart. Initial hosted focused jobs, the managed
disposable-VM test and an independent review are recorded in the
[acceptance report](pq4.0e2-acceptance.md); full final-head CI and evidence of
the independently controlled provisioning workflow remain outstanding.
Consequently this result is not a PQ4.0E PASS and does not change the
**INCOMPLETE** PQ4.0B decision.

## Lifecycle review stop

The actual orderer `BlockWriter` publishes the new bundle before appending
the configuration block. `TestGoodWriteConfig` observes ledger height 1 at
bundle publication and height 2 in the post-append activation callback.
The orderer's block metadata also reads the active configuration sequence
when writing the block; simply moving the bundle update after append would
change that behavior. On the peer, configuration application occurs during
block validation, before `StoreBlock` retrieves private data and commits the
block. Bundle callbacks immediately update dependent resources.

The current implementation has no reviewed barrier tying those activation
points to the signed preparation, durable Fabric commit and protected local
checkpoint. A post-commit-only checkpoint callback cannot establish that an
unauthorized or inconsistent configuration was never exposed. A proposed
solution must specify and test peer and orderer pre-activation authorization,
concurrent channel use, leader/follower behavior, durable journal ordering,
and recovery for crashes before and after each ledger/checkpoint write.
On an unauthorized committed configuration it must persistently fail closed
across restart, rather than resume serving the earlier channel state. This is
an architecture-review request, not a finding that a safe design is
mathematically impossible. The candidate lifecycle protocol and required
falsification tests are captured in the [configuration activation
ADR](adr-config-activation.md), whose status is proposed and unapproved.

The independently constructed gossip credentials and Gateway connection
factory also do not carry the new policy; Gateway can select plaintext when
roots are absent. Proving all participating peer/orderer outbound paths
requires the corresponding PQ4.3 transport propagation. A bounded candidate
deferment is to prove only explicitly enumerated peer/orderer, delivery and
gossip paths in an isolated network and list all others as uncovered; it
requires separate approval and cannot count as full-network protection.

CCAAS metadata/runtime, the shim server, admin HTTP and `osnadmin` each need
the PQ4.4 endpoint enforcement. A bounded candidate is a strict, runtime-keyed
CCAAS registration stream and the actual orderer admin API with strict
`osnadmin`, independently tested for every specified negative case. It also
requires separate approval if deferred; both proofs are mandatory for this
gate and therefore remain INCOMPLETE.

## Executed commands

All commands below ran in the environment above. Package arguments are Go
import paths.

```text
GOFIPS140=off GOFLAGS=-buildvcs=false go test -mod=vendor -race -count=1 github.com/hyperledger/fabric/internal/pkg/pqtransport github.com/hyperledger/fabric/internal/pkg/comm github.com/hyperledger/fabric/integration/pq4/feasibility
PASS
GOFIPS140=off GOFLAGS=-buildvcs=false go vet -mod=vendor github.com/hyperledger/fabric/internal/pkg/pqtransport github.com/hyperledger/fabric/internal/pkg/comm github.com/hyperledger/fabric/integration/pq4/feasibility
PASS
make linter
PASS (0 issues in ./... and ccaas_builder)
GOFIPS140=off GOFLAGS=-buildvcs=false go test -mod=vendor -race -count=1 -run "^TestFabricCommServerCredentialsPreserveTLSMinimum$|^TestStrictServerCredentialsClone$|^TestAuthenticatedPolicyFabricComm$|^TestStrictCommListenerRestart$" github.com/hyperledger/fabric/integration/pq4/feasibility github.com/hyperledger/fabric/internal/pkg/comm
PASS
GOFIPS140=off GOFLAGS=-buildvcs=false go test -mod=vendor -race -count=10 -run "^TestStrictCommListenerRestart$" github.com/hyperledger/fabric/integration/pq4/feasibility
PASS
GOFIPS140=off GOFLAGS=-buildvcs=false go test -mod=vendor -count=1 -run ^TestGoodWriteConfig$ github.com/hyperledger/fabric/orderer/common/multichannel
PASS
```

Intermediate focused runs failed to compile because of a syntax error and an
unused variable during test edits. Both were corrected and the relevant
race-enabled tests above passed afterward. Network acceptance, unsupported-binary tests and the Raft rollback test were
not run locally. Full Verify Build and PQ3 temporary/permanent profile
acceptance ran in GitHub Actions and passed on the commit above; this does
not provide the missing network-wide PQ4 evidence.

The first PR `Basic Checks` run failed on two lint rules for one integer loop
and one direct protobuf field access. These were changed to integer range and
the generated `GetSequence()` accessor. A follow-up local `make linter` run
reported zero issues in both the root module and `ccaas_builder`. The old
TLS-minimum feasibility test also encoded the prior constructor downgrade;
it now verifies that original and cloned credential factories preserve an
explicit TLS 1.3 minimum and report the matching `Info()` version.

## PQ4.0C activation proof

**Architecture status: INCOMPLETE.** The scope of this follow-up is the local
write-ahead protocol and native lifecycle seams. Node startup, channel RPC and
background admission, and consensus runtime stay on their existing paths.

| Property | Evidence and scope |
| --- | --- |
| Independent Fabric and operator authorization | The peer proof uses a real MSP-signed update, V20 config validation and `Channel.Apply` on a private bundle. It exercises both authorizations, each alone and a native commit without an authorization journal. Existing policy tests cover profile downgrade, stale versions and conflicting digests. |
| Serving visibility and native peer restart | The peer proof separates the private config validator and public `BundleSource`; its actual committer callback observes the previous serving bundle. The reopened kvledger config block and state DB must agree before startup publication. The proof tests a matching and mismatching binding after genesis initialization. |
| Native orderer metadata | The orderer proof uses the real synchronous writer and file ledger, checks config sequence, last-config metadata, the real block signature and Raft metadata bytes, and verifies the following block. It exercises a gate lease that is cancelled and drained before append. |
| Raft leaders, followers and startup | The proof models the replay-complete input and exercises the shared native writer. Production coverage still needs a guard before Raft membership/options mutation, a channel-local stop outcome owned by the Raft loop, and a native replay-complete signal. The direct follower append path also needs its guard. |
| Transport and cross-channel service behavior | PQ4.0B provides strict comm component tests. Full coverage requires generation checks in service readers, callback staging, approved shared trust resources, and listener/dialer and connection-lifetime integration. |

### Process-crash matrix

`TestPQ40COrdererCrashRecovery` starts a separate test process for each row and
exits from the selected hook without defers. The parent reopens the local
Fabric ledger and protected store, runs recovery twice, and counts checkpoint
writes. All 15 subprocess cases passed in the first Linux proof run below.
Directory sync and rename hooks test process loss,
including a rename visible to the next process before directory sync. They do
not simulate power loss or interrupt a kernel write.

| Exit hook | Persisted state at exit | Recovery and serving decision |
| --- | --- | --- |
| Before prepare and after the prepared journal file sync before rename | Prior ledger and checkpoint; no installed journal | Match and serve the prior configuration. |
| After durable preparation | Prior ledger and checkpoint; PREPARED | Confirm the candidate is absent; record ABORTED and serve the prior configuration. |
| After durable commit intent and at native writer append entry | Prior ledger and checkpoint; COMMIT_PENDING | Confirm the candidate is absent once native replay settles; record ABORTED and serve the prior configuration. |
| After native append and after ledger directory sync | Candidate ledger block; prior checkpoint; COMMIT_PENDING | Revalidate both authorizations, advance exactly once and serve the candidate. |
| After syncing the checkpoint temporary file | Candidate ledger block; prior installed checkpoint; COMMIT_PENDING | Replace the old checkpoint once and serve the candidate. |
| After checkpoint rename and after directory sync | Candidate ledger block and new visible checkpoint; COMMIT_PENDING | Authenticate both and serve the candidate with zero additional checkpoint writes. |
| Before, during and after serving resource publication | Candidate ledger and checkpoint; COMMIT_PENDING | Rebuild publication from trusted state, then open the candidate generation. |
| After durable ACTIVE journal and after opening the gate | Candidate ledger, checkpoint and ACTIVE journal | Restore the active generation with zero additional checkpoint writes. |
| Peer commits without a preparation record | Candidate peer ledger and prior checkpoint | Persist quarantine, leave admission closed on repeated recovery. Covered by `TestPQ40CPeerActivation/committed_without_preparation`. |
| Simulated native commit error before or after append | COMMIT_PENDING and prior checkpoint, with either prior or candidate ledger | Keep admission closed on error and reconcile against the actual ledger. Both cases passed in `TestPQ40COrdererUncertainCommit`. |

### PQ4.0C test provenance

- Base commit `b91dd57c781f3ce5c848769e1a3ec3e87f7a4116`, verified against
  `origin/main` before branching.
- First proof commit `243d6d2a2b1ff2ed1d62f82b67e92227c36b0aa0` on Ubuntu
  24.04, Go 1.27.4, Linux amd64. The focused race tests and vet passed, and
  PQ4.0 Feasibility and PQ4.0B Component Checks passed. Basic Checks flagged
  one Go literal lint and skipped dependent Fabric tests on that run.
  [Verify Build 45081026724](https://github.com/vignatov/fabric-pq/actions/runs/45081026724).
- A Windows amd64 Go 1.27.4 check cross-compiled and vetted the Linux proof.
  Native Windows PQ4.0 feasibility and policy tests passed. The full existing
  `comm` suite failed `TestNewGRPCServerInvalidParameters` on Windows socket-error
  wording. The Linux PQ4.0B component job passed the `comm` suite.
- The **PQ4.0C Activation Proof** job records the exact tested commit, Go
  version, Linux runner and FIPS mode. It runs the following commands:

```sh
GOFIPS140=off go test -mod=vendor -race -count=1 -v -run '^TestPQ40C' ./core/peer ./orderer/common/multichannel ./internal/pkg/pqtransport/activation/...
GOFIPS140=off go vet -mod=vendor ./core/peer ./orderer/common/multichannel ./internal/pkg/pqtransport/activation/...
```

The existing Verify Build jobs cover Basic Checks, lint, PQ4.0 feasibility and
PQ4.0B components, and the Fabric unit and integration suites. PQ3 acceptance
runs in its existing workflow. A build or cross-compilation alone does not
establish a Linux crash-recovery result.
## PQ4.0D Raft quarantine and replay evidence

**Overall PQ4.0B gate remains INCOMPLETE.** See the
[native interception diagram, quarantine transitions, and replay contract](adr-config-activation.md#pq40d-native-orderer-lifecycle).

The local `General.PQActivation.Channels` selector is an isolated-development
opt-in. Removing a channel selects baseline behavior without checking its
signed protected checkpoint. Production qualification requires protection
selection bound to signed bootstrap policy and protected state, with refusal
when the local selector disagrees.

| Path | Production boundary | Evidence |
| --- | --- | --- |
| Raft leader | Verify staged approval before proposal and exact ordered block before native apply | Native restart harness exercises the real leader proposal and application paths. |
| Raft follower | Run the same ordered-block guard before changing block or membership state | Three native Raft replicas with a test transport exercise follower quarantine, quorum survival, and ordering a new block on a separate classical channel. |
| Snapshot and eviction | Verify signed history before restoring membership or writing catch-up blocks | Incoming Raft snapshot test supplies a signed newer config and checks that missing approval leaves the ledger untouched. |
| Participation follower | Verify genesis and each config before raw append or verifier updates | Focused append coverage and a TLS block-pull test through registrar promotion and native Raft replay. |

The protected promotion test joins through the registrar using a signed
membership block. The participation follower pulls only through that block.
After promotion, a newer committed configuration arrives through native Raft
and pauses before ledger append. The test observes the native commit index
ahead of the applied index, closed broadcast and delivery admission, and no
configuration publication. Releasing the append lets the node apply the
expected block, publish its configuration, and open admission. The test runs
real Raft replicas with a controlled test transport and a local TLS delivery
fixture. It passed under the race detector on `e7ec9fe108990b3a5a675987aefb9ffbd4d1bb46`.
[Linux promotion evidence](https://github.com/vignatov/fabric-pq/actions/runs/45153492245/job/137620512128)

The Linux restart harness interrupts a subprocess after persisting the Raft
commit but before the guard, after authorization but before native apply,
after the native append but before checkpoint publication, and after native
snapshot persistence but before catch-up append. It reopens the same WAL,
snapshot, and file ledger, checks repeated quarantine or authorized recovery,
and verifies the recovered Fabric block metadata and signature.
The subprocess runs the native Raft chain with a test support adapter.
CI records that test executable and the separately built orderer binary.

On revision `e1b5c0c3ded096bdd5686d2720da61594d659333`, Ubuntu 24.04 with
Go 1.27.4 and `GOFIPS140=off` passed the race-enabled Raft subprocess
cases, follower-quorum and snapshot refusal cases, and the Raft, follower,
and delivery suites. The job log records both binary SHA-256 digests.
[PQ4.0D Linux test log](https://github.com/vignatov/fabric-pq/actions/runs/45107469515/job/137471930424)

The dedicated PQ4.0D job records the tested revision, binaries, Linux runner,
Go version, and test output. See the PR checks for executed results, including
PQ4.0C, PQ4 components, Fabric unit and integration tests, and both PQ3 isolated
profiles. Endpoint-level enforcement, a distributed crash matrix, and
full shared TLS callback and resource publication remain open evidence.
Full network qualification also requires TLS-first bootstrap across shared
listeners, per-service and stream admission, the authenticated
`PactwayPQTransportV1` capability, and strict CCAAS and orderer administration.
The process-crash tests provide no evidence for power loss or privileged host
rollback.
# PQ4.0B.1 legacy startup boundary

PQ4.0B remains **INCOMPLETE**. Legacy PQ4.0E protected channels remain under
authenticated enrollment and the trusted launcher; ordinary baseline channels
retain unmanaged Fabric startup. New capability-bearing channels require both
fresh genesis and independently authenticated managed policy. A competing
unmanaged process with no enrollment evidence cannot recognize an otherwise
identical legacy protected ledger. Preventing that process is a trusted
provisioner responsibility; independently discoverable enrollment history is
future production hardening. Capability recognition does not establish
network-wide strict TLS. Implementation and final-head acceptance evidence for
PQ4.0B.1 remain incomplete until independently reviewed.

Early development evidence is separate from final-head acceptance. For commit
`3759968ad8b88064022056a48b020646c914e483`, [Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/46174609096)
failed capability checks, Basic Checks and PQ4.0E admission checks; unit and
integration jobs were skipped. The [PQ3 run](https://github.com/vignatov/fabric-pq/actions/runs/46174608904)
failed during temporary-profile acceptance. The capability check failure was a
nil test fixture, the lifecycle failures were missing genesis readers in test
fixtures, and Basic Checks reported formatting and protobuf getter issues.
These were addressed in later commits. For commit
`f3ad03de5a8a75d1963f3a1579cc2bb1584f0d5f`, the [real-capability binary step](https://github.com/vignatov/fabric-pq/actions/runs/46175305191)
passed against the configured older Pactway and upstream binaries; its
[Basic Checks](https://github.com/vignatov/fabric-pq/actions/runs/46175305129)
failed on a protobuf getter lint and unit and integration jobs were skipped.
These results are not final-head evidence, and skipped jobs are not passes.
For commit `50f9f3f9fb475fedb82742b7196c09b8d574b1ed`,
[Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/46175600895)
failed Basic Checks on another protobuf getter and the managed-binary test
because its binary filenames did not match the authenticated launcher contract;
dependent unit and integration jobs were skipped. Superseded runs for commits
`3a7c4ba56`, `f3ad03de5` and `90b87e370` were cancelled while in progress;
their incomplete jobs are not passes.

## PQ4.0B.3 bounded development acceptance

The predecessor merged at `095a7500c03e1515811578bf0e492fca71ddda48`. [PR #20](https://github.com/vignatov/fabric-pq/pull/20)

The review of `e4e97514d9fc407e58015015f43e8e41726cf208` supports B.3 development acceptance under the managed deployment assumptions. The acceptance report records the deployed CCAAS and admin results and the component evidence for individual handshake failures. [PR #21 review](https://github.com/vignatov/fabric-pq/pull/21#issuecomment-7426491460) [B.3 architecture](pq4.0b3-architecture.md) [B.3 acceptance report](pq4.0b3-acceptance.md)

At this historical B.3 checkpoint, PQ4.0B remained **INCOMPLETE** pending
separate final cross-milestone acceptance and PQ4.1 was unauthorized. Current
administrative status is stated at the top of this report.


## Current PQ4.0B.4 assessment

The B.4 assessment reconciles later B.1–B.3 evidence, the bounded Pass 3
F01/F04 review, and the merged F02 supervisor. PR #23 supplies native evidence
for one-member admin rotation, durable blocking, and authenticated continuation
on a single trusted VM. The historical private-data failure and its passing
retry remain separately recorded. The final B4-R06 evidence was accepted by
the technical reviewer and the project owner subsequently confirmed final
PQ4.0B approval for PQ4.1 continuation. The separately authenticated durable
approval reference remains unavailable and is recorded as a provenance gap.
[PQ4.1 reconciliation](pq4.1-gap-analysis.md#administrative-baseline) ·
[B.4 acceptance report](pq4.0b4-acceptance.md) ·
[31-row evidence matrix](pq4.0b4-evidence-matrix.json) ·
[Findings](pq4.0b4-findings.md)
