# PQ4.1 architecture: managed bootstrap and shared transport policy

## Purpose and scope

PQ4.1 establishes the authenticated local decision that selects strict
transport before peer, orderer or independent service listeners become ready.
It reuses the merged PQ4.0E enrollment/checkpoint lifecycle and B.1–B.4
transport/publication controls. It does not add another policy authority,
change consensus, qualify protected SmartBFT, or claim production
post-quantum PKI.

The required profile is `pactway-pq-tls-v1`:

- TLS 1.3;
- X25519MLKEM768 key exchange;
- verified ML-DSA-65 endpoint leaves;
- normal X.509 path, hostname, validity and usage validation;
- no resumed sessions or weaker fallback; and
- mutual authentication where the endpoint policy requires it.

The profile constrains endpoint leaves. It does not claim that issuing CA or
intermediate signatures are quantum resistant.

## Trust boundary

The approved development boundary trusts:

- the privileged provisioner that owns the authority key and signs enrollment,
  policy and operator transition documents;
- the Linux service manager and root-owned paths that prevent the service
  account from replacing the launcher, executable or enrollment inputs;
- the signed local activation/checkpoint store and its synchronized journal;
- the supplied peer/orderer executable at the approved absolute path; and
- the Linux host and kernel.

It excludes complete privileged-host compromise, simultaneous rollback of all
host state and secrets, production key custody, a universal competing-process
detector, distributed multi-host supervisor guarantees, and production
certification.

## Authenticated startup sequence

1. The trusted service definition invokes `pq-launcher` with the authority,
   signed manifest and signed protected history.
2. The launcher requires clean absolute paths, verifies both ML-DSA-65
   envelopes, binds network/node/generation and manifest digest, and validates
   the requested peer/orderer entry point.
3. Protected enrollment additionally opens the activation store, authenticates
   the policy signer, checkpoint version/digest, node policy and durable
   channel records, and rejects quarantine or unbound state.
4. The launcher replaces an inherited managed-enrollment handoff and executes
   only the signed executable and command.
5. The peer/orderer independently reloads and verifies the same evidence,
   compares the running executable, arguments and ledger path, and requires
   managed mutual TLS.
6. Each `comm` or `fabhttp` transport validates the authenticated policy and
   strict credentials before it is constructed. HTTP policy validation occurs
   before `net.Listen`; gRPC policy validation occurs before `Serve`.
7. Protected channel recovery rechecks genesis, committed config, world state,
   checkpoint and activation journal. Only then can the channel admission gate
   open.

An unmanaged baseline starts without enrollment, keeps the original Fabric
constructors and must reject a channel carrying
`PactwayPQTransportV1` rather than treating its ledger as protected.

## Policy authority and immutability

[`pqtransport.Policy`](../../internal/pkg/pqtransport/policy.go) is obtainable
only through signature, checkpoint, network and node verification. It exposes
cloned channel bindings and checkpoint observations, but no mutator. The
policy signer is separately pinned in enrollment and is required to differ
from the snapshot provisioning authority when both are configured.

Normal Fabric authorization and a separately signed local transition are both
required. The activation layer verifies the previous and next policy, node
checkpoint, configuration sequence and digest, Fabric transition, and native
ledger position before checkpoint advancement. A weakened or missing
capability, conflicting block identity, unauthorized approval, stale
checkpoint or uncertain native commit leaves admission closed, quarantined or
pending recovery.

## Transport ownership

| Endpoint | Policy owner and construction boundary |
| --- | --- |
| Peer shared gRPC | [Managed peer startup](../../internal/peer/node/start.go) gives the authenticated registry policy to the shared [`comm` server](../../internal/pkg/comm/server.go). Endorser, Gateway, Discovery, Deliver, Snapshot and gossip register on this listener. |
| Orderer general gRPC | [Orderer startup](../../orderer/common/server/main.go) gives the same node policy to the general server and AtomicBroadcast listener. Baseline and protected channels share the strict node floor when protected participation is enrolled. |
| Raft cluster | The cluster client and either the shared general listener or a separately configured cluster listener receive the same policy. The cluster `PredicateDialer` retains membership verification on top of TLS. |
| Gossip and block delivery | Peer gossip and peer-to-orderer block/header clients derive strict `comm.ClientConfig` values from managed credentials, channel roots and the node policy. Managed TLS rotation fences their active connections. |
| Gateway and discovery | Discovery is on the peer listener. Gateway remote endorser/orderer clients inherit the peer policy and managed client identity; configuration stages participate in shared publication fences. |
| Operations HTTP | Peer and orderer operations independently pass the node policy to `fabhttp`; protected mode requires strict TLS, client authentication and roots. |
| Orderer administration | The admin HTTP server receives either the node policy plus file credentials or an independently prepared strict service-credential snapshot. `osnadmin` constructs its own strict client from the trusted launch environment. |
| CCAAS client | The peer's provisioned service snapshot selects package, endpoint, server name, roots, server leaf and client identity. The connection is immutable and inherits the node policy. Package metadata cannot replace the provisioned endpoint. |
| Chaincode shim/listener | The peer creates a separate managed ML-DSA-65 CA and strict chaincode listener. The runtime propagates the required profile to the shim; an older unsupported shim/toolchain refuses strict selection. |

## Shared-listener rule

The authenticated policy is selected at node scope before the first channel is
known. Consequently, a listener on a managed node never attempts to derive its
TLS floor from the first channel request. Any protected channel causes the
listener's complete connection population to use the strict profile. A
baseline channel can function on that listener, but it cannot negotiate TLS
1.2, a classical-only key exchange or an incompatible endpoint identity.

Channel admission still remains channel-specific: strict transport gets a
request to the application layer, then the relevant protected generation,
channel ACL and consensus/application checks decide whether work is admitted.
This separation prevents a post-handshake channel check from being mistaken
for TLS enforcement.

## Publication, fencing and restart

Configuration and credential replacement use a shared admission barrier:

1. a worker reserves protected admission before commit and drains affected
   work;
2. the shared gRPC listener, gossip, Gateway, delivery and CCAAS transports
   are fenced and old accepted connections are retired;
3. candidate roots, identities and resources remain private;
4. after native commit, the activation owner reauthenticates checkpoint,
   ledger and bundle;
5. trust and serving resources are published under the coordination lock;
6. every protected channel in the group is rechecked; and
7. transports and channel generations reopen only after the complete group
   succeeds.

An uncertain or partial transition retains fences and admission barriers.
Restart then authenticates the checkpoint and journal; it does not fall back
to an older credential snapshot. The trusted F02 supervisor additionally
verifies planned identities, executable hash, systemd unit and enrollment
arguments, persists rollout state, and blocks failed readiness until an
authenticated recovery action.

## Compatibility and exclusions

- Unmanaged baseline nodes do not load PQ policy and retain supported classical
  Fabric constructors.
- A separate baseline SmartBFT channel can use a managed node's strict listener,
  but protected-channel SmartBFT activation is not enabled.
- The PQ3 baseline remains independently runnable and is an isolation control,
  not proof that a protected node is downgraded.
- CCAAS and administration retain B.3's independent service policies and
  credentials; PQ4.1 only documents and verifies their continued floor.
- External SDKs, arbitrary clients and quantum-resistant X.509 issuance are
  not covered by the endpoint-leaf claim.

## Forward dependency map

| Milestone | State after PQ4.1 audit | PQ4.1 boundary |
| --- | --- | --- |
| PQ4.2 — channel binding and downgrade rejection | **Already implemented and independently reviewed** in the B.1 capability and PQ4.0C/D activation chain. PQ4.1 reuses the evidence and the original fresh-genesis/non-removal rule. | No consensus, capability or activation redesign. |
| PQ4.3 — peer/orderer strict transport and rotation | **Implemented but additional milestone-specific acceptance is needed** for any future release/certification claim. B.2/B.4 already prove managed strict startup, shared listeners, client/server cloning, rotation, restart and recovery for the bounded Raft scope. | PQ4.1 supplies source/evidence attribution, not a duplicate transport implementation. |
| PQ4.4 — CCAAS and administration | **Already implemented and independently reviewed** within B.3's bounded claim, including independent service identities, endpoint pinning, strict CCAAS, admin and operations policy. | PQ4.1 verifies no alternate-listener bypass and does not modify the service controls. |
| PQ4.5 — end-to-end release validation | **Implemented in part; milestone-specific release acceptance remains genuinely needed.** The native acceptance, compatibility and exact-head CI infrastructure exist, but production release, external-client and privileged-host production claims are outside PQ4.1. | Run and record regression/evidence; do not convert it into production certification. |

The dependency map identifies reuse opportunities; it is not authorization to
mark PQ4.2–PQ4.5 complete.
