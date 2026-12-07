# PQ4.0 transport inventory

**Current status: this inventory is the source/evidence input to the
owner-authorized PQ4.1 audit.** The integrated B.4/F02 source is merged and
reconciled in [pq4.1-gap-analysis.md](pq4.1-gap-analysis.md). The endpoint
inventory below remains historical-by-milestone; it is not replaced by
production certification.

## PQ4.0B.2 current audit

This audit records the B.2 milestone. The table below records where the native paths construct their transport and
what the Linux runs observed. The [N22 acceptance evidence](pq4.0b2-acceptance.md#n22-native-transport-attribution)
records the test cases and evidence boundaries.

| Path | Source and policy | Linux runtime evidence |
| --- | --- | --- |
| Shared peer gRPC listener | [Managed peer startup](../../internal/peer/node/start.go) passes the authenticated policy to the common server and registers Endorser, Gateway, Discovery, Deliver, Snapshot and gossip on that listener. | Signed Discovery and all three Deliver methods returned channel data over the expected peer leaf before and after restart. Snapshot generation on the protected channel returned FailedPrecondition. Lifecycle endorsement and Gateway routing ran across both organizations. The private-data call exercised genesis without a private-data payload. |
| Peer gossip | [Managed peer startup](../../internal/peer/node/start.go) gives gossip a strict dialer backed by [credential support](../../internal/pkg/comm/connection.go). [Gossip connection cache](../../gossip/comm/conn.go) validates the admission generation and records authenticated connections. | R03, R04 and R07 identified native cross-organization links, rejected stale work and exercised recovery. N14 observed cache retirement and fresh authenticated gossip on both peers. |
| Peer-to-orderer block delivery | [Delivery service](../../core/deliverservice/deliveryclient.go) passes the startup policy to the [native block delivery dialer](../../common/deliverclient/blocksprovider/adapters.go) with channel orderer roots. [Block receiver](../../common/deliverclient/blocksprovider/block_receiver.go) records the stream that supplied an accepted block. | SampleOrg and SecondOrg accepted block 8 and then block 10 after block 9 rotated trust. Each used a different TCP connection with the configured orderer leaf before and after rotation. This rotation fixture uses Raft orderers. |
| Peer SmartBFT block and header delivery | [Peer delivery](../../core/deliverservice/deliveryclient.go) selects the BFT deliverer for the cluster policy. Both the [block requester](../../common/deliverclient/blocksprovider/delivery_requester.go) and [header monitor](../../common/deliverclient/blocksprovider/bft_censorship_monitor.go) dial the general orderer Deliver listener with the peer's authenticated transport policy and channel-derived roots. | In each Linux run, the managed peer committed a transaction from one full-block source and verified header-only attestations from three other orderers for the same block. All four streams matched the expected orderer leaves and used fresh strict TLS. |
| Gateway remote endorsers and orderers | [Gateway endpoint factory](../../internal/pkg/gateway/endpoint.go) inherits the peer policy and uses discovered roots and the configured client key pair for remote endorsement and submission. | N14 observed accepted remote endorsements and orderer submissions, tracked the specific sockets through retirement and asserted replacement connections in both organizations. |
| General orderer gRPC listener | [Orderer startup](../../orderer/common/server/main.go) passes the authenticated policy to the general listener and registers AtomicBroadcast. | The managed restart fixture attributed successful Broadcast and Deliver to the configured strict listener leaf. The three-orderer fixture covers six incompatible handshake cases. |
| Raft Step and Submit | [Cluster server setup](../../orderer/common/server/main.go) applies the policy to the shared or separate listener and the cluster client. [Cluster dialer](../../orderer/common/cluster/util.go) carries the policy alongside the membership verifier. | Shared and separate listeners received native consensus RPCs with verified member leaves. R08 and N14 identified replaced native connections. R15 accepted the replacement membership leaf after recovery. Forwarding uses the cluster streams. Direct application attribution in these traces covers consensus RPCs. |
| SmartBFT consensus | The [SmartBFT consenter](../../orderer/consensus/smartbft/consenter.go) registers ClusterNodeService and constructs its authenticated dialer from the managed cluster TLS configuration. The [cluster service](../../orderer/common/cluster/clusterservice.go) authenticates signed membership and binds it to the TLS session before dispatch. | Four managed orderers served a quorum-verified SmartBFT block on each run. The tests matched native messages to their sender leaf and exact shared or separate receiving listener. The baseline SmartBFT channel shared strict listeners with a protected Raft channel. |
| Orderer block pull for follower and Raft catch-up | [Follower factory](../../orderer/common/follower/block_puller.go) and [Raft block puller](../../orderer/consensus/etcdraft/blockpuller.go) inherit the cluster client's strict options and use channel orderer roots. [Block puller](../../orderer/common/cluster/deliver.go) attributes the verified sequence to its Deliver stream on the general listener. | The former leader in the separate-listener topology pulled block 3 over the general listener of a surviving orderer before returning to Raft. The test matched the endpoint and its expected leaf. |
| Peer and orderer-facing Fabric CLI | [Peer client](../../internal/peer/common/peerclient.go) and [orderer client](../../internal/peer/common/ordererclient.go) use [CLI options](../../internal/peer/common/common.go) and shared strict comm credentials when the trusted launch environment selects the profile. | Native peer channel join, fetch and update completed. Each command verified the expected strict listener leaf and negotiated TLS 1.3 with X25519MLKEM768. Fetch returned the expected block and update committed the expected config. Both native client constructors independently passed the weak-endpoint rejection matrix. |
| Native discovery CLI and other discovery or event clients | [discover stub](../../discovery/cmd/stub.go) uses the [CLI comm factory](../../cmd/common/comm/client.go). The factory supports the trusted standalone profile and takes CLI-supplied TLS material. SDK and generated gRPC clients receive transport credentials from their caller. | The standalone discover config command returned SampleOrg's channel configuration over the verified peer connection after correcting its certificate hash. The CLI independently passed the weak-endpoint rejection matrix. Both organizations used filtered events for commit status in the managed topology. |
| Native Go chaincode registration and execution | [Peer startup](../../internal/peer/node/start.go) creates a separate ECDSA or ML-DSA-65 CA according to policy and gives the [registration authenticator](../../core/chaincode/accesscontrol/access.go) the same CA. The [vendored Go shim](../../vendor/github.com/hyperledger/fabric-chaincode-go/v2/shim/internal/config.go) reads the provisioned CA and mTLS files and applies the authenticated profile propagated by the managed peer launcher. | The strict shim independently passed the weak-endpoint rejection matrix. In the managed Docker run, both deployed Go containers endorsed a write that committed VALID on both peers and then returned the committed value on query. Each peer matched the verified shim leaf on both completed transactions to the certificate from its exact container. |
| Peer and orderer operations APIs | Managed [peer](../../internal/peer/node/start.go) and [orderer](../../orderer/common/server/main.go) operations pass the policy to [fabhttp](../../common/fabhttp/tls.go), which requires TLS, client authentication and roots. | Both processes returned HTTP 200 for /version on strict mTLS, rejected classical-only key exchange and rejected missing client identity. |
| Orderer administration and CCAAS | The managed [administration listener](../../orderer/common/server/main.go) inherits fabhttp policy. [osnadmin's own HTTP client](../../internal/osnadmin/httpclient.go) is a separate TLS factory. Peer-to-external-chaincode has an independent [runtime and TLS factory](../../core/chaincode/extcc/extcc_handler.go). | Managed admin HTTP tests attributed participation GET and protected DELETE refusal to the configured strict listener and exercised an authorized update. Full administration and CCAAS certification remain deferred. |

Linux attribution covers the managed Raft topology and the participating
clients exercised above. Standalone CLI and Go shim enforcement is
covered with a trusted launch selection. Deployed Go chaincode execution
is covered for the two-organization Docker fixture. Native SmartBFT
consensus and peer-side block and header delivery are covered for the
baseline SmartBFT channel on managed strict listeners. Protected-channel
activation and recovery remain Raft-only.

The [current checkout reconciliation](pq4.0b2-acceptance.md#current-checkout-linux-reconciliation)
records the historical review blockers. PQ4.1 treats them according to the
later B.4 administrative and evidence reconciliation rather than erasing the
former INCOMPLETE status.

## Historical baseline inventory

Status: **baseline audit, not a PQ4 security claim**. The baseline is
`b10ce3a47dc62c6aee4d2de92e7bf70d7ba86012`; the existing network uses
ECDSA TLS certificates, and no PQ4 transport policy exists. Go's defaults
may negotiate hybrid key exchange on some links; no baseline network
handshake evidence establishes which group was used.

A subsequent focused component adds an opt-in strict policy to `comm`, tested
with real `comm` listeners and client configuration. No peer or orderer
startup path selects it, and independently constructed gossip, Gateway,
CCAAS and administration transports remain uncovered. The table below
describes the existing network, not an integrated PQ4 deployment. See the
[PQ4.0B gate report](pq4.0b-gate-report.md).

The revised PQ4.0 design requires strict policy at bootstrap and on every
protected listener and endpoint. Any listener serving a PQ4-required channel
must enforce the strict listener profile for all connections. In strict
mode, CCAAS `tls_required=false` is invalid regardless of
`client_auth_required`.

The new scope requires CCAAS as well as administration. "Required" below
means a future PQ4 acceptance obligation, not that the baseline satisfies it.
Unless noted, endpoint values are from
[PQ3 Compose](../../integration/pq3/compose.yaml) and
[its workflow](../../integration/pq3/pq3.sh). The peer and general orderer
listeners use [comm](../../internal/pkg/comm/server.go), whose server
credentials permit TLS 1.2 and TLS 1.3; its clients also permit TLS 1.2.
Normal Go hostname verification applies unless the caller sets a hostname
override. The baseline peer and general orderer settings do not require
client TLS certificates. Transport and enrollment credentials are distinct.

| Path and PQ4 scope | Baseline endpoints, construction, credentials and trust | Baseline status and missing proof |
| --- | --- | --- |
| Org1 and Org2 clients to either peer: required | CLI clients use `comm.ClientConfig` via [peerclient.go](../../internal/peer/common/peerclient.go) and [common.go](../../internal/peer/common/common.go); peers serve `peer0.org1.pactway.local:7051` and `peer0.org2.pactway.local:8051`. Each peer loads its own generated TLS server key/cert; CLI supplies the target org's TLS CA. The demo does not configure peer mTLS. | TLS with ECDSA server authentication; TLS 1.3 is supported but the negotiated group is unrecorded. Both orgs and cross-org endorsement connections need actual PQ4 evidence. |
| CLI to orderer broadcast and lifecycle operations: required | [ordererclient.go](../../internal/peer/common/ordererclient.go) uses `comm.ClientConfig` to connect to `orderer0.ordererorg.pactway.local:7050`; the CLI supplies OrdererOrg's TLS CA and the orderer loads its TLS server cert/key. General TLS client authentication is off in the baseline. | ECDSA server authentication; TLS 1.3 supported, group unobserved. Requires strict client and listener policy. |
| Peer to orderer for block delivery: required | The peer initiates the TLS connection to the orderer's general listener; blocks flow back from orderer to peer on that stream. [deliveryclient.go](../../core/deliverservice/deliveryclient.go), [config.go](../../core/deliverservice/config.go) and [adapters.go](../../common/deliverclient/blocksprovider/adapters.go) copy `comm.ClientConfig` and add channel-derived orderer TLS roots; peer client certs are loaded when client authentication is configured. | Baseline orderer server authentication is ECDSA; general listener does not require mTLS. TLS 1.3 is supported; group unobserved. Do not describe the data direction as a separate orderer-initiated handshake. |
| Peer to peer gossip: required | Peers' shared gRPC listeners use their node TLS credentials. [secureDialOpts](../../internal/peer/node/start.go) obtains `CredentialSupport.GetPeerCredentials`; [connection.go](../../internal/pkg/comm/connection.go) combines configured and channel-derived peer TLS roots and holds a client certificate. | TLS is enabled in Compose but inbound peer mTLS is off. TLS 1.3 is supported, group unobserved. Test real gossip in both directions and policy preservation across root/cert updates. |
| Gateway to remote endorser/orderer: required when used | Gateway is registered on the peer listener. [endpoint.go](../../internal/pkg/gateway/endpoint.go) constructs new `comm.ClientConfig` objects using discovered endpoint roots and the configured client certificate/key. Client TLS is enabled based on the presence of roots. | Current endpoint factory can select plaintext when roots are absent; inspect actual demonstration traffic and reject missing roots in strict mode. TLS 1.3 is supported when TLS is enabled; no negotiated evidence exists. |
| Gateway, discovery and event/deliver clients to peers: required when used | The services are registered on the same peer gRPC server in [start.go](../../internal/peer/node/start.go). A client's TLS constructor and CA depend on the client/tool; peer identity and optional mTLS match the first row. | The existing CLI workflow is not evidence that every Gateway/discovery/event API path was exercised. Identify participating clients and verify their actual connections in PQ4. |
| Orderer to orderer Raft: required | [orderer server setup](../../orderer/common/server/main.go) creates the cluster dialer and either reuses the general listener or creates a separate `comm` listener. It loads cluster client/server certs and configured TLS roots; the separate listener requires verified client certs, and cluster identity checks are additional to TLS. | The baseline has one orderer: no inter-orderer connection is demonstrated. Go TLS 1.3 is available, but neither a Raft handshake nor its group/authentication has been observed. Test multiple orderers and both listener configurations where supported. |
| `osnadmin` to orderer admin API: required | `cli-orderer-admin` connects to `orderer0:9443`. [osnadmin](../../cmd/osnadmin/main.go) loads OrdererOrg's CA and node client cert/key; [HTTP client](../../internal/osnadmin/httpclient.go) creates its own `tls.Config`. [fabhttp](../../common/fabhttp/tls.go) loads the orderer server cert/key and client-root CA. Compose requires mTLS. | Separate HTTP TLS constructors permit/default to TLS 1.2 and TLS 1.3. ECDSA authentication; actual group unobserved. Cannot be covered by changing `comm` alone. |
| Org1 and Org2 peers to their own CCAAS servers: **required** | [externalbuilder](../../core/container/externalbuilder/instance.go) reads `connection.json` and builds `comm.ClientConfig`; [extcc](../../core/chaincode/extcc/extcc_handler.go) dials the chaincode server. The baseline package sets `tls_required: false`; [chaincode server](../../integration/pq3/chaincode_server.go) sets `Disabled: true`. | **Plaintext**, not a local loopback link: the services communicate over the internal Compose network. A component test confirms the actual external-builder metadata reader and runtime register over plaintext even if `client_auth_required` is true while `tls_required` is false. No certificate, trust anchor or mTLS exists on these links. A separately TLS-enabled shim fixture accepts both hybrid and classical-only connections; its TLS loader sets a TLS 1.2 minimum and `TLSProperties` exposes no strict group setting. Secure both links and independently prove server-side enforcement. |
| Other chaincode-to-peer listener: separate from CCAAS | [peer startup](../../internal/peer/node/start.go) creates a separate `comm` chaincode listener. With peer TLS enabled it creates a self-signed chaincode CA, server certificate and required client certificate authentication. | Not the peer-initiated CCAAS connection above. Determine actual use in the PQ4 demo and explicitly classify it; do not assume the enrollment TLS CA or CCAAS TLS policy governs this separate listener. |
| Peer/orderer operations APIs: local-only baseline; outside the stated transaction-path claim unless explicitly added | [peer sample](../../sampleconfig/core.yaml) binds operations to `127.0.0.1:9443`; [orderer sample](../../sampleconfig/orderer.yaml) uses `127.0.0.1:8443`. TLS is disabled by default; Compose does not publish ports. | Local process/container exposure is not post-quantum protection. Reassess if bindings, container access or usage change; no TLS/mTLS/group is present in the default configuration. |
| Compose health probes: local-only; excluded from transaction-security claim | Container health checks open local TCP connections to the peer/orderer/CCAAS listeners; they do not complete TLS or send transaction payloads. | Not evidence of endpoint authentication or a protected application connection. |

## Cross-cutting gaps

- [Server credentials](../../internal/pkg/comm/creds.go) explicitly set the
  server minimum to TLS 1.2, including on credential clones. A
  [component test](validation-and-evidence.md#observed-results) confirms
  actual TLS 1.2 negotiation after each reset.
  [Dynamic credentials](../../internal/pkg/comm/creds.go),
  [connection management](../../orderer/common/cluster/connectionsmgr.go),
  delivery and Gateway factories must preserve any future policy and reject
  incompatible cached connections.
- [Certificate generation](../../cmd/pactway-pq-gen/main.go) creates fresh
  per-organization ECDSA TLS authorities and separate server/client leaves;
  enrollment identity and TLS keys are not interchangeable. CCAAS
  `connection.json` can contain a PEM client private key, so blindly placing
  it into distributed chaincode packages would leak credentials.
- TLS 1.3 capability in a constructor is not proof of hybrid negotiation,
  ML-DSA authentication, trust-chain validation or mTLS. Every required
  connection needs an observed, transaction-relevant acceptance record.
- This is a source inventory, not a complete runtime trace. Resolve remaining
  actual-use, external-client, credential-rotation and endpoint-binding
  questions before the architecture gate can pass.

## PQ4.0B.3 coverage

The [B.3 endpoint inventory](pq4.0b3-architecture.md#endpoint-audit) reconciles the CCAAS reader and runtime, independent shim server, orderer participation and native client, operations, native registration, and local diagnostics. [B.3 acceptance](pq4.0b3-acceptance.md) identifies current evidence levels.


## PQ4.0B.4 integrated assessment

The integrated endpoint inventory combines B.2 native attribution, B.3 native CCAAS and administration, and B.4 transaction and fail-closed publication evidence. The merged F02 supervisor adds mandatory signed admin credential selection, strict `osnadmin`, remote refusal of retired identities and exact quorum block verification on a single trusted VM. The mixed-listener follow-up verifies TLS 1.2, X25519-only exchange, missing client authentication, and channel ACL refusal on the shared native peer listener. Protected SmartBFT activation and arbitrary external clients remain outside the bounded claim. [B.4 matrix](pq4.0b4-evidence-matrix.json) · [B.4 acceptance report](pq4.0b4-acceptance.md)
