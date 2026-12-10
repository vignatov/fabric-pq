# PQ4.3 Fabric peer and orderer transport

Status **in progress**. Independent review is pending. The baseline is PQ4.2
merge `83a093786788497cef140b083ef258369cfac15c` (tree
`55f79d55962cfa39303fc0c9f84dd5165f6de223`).
[PQ4.2 independent acceptance](https://github.com/vignatov/fabric-pq/pull/25#issuecomment-7547127714)

Pactway launches with fresh protected channels. Authenticated block zero
contains `PactwayPQTransportV1`, and managed enrollment classifies each
protected channel as fresh. Legacy cohort and cutover approval are outside
this launch path. The strict profile requires TLS 1.3, X25519MLKEM768,
ML-DSA-65 server authentication, and verified ML-DSA-65 client authentication
where mTLS is required. Normal X.509 chain and hostname checks apply.
[Transport policy](transport-policy-enforcement.md)

## Connection inventory

| Path | Constructor and policy | Endpoint authentication | Reuse and retirement |
| --- | --- | --- | --- |
| Gateway to orderer Broadcast | Gateway endpoint factory calls `comm.ClientConfig` with the peer's authenticated enrollment policy and channel or configured override roots. Orderer startup applies its authenticated policy before registering AtomicBroadcast on the general listener. | Client verifies the orderer chain and hostname. The managed orderer verifies the ML-DSA-65 client leaf. Fabric validates the envelope separately. | Registry pools by channel and endpoint trust. Managed publication fences acquisition and closes the affected clients. |
| Peer to orderer Deliver | The peer passes its startup policy to the native delivery dialer. The dialer adds channel orderer roots before calling `comm.ClientConfig`. The general orderer listener serves Deliver. | Client verifies the orderer chain and hostname. The orderer verifies the client leaf and Deliver checks the signed request's TLS binding. | The peer keeps the block stream while its endpoint and identity are current. Endpoint refresh or the managed identity fence retires the stream. |
| Peer CLI to orderer Broadcast and Deliver | The native orderer client constructs `comm.ClientConfig` using the trusted standalone profile and operator-supplied TLS files. It connects to the general orderer listener. | The client verifies the orderer chain and hostname. The managed orderer verifies the presented client leaf. | Native commands own their RPC streams and connections for the command lifetime. A new process loads the current TLS inputs. |
| Peer gossip, both directions | The managed peer supplies the common server and the gossip dialer with its authenticated policy. Credential support combines configured and channel-derived peer roots. | Both endpoints verify the TLS identities. Gossip authenticates the signed member identity and binds it to the session. | The cache guards inbound authentication and outbound dials with a transport generation. The fence retires both directions and rejects stale completions. |
| Raft Step and forwarded Submit | Orderer startup passes the authenticated policy to the general listener or separate cluster listener and to the cluster predicate dialer. Both RPC types use the cluster Step service. | Outbound chain and hostname checks precede the configured member-key predicate. Inbound mTLS and Raft channel membership checks authenticate the sender. | The connection store keys by endpoint and expected certificate, tracks pending dials, and retires pooled connections when trust changes. Raft also retires canceled streams. |
| Raft follower catch-up Deliver | The Raft block puller uses managed cluster client options with channel orderer roots and dials the general Deliver listener. | The client verifies the general listener chain and hostname. The orderer verifies the client leaf. The puller verifies the block sequence. | The block puller holds a stream for the selected endpoint and closes it when pulling is interrupted or the endpoint changes. |
| Gateway to remote endorser | Gateway endpoint factory calls the common client constructor with its authenticated policy and discovered peer roots. The remote endorser shares the managed peer listener. | Chain and hostname checks authenticate the remote peer. Its shared listener verifies the client leaf. Proposal endorsement is separately signed. | The registry caches remote endorsers and retires affected clients during publication or local identity reload. |
| Inbound Gateway, Discovery and peer Deliver | Peer startup registers the services on one strict common gRPC listener. Clients supply credentials for that endpoint. | Chain and hostname checks authenticate the peer. The managed peer verifies the client leaf. Discovery and Deliver bind signed requests to that leaf. Gateway checks channel authorization. | The listener fence closes established transports. Protected Deliver and Gateway event streams also retain a revocable admission generation. |
| Baseline-only and mixed listeners | Baseline-only constructors use the ordinary Fabric TLS settings. Mixed peers and orderers load their strict profile at startup, before channel selection. | A mixed listener verifies strict TLS for every channel. Baseline-only listeners can authenticate classical TLS endpoints. | Mixed listeners follow the managed lifecycle. Baseline-only listeners follow ordinary Fabric transport behavior. |

## Findings

| ID | Status | Finding |
| --- | --- | --- |
| PQ41-F01 | Open, inherited | Independent approval provenance for PQ4.1 remains unresolved. The bounded PQ4.2 decision carries it forward. |
| PQ43-F01 | Verification in progress | Prior evidence attributes accepted native Raft consensus traffic. PQ4.3 also requires transaction-level attribution of forwarded Submit and application recovery through a new Gateway event subscription. |
| PQ43-F02 | Verification in progress | The existing managed fixtures provide much of the native coverage. PQ4.3 requires an explicit case inventory and evidence tied to the reviewed commit and each workflow attempt. |

## Acceptance record

Runtime results, exact test names, executable hashes, head and merge revisions,
and job attempts will be recorded in the draft PR after execution.

