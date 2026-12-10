# PQ4.4 CCAAS and administration transport

PQ4.4 starts from PQ4.3 merge `8c0af6f33c434d4ab00270113a9827a3c6e7c031` (tree
`581a8a4107dffb340870d7a1b98d5d9f1d3f20a5`). Pactway launches on fresh protected
channels. Authenticated enrollment binds block zero with
`PactwayPQTransportV1`. The launch has no legacy cohort. [PQ4.3 merged PR](https://github.com/vignatov/fabric-pq/pull/27)

## Transport paths

| Path | Constructor and credential source | Admission and authorization | Retirement owner |
| --- | --- | --- | --- |
| Managed peer to independent CCAAS | Lifecycle install calls `externalbuilder.ValidateManagedPackage`. The stock `detect`, `build`, and `release` stages put public `connection.json` in the release directory. `Instance.ChaincodeServerInfo` feeds `RuntimeLauncher` and `extcc.ExternalChaincodeRuntime.Stream`. The package ID selects the provisioned `peer.json` entry for `comm.ClientConfig`. The independent server takes its keypair, client roots, and peer leaf pin from `server.json` and calls `shim.ChaincodeServer.StartWithClientIdentity`. | The peer verifies the server chain, hostname, ML-DSA-65 identity and leaf pin. The shim verifies the peer chain, ML-DSA-65 identity and leaf pin. Fabric validates endorsement and ledger commit separately. | The peer publication worker and `ManagedTransports` fence acquisition and close old streams. The service manager replaces the independent server and acknowledges the staged snapshot. |
| Native `osnadmin` to orderer participation | `internal/osnadmin.httpClient` uses the CLI CA, certificate and key files. `loadManagedAdminCredentials` loads the active admin snapshot into `fabhttp`. | The CLI validates server hostname and chain. The listener authenticates the client with strict mTLS, then checks the authorized leaf set during TLS admission. Participation dispatch follows admission. | The orderer drains and retires its listener. F02 supervises the single-member restart and verifies replacement readiness, revocation and the Raft ledger. |
| Peer operations HTTPS | Peer Node startup passes configured operations certificate, key, and client CA files to `operations.NewSystem` and `fabhttp.TLS.Config`. | Strict TLS and the configured client CA policy protect every handler, including `/version`. | Peer process shutdown and restart own connection retirement and replacement credentials. |
| Orderer operations HTTPS | Orderer startup passes its operations certificate, key, and client CA files to the same operations and HTTP constructors. | Strict TLS and the configured client CA policy protect every handler, including `/version`. | Orderer process shutdown and restart own connection retirement and replacement credentials. |
| Native chaincode to peer registration | `createChaincodeServer` uses the peer-local ephemeral CA and Fabric-issued chaincode client credentials. | The registration authenticator binds the client identity to its chaincode ID. The independently provisioned CCAAS client receives a remote TLS refusal on this path. | Peer restart recreates the CA and terminates connections. Native registration has separate evidence from CCAAS. |

## Required acceptance evidence

| Claim | Required case |
| --- | --- |
| Distributable package | `TestPQ40B3ManagedCCAASAndAdmin/public-package` inspects both layers. The same package digest is accepted on both peers. `B3-N01` and `B3-N14` require plaintext and inline key refusals at install. |
| Startup snapshot, probe, and runtime package binding | `TestPQ40B4ManagedCCAASPublication` names each missing-file, mismatched-key, hostname, and leaf-pin case. The real startup distinguishes local snapshot errors from probe errors and authenticates the same still-running endpoint with the restored snapshot. `b4-unprovisioned` and `b4-address-conflict` exercise installed packages. `TestPQ40B3ManagedCCAASClient/strict_control` observes that runtime preconditions precede the first TCP accept. |
| Committed CCAAS transport and handoff | The B.3 and B.4 managed tests match the TLS record for each transaction to the independent shim stream by package and reciprocal socket addresses. Both peers endorse and commit the same VALID transaction. The old stream closes before its server stops. The replacement and recovered streams authenticate with current credentials and serve fresh committed transactions. The B.4 fixture holds a protected invocation and verifies refusal during an interrupted handoff and recovery of the ledger. |
| Participation authentication and authorization | B.3 uses native `osnadmin` for HTTP 200 and active-channel evidence, and verifies a trusted ML-DSA-65 client before observing its TLS allowlist denial. `TestPQ40B4F02DisposableVM` requires a remote TLS refusal after the retired leaf is presented to the pinned replacement server. It proves exact ledger delivery for quorum commits during outages and after all three members rejoin. |
| Native operations and controls | B.3 probes `/version` on both peer roles and the orderer. Each weak probe opens a fresh socket and matches the remote TLS alert to the native listener's diagnostic. The operations fixtures use separate client roots and refuse a client from the general TLS trust domain. Classical-leaf and untrusted-root probes explicitly present the intended leaf. The baseline peer and orderer operations controls use ordinary TLS 1.2. B.3 component tests exercise the actual CCAAS and `osnadmin` constructors for weak server leaves and rejected trust and hostname cases. Ordinary CCAAS includes plaintext and the existing shim TLS compatibility control. |

## Evidence and findings

The [required inventory](../../scripts/pq44-transport-inventory.json) names each
test and subtest. The evidence runner rejects missing, skipped, duplicate, or
failed outcomes, including the deliberate zero-match probe. Ordinary Verify
Build checks the PR merge revision. The native PQ4.4 job checks out the PR head.
F02 VM checkout provenance explicitly compares both trees. A matching merge
tree qualifies. Different trees require a VM run on the PR head. Both paths
require the real `TestPQ40B4F02DisposableVM` verdict. CI records source
revisions, trees, executable hashes, and attempt provenance. The draft PR body
links the job IDs and retained artifacts, including failed attempts.

| Finding | Disposition |
| --- | --- |
| PQ41-F01 | **Open, inherited.** The durable independent overall approval record remains outstanding. [PQ4.1 findings](pq4.1-findings.md) |
| PQ4.4 acceptance | Pending passing evidence and independent review. PQ4.5 remains pending that review. |
