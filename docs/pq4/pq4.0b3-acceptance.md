# PQ4.0B.3 acceptance — bounded development scope

> Historical milestone disposition preserved. The later PQ4.0B.4/F02 merge
> and owner-confirmed PQ4.1 continuation are reconciled in
> [pq4.1-gap-analysis.md](pq4.1-gap-analysis.md#administrative-baseline).

The review of `e4e97514d9fc407e58015015f43e8e41726cf208` supports merging B.3 for the bounded Linux development deployment after required checks. The reviewer assessed the source and hosted artifacts. The network results come from hosted CI. [PR #21 review](https://github.com/vignatov/fabric-pq/pull/21#issuecomment-7426491460)

Verify Build passed all 22 jobs and PQ3 isolated acceptance passed both enrollment profiles on attempt 1 at the reviewed commit. The B.3 artifact records the executable hashes and the native process test result. [Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47432888613/attempts/1) [PQ3 isolated acceptance](https://github.com/vignatov/fabric-pq/actions/runs/47432888966/attempts/1) [B.3 evidence artifact](https://github.com/vignatov/fabric-pq/actions/runs/47432888613/artifacts/15891739885)

The deployment relies on verified enrollment, the existing checkpoint and activation owner, and a trusted service manager that enforces the launch profile and protects local credential directories. [Endpoint inventory](pq4.0b3-architecture.md#endpoint-audit) [Credential provisioning](pq4.0b3-service-credentials.md)

## Acceptance matrix

Process evidence comes from [`TestPQ40B3ManagedCCAASAndAdmin`](../../cmd/pq-launcher/b3_ccaas_linux_test.go) running the deployed peer, orderer, CCAAS, and `osnadmin` executables. The component step exercises the runtime and shim against controlled fixtures, including a shim helper subprocess. [B.3 hosted job](https://github.com/vignatov/fabric-pq/actions/runs/47432888613/job/145390473531)

| Cases | Evidence source and limit |
| --- | --- |
| B3-P01–P07 | The Linux process fixture runs real peer, CCAAS, orderer, and `osnadmin` executables. It checks distinct organization identities, managed readiness, actual CCAAS endorsement and VALID commit, and channel participation over strict admin HTTPS. |
| B3-P08, P09, P12 | The fixture replaces the CCAAS pair and its trust, exercises a complete three-orderer admin roll, and probes both managed operations roles. Native registration retains the strict B.2 path. Local endpoint deployment restrictions need separate inspection. |
| B3-P10, P11 | B.3 requires managed restart using the selected service credentials. Existing B.2 suites and the baseline CCAAS and admin compatibility tests provide control cases. |
| B3-N01, N08, N14 | **Process.** `TestPQ40B3ManagedCCAASAndAdmin` checks that managed package installation rejects plaintext metadata, a malformed hostname, and inline private key material. Its N08 check ends at metadata validation. |
| B3-N02, N03, N13 | **Component, before dialing.** `TestPQ40B3ManagedCCAASClient` calls `extcc.LoadSnapshot` and checks rejection of missing server roots, client certificate, and private key. [Test source](../../integration/pq4/feasibility/b3_peer_transport_linux_test.go) |
| B3-N04, N09, N10, N11 | **Component, outbound TLS.** `TestPQ40B3ManagedCCAASClient` calls `extcc.ExternalChaincodeRuntime.Stream` against controlled gRPC endpoints. It checks rejection of a classical server leaf, unknown CA or expired certificate, incompatible certificate usage, and plaintext before registration dispatch. [Test source](../../integration/pq4/feasibility/b3_peer_transport_linux_test.go) |
| B3-N03, N05–N09 | **Shim subprocess fixture.** `TestPQ40B3IndependentCCAASServer` checks shim rejection of absent client identity, a classical client leaf from a trusted CA, TLS 1.2, and classical-only key exchange. For N08 and N09, the probing client rejects a mismatched hostname and an untrusted server root. [Test source](../../integration/pq4/feasibility/b3_transport_test.go) |
| B3-N12 | **Process.** The managed startup fixture rejects missing enrollment evidence and an unresolved credential handoff. |
| B3-N15–N17 | Native strict HTTP client components exercise weak server identity and missing or classical local credentials. The process fixture rejects a same-CA unlisted identity and a revoked admin identity after rolling restart. |
| B3-N18–N20 | The fixture observes CCAAS and admin socket retirement. The focused fence test checks the pending-work race. An older-Go shim test exercises explicit strict refusal. Partial publication must preserve the existing protected gate. |
| B3-R01–R04 | Process CCAAS credential replacement observes stream retirement and a fresh invocation. Admin rolling restart checks the old socket and identity. Generation-race component evidence supplements the process tests. |
| B3-R05–R08 | The process test attempts publication while the old CCAAS service still listens, requires a cryptographic rejection, tests a blocked restart, and reconciles the prior ledger through managed startup. The existing B.2 journal and replay cases remain separate regression evidence. |

## Validation history

The first push run on `228c16175cca34826dc80d478a91998c3db04656` reached managed CCAAS startup and negative install checks. Basic Checks reported that `x/sys` must be declared direct. The new process test stopped in the reused lifecycle operation because Gateway had yet to discover SecondOrg. These results do not count toward final-head acceptance. [Initial push validation](https://github.com/vignatov/fabric-pq/actions/runs/47426632787)

The second push, `4320431070afd631498fb85f8b8bef3ebad69b50`, committed strict CCAAS transactions in both organizations, exercised rotation and failed handoff recovery, and completed the first admin restart. Its process fixture attempted a submission during leader replacement and received SERVICE_UNAVAILABLE before the surviving leader became reachable. Basic Checks identified formatting and HTTP response cleanup issues. The B.2 race job also observed an existing Raft snapshot test fail while a previous snapshot was in progress. [Second push validation](https://github.com/vignatov/fabric-pq/actions/runs/47427643071)

The third push, `d4b9b1859e141ad994b310916e2b77514ee7e370`, passed Basic Checks and the dedicated B.3 job. Real CCAAS transactions committed before and after rotation, and after blocked startup and recovery. All three admin restarts completed with replacement credentials and the quorum committed during and after each restart. The dedicated job also passed focused race tests and both Go 1.25.2 strict refusal cases. The retained artifact on subsequent revisions includes the matched service-side TLS and startup checkpoint log lines. [Third push B.3 evidence](https://github.com/vignatov/fabric-pq/actions/runs/47428698675/job/145375936949)

On `abc90775e80671260268c1fff7ab54d7f82a1c34`, the raw B.3 process log showed a protected admission refusal during leader replacement. The acceptance logging pipeline propagated the exit status of `tee`, so the green job on that attempt supplies no process pass evidence. The follow-up runs the step with pipeline failure propagation and allows the test to wait on that explicit pre-admission refusal. [Raw-log reconciliation](https://github.com/vignatov/fabric-pq/actions/runs/47430957039/job/145383789639)

The next push, `b7ee0069301a4eae2aec33cb06920f7a9ae97faf`, surfaced a commit-event timeout after an acknowledged follower submission during election. The process test now waits for the surviving members to report the same active leader and submits directly to that leader before checking a durable VALID commit. The rollout and test leave the consensus implementation unchanged. [Election and commit observation](https://github.com/vignatov/fabric-pq/actions/runs/47431682965/job/145386303450)

The `PQ4.0B.3 CCAAS and Admin Transport` hosted job builds all four executables and the stock external builder using Go 1.27.4 on Ubuntu 24.04 with `GOFIPS140=off`. It runs focused race tests, native process tests and the Go 1.25.2 strict-profile refusal check. Required full regression jobs include Basic Checks, unit and nine integration jobs, PQ3 isolated acceptance, B.1 and B.2 transport, and PQ4.0C/D/E recovery and provenance. The reviewed pass counts use the checkout SHA and attempt above. They exclude superseded and canceled runs, failed or skipped jobs, and the process result masked by `tee`. The reviewed process step ran with Bash `pipefail` and the retained log records an actual test PASS.

Match each process observation to the executable SHA and hash, role, address, authenticated startup/checkpoint reference, public leaf fingerprints, TLS version, hybrid group, chain and hostname checks, application result, and replacement snapshot. Retain only nonsecret evidence. Distinguish weak TLS rejection from generic socket failures and local liveness probes.

This is bounded Linux development evidence. Protected SmartBFT activation,
complete trusted-host rollback, quantum-resistant CA chains and production
certification remain outside this claim. At this B.3 checkpoint, PQ4.1 was
unauthorized and the overall PQ4.0B gate remained INCOMPLETE; the later
administrative reconciliation is linked above.
