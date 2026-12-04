# PQ4.0B.3 acceptance — INCOMPLETE

The milestone remains open for independent review. This report distinguishes tests present in source from results on the implementation SHA. The endpoint inventory and trust ownership appear in the [B.3 architecture](pq4.0b3-architecture.md). The [credential guide](pq4.0b3-service-credentials.md) defines the deployment boundary.

| Cases | Evidence source and limit |
| --- | --- |
| B3-P01–P07 | The Linux process fixture runs real peer, CCAAS, orderer, and `osnadmin` executables. It checks distinct organization identities, managed readiness, actual CCAAS endorsement and VALID commit, and channel participation over strict admin HTTPS. |
| B3-P08, P09, P12 | The fixture replaces the CCAAS pair and its trust, exercises a complete three-orderer admin roll, and probes both managed operations roles. Native registration retains the strict B.2 path. Local endpoint deployment restrictions need separate inspection. |
| B3-P10, P11 | B.3 requires managed restart using the selected service credentials. Existing B.2 suites and the baseline CCAAS and admin compatibility tests provide control cases. |
| B3-N01, N08, N14 | Real managed install rejects plaintext, malformed server hostname and a package with inline private key material. |
| B3-N02–N11 | Strict shim and client components exercise client identity, TLS 1.2, classical exchange, hostname and trust failures. Check remaining peer-side cases against the actual managed CCAAS factory before claiming endpoint coverage. |
| B3-N12, N13 | Managed loader and startup fail closed with missing or inconsistent provisioning. The process fixture checks a pending admin handoff. |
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

The `PQ4.0B.3 CCAAS and Admin Transport` hosted job builds all four executables and the stock external builder using Go 1.27.4 on Ubuntu 24.04 with `GOFIPS140=off`. It runs focused race tests, native process tests and the Go 1.25.2 strict-profile refusal check. Required full regression jobs include Basic Checks, unit and nine integration jobs, PQ3 isolated acceptance, B.1 and B.2 transport, and PQ4.0C/D/E recovery and provenance. Record complete results by checkout SHA and run attempt. A skipped or canceled job supplies no pass evidence.

Match each process observation to the executable SHA and hash, role, address, authenticated startup/checkpoint reference, public leaf fingerprints, TLS version, hybrid group, chain and hostname checks, application result, and replacement snapshot. Retain only nonsecret evidence. Distinguish weak TLS rejection from generic socket failures and local liveness probes.

This is bounded Linux development evidence. Protected SmartBFT activation, complete trusted-host rollback, quantum-resistant CA chains and production certification remain outside this claim. PQ4.1 remains unauthorized and the overall PQ4.0B gate remains INCOMPLETE pending separate cross-milestone acceptance.
