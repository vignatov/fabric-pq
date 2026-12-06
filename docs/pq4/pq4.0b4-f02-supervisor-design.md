# PQ4.0B.4-F02 trusted rollout supervisor

## Scope

This component closes the implementation gap for a durable, one-member-at-a-time administration credential rollout. It is bounded to the stated single Ubuntu VM with three independently managed orderers. It does not provide cross-host coordination or change Fabric Raft membership.

Starting source: commit `c659bae6de5fd1c7bb9689f8d79d1143e6de1892`, tree `bc626c28e1725a761f2f77d2f33fa1d1bff9cbc1`.

## Trust boundary

| Principal or component | Authority |
| --- | --- |
| Trusted root provisioner/operator | Installs signed enrollment, policy signer, protected config, executables, client material and three systemd units |
| Signed enrollment authority | Binds network, node, executable, protected mode, policy signer, state/ledger directories and `service_credentials` |
| `pq-launcher` | Re-verifies enrollment and executes exactly the enrolled Fabric node |
| `fabric-pq` system account | Runs each orderer and owns that orderer's private service credential directory |
| Root-only `pq-rollout-supervisor` | Validates approved inputs, owns rollout state/lock, controls only pinned systemd units, and calls pinned `osnadmin` |
| Fabric Raft | Owns quorum, commit and membership |
| Existing PQ4 activation/recovery | Owns protected transport checkpoint and replay/quarantine |

The supervisor has no network API and no signing key. It does not create channel policy, credentials, checkpoints or channel updates. The only new mutable operational decision is the root-owned local credential selector `active`; the signed manifest remains authoritative for the credential directory.

## Account and paths

- The supervisor is invoked by `root` and is not auto-started by systemd.
- Enrollment evidence, executables, systemd fragments, configuration and supervisor administration-client material are root-owned and reject symlinked, extended-ACL or writable path components. Supervisor private keys must be regular root-only readable files.
- Each service credential root is mode `0700`, owned by the pinned `fabric-pq` service account, and contains immutable mode `0700` snapshot directories and mode `0600` files.
- The rollout state directory is root-owned mode `0700`.
- The exclusive lock is root-owned mode `0600`.
- The installer never installs private rollout configuration or starts the supervisor.

The sample plan is [pq-rollout-supervisor.example.json](../../sampleconfig/pq-rollout-supervisor.example.json). Its repeated placeholder values must be replaced by public fingerprints, exact binary digests, signed enrollment paths and protected client paths before use.

## Signed selection

For every member, the supervisor:

1. independently verifies the enrollment authority, manifest and history;
2. requires `PROTECTED`, `pactway-pq-tls-v1`, and an enrolled `orderer` command;
3. requires a nonempty `service_credentials` field exactly equal to the protected plan;
4. requires the expected executable digest;
5. validates the active and staged snapshot through the existing no-follow service credential loader;
6. requires the approved ML-DSA-65 server identity, hostname, roots, authorized client leaves and generation;
7. verifies its own current/replacement administration client against the snapshot server and client roots;
8. validates a separately provisioned strict Deliver TLS client and local Fabric reader MSP used only for evidence requests.

An unknown, old, malformed, weak, incorrectly rooted or unapproved snapshot is rejected before the durable stop transition.

## Systemd control

The plan contains the exact unit name, fragment path/digest, user and signed launcher evidence paths. The Linux adapter verifies:

- one exact `ExecStart` using `pq-launcher`;
- `Restart=on-failure`;
- expected fragment and service user;
- the exact SHA-256 of the complete effective fragment, including any approved test/deployment hook;
- no drop-ins;
- the live `/proc/<pid>/exe` path and service-account ownership.

Only `systemctl stop` and `systemctl start` are used; no orderer process is launched directly.

`Restart=on-failure` remains enabled. A deliberate `systemctl stop` does not restart. An unexpected restart while `staged` exists fails in `pq-launcher` because `servicecred.OpenActive` refuses supervised handoff. If the exact replacement `active` selector was already promoted, systemd can start only that snapshot. Neither case changes the supervisor's journal or rotates the next member.

The initial deployment has no external administration router. “Withdraw administration routing” therefore means the supervisor no longer addresses the stopped member. A production router integration must be separately audited.

## State and locking

The supervisor acquires nonblocking `flock(LOCK_EX|LOCK_NB)` for the root-owned lock and holds it through the complete invocation. A competing coordinator cannot read or modify the rollout.

The canonical journal contains:

- format, rollout ID and SHA-256 plan digest;
- phase and exact member index;
- previous/replacement snapshot, generation and public leaf fingerprints;
- pre-stop and verified block number/hash;
- previous verified members and sanitized failure reason.

Transitions:

```text
PREPARED -> PENDING -> STOPPING -> ACTIVATING -> STARTING
         -> VERIFYING -> VERIFIED -> next PENDING or COMPLETE

any mandatory failure -> BLOCKED
```

Every state replacement uses a same-directory `0600` temporary, complete write, file `fsync`, atomic rename and directory `fsync`. A failed `PENDING` write occurs before any stop. Interrupted transitions remain ambiguous and require explicit reconciliation.

## Recovery

`resume` refuses `BLOCKED`. `recover` is a separate root-only command:

1. reload the unchanged signed plan and journal;
2. authenticate every relevant enrollment and exact replacement material;
3. reconcile the live service and selector state;
4. repeat strict `osnadmin` replacement access and old-client rejection;
5. require all three members to serve the same block newer than the pre-stop block;
6. require the exact block number/hash, expected Raft config and identity separation;
7. write `VERIFIED` for only the affected member.

`recover` does not continue members 2 or 3. A separate explicit `resume` is required after durable verification.

`STARTING` and `VERIFYING` are never treated as successful from process existence. Restart performs all cryptographic, quorum and block checks again. Malformed or regressed state is `BLOCKED`.

## Verification

The pinned native `osnadmin` binary is executed with `FABRIC_PQ_TLS_PROFILE=pactway-pq-tls-v1`. It establishes administration identity and participation. Fabric deliberately forbids protected block retrieval through the participation API, so exact ledger evidence uses the separately pinned native Deliver client with a TLS-binding signed seek and operator-provisioned read identity. Evidence must include:

- HTTP 200 participation `active`;
- expected server/client leaf;
- TLS 1.3;
- `X25519MLKEM768`;
- ML-DSA-65 verification;
- no session resumption;
- explicit rejection of the revoked client;
- the same exact committed block on all three members;
- a block number greater than the pre-stop baseline;
- an authenticated config block containing exactly the approved three Raft consenters and certificate leaves.

This does not claim that admin certificates are Raft identities. Their fingerprints and purposes remain separate.

## Deployment limit

The local `flock` excludes competing controllers only inside the stated VM trust boundary. It is not a distributed lease and does not protect independent hosts. Multi-host use requires a separately reviewed coordination model; the supervisor must not invent one by treating this lock as cluster-wide.

## Operational commands

```bash
sudo /usr/local/libexec/fabric-pq/pq-rollout-supervisor \
  prepare -config /etc/fabric-pq/rollout/config.json

sudo /usr/local/libexec/fabric-pq/pq-rollout-supervisor \
  run -config /etc/fabric-pq/rollout/config.json
```

For operator-paced rotation and restart evidence, `step` completes one member. After `BLOCKED`, `resume` refuses; use the reviewed recovery procedure:

```bash
sudo /usr/local/libexec/fabric-pq/pq-rollout-supervisor \
  recover -config /etc/fabric-pq/rollout/config.json
sudo /usr/local/libexec/fabric-pq/pq-rollout-supervisor \
  resume -config /etc/fabric-pq/rollout/config.json
```

Do not create an auto-starting supervisor systemd unit.
