# PQ4.2 architecture: authenticated channel binding

## Scope

PQ4.2 does not define a second transport system. It attributes the existing
security behavior to the owners already merged through PQ4.0B/C/D/E:

- channel capability and compatibility validation;
- signed node-local policy and checkpoint;
- independently signed operator transition;
- native peer/orderer activation and recovery;
- managed enrollment, provenance, join and snapshot authority; and
- shared strict-transport publication.

The distinct transport capability is `PactwayPQTransportV1`. Its associated
profile is `pactway-pq-tls-v1`. Neither value replaces the Pactway hybrid
certificate capability or identity profile.

## Enforcement owners

| Boundary | Owner | Enforced property |
| --- | --- | --- |
| Capability definition | `common/capabilities/channel.go` | Exact approved capability name is recognized; transport and certificate capabilities remain distinct. |
| Update compatibility | `common/channelconfig/bundle.go` | Presence cannot be changed after genesis and unsupported capabilities cannot be accepted. |
| Peer/orderer enrollment | `core/peer/peer.go`, `orderer/common/multichannel/registrar.go` | A capability-bearing channel requires authenticated managed channel selection. |
| Local policy | `internal/pkg/pqtransport/policy.go` | ML-DSA-65 policy signature, canonical document, network/node identity, profile, checkpoint version/digest and valid per-channel sequence/digest. |
| Operator transition | `internal/pkg/pqtransport/transition.go` | Separate transition signature binds identities, previous/next policy, profile, sequence and deterministic config digest; unrelated channels cannot move. |
| Fabric authorization | `activation.Channel.verifyFabric` | Configtx signatures/policies are checked by the predecessor bundle before local activation. |
| Operator authorization | `activation.Channel.verifyOperator` | Previous committed binding, transition and replacement checkpoint/policy are jointly authenticated. |
| Durable activation | `activation/activation.go`, `activation/orderer.go`, `activation/store.go` | Fence/admission close precedes commit; committed block, ledger sync, checkpoint, publication and active journal are reconciled in order. |
| Recovery | activation `Recover` and peer/orderer/Raft replay integration | No protected serving generation reopens until actual committed config, checkpoint and journal agree. |
| Fresh/legacy classification | signed enrollment roster, `genesis-classification`, peer/orderer pre-ledger checks and recovery | Fresh protected genesis contains `PactwayPQTransportV1`; capability-less genesis requires an exact authenticated legacy entry and immutable cutover lock. |
| Genesis/join provenance | enrollment, `orderer_join.go`, peer snapshot/provenance packages | Exact independently provisioned genesis and verified Fabric history are used for managed join/recovery. |
| Shared transport floor | peer/orderer transport publication workers | Strict policy is selected node-wide when a protected channel is present; baseline use cannot publish a weaker listener. |

## Existing transition sequence

1. **Authenticate startup authority.** Managed enrollment verifies the
   provisioner's manifest/history and pins the executable, signer, state and
   ledger locations.
2. **Authenticate local state.** `Store.AuthenticateRegistry` authenticates the
   checkpointed policy and rejects unbound or quarantined durable records.
3. **Authenticate genesis class.** The registry verifies a manifest-pinned,
    independently signed legacy roster when present. A fresh-only node carries
    no legacy entries; a durable existing classification must match exactly.
4. **Authenticate channel provenance.** Peer/orderer code obtains a protected
   controller only for a policy-bound channel, verifies the separately
    provisioned exact genesis block, matches the policy's config binding and
    applies the authenticated fresh/legacy class before initial ledger use.
5. **Authorize a candidate twice.** `verifyFabric` validates Fabric
   signatures/policies and capability compatibility. `verifyOperator`
   validates the separately signed local transition, policy, checkpoint and
   exact successor config.
6. **Fence.** Existing protected serving leases are stopped/canceled before
   the native candidate commit can be exposed.
7. **Persist intent.** The activation journal records base, candidate,
   previous/next checkpoint and operator authorization as `PREPARED`, then
   `COMMIT_PENDING`.
8. **Commit and verify.** The native peer/orderer commits. Recovery code reads
   the actual ledger tip/config and requires the expected block identity,
   predecessor and content; a commit error is uncertain rather than success.
9. **Advance durably.** Ledger state is synchronized, the authenticated
   replacement checkpoint is written and the new configuration is published.
10. **Lock genesis class safely.** The first durable classification is written
     only after applicable genesis/config/policy and journal/checkpoint
     reconciliation succeeds, and before checkpoint completion or transport
     publication. Conflicts leave the classification absent and admission
     closed/quarantined.
11. **Open or remain closed.** Only an `ACTIVE` journal and reconciled serving
   generation permit protected admission to reopen. Publication, checkpoint or
   handoff failure retains a fence or quarantine.
12. **Recover from actual evidence.** Restart authenticates state again,
    reconciles the exact committed ledger, genesis, journal and policy, and
    either finishes an attributable committed transition, marks a never-used
    candidate aborted, or refuses/quarantines conflicting state.

## Capability and protection directions

The implemented implication is one-way:

```text
genesis has PactwayPQTransportV1
    -> channel must be present in an authenticated managed policy
```

The required PQ4.2 implication for newly protected channels is two-way:

```text
channel class = FRESH_PROTECTED
    -> authentic genesis must contain PactwayPQTransportV1

channel class = LEGACY_PROTECTED
    -> separately authenticated legacy genesis is explicitly grandfathered
```

Capability immutability remains the post-genesis rule. The F01 classification
adds the missing inverse: authenticated fresh protection cannot use the
capability-less shape reserved for exact roster-bound legacy channels.

## Authenticated classification

The remediation supplements the existing exact records with a signed roster
and durable classification:

- the signed manifest pins the roster path and SHA-256 digest;
- roster entries bind network, node, channel, exact block-zero hash, migration
  checkpoint version/digest, cutover identity and roster version;
- the provisioning key must differ from the policy/checkpoint signer when a
  roster is selected;
- `genesis-classification` records the exact frozen cohort or fresh-only state;
- peer, orderer, join, snapshot and recovery controllers receive only an exact
  channel-specific entry or no entry; and
- a capability-bearing genesis cannot claim a legacy entry, while a
  capability-less genesis cannot be protected without one.

`Channel.VerifyCapabilityBinding` and recovery preserve the capability state
between genesis and target. The peer/orderer pre-ledger paths add fresh
classification enforcement before creating an initial ledger:

```text
fresh protected + capability-less authentic genesis
  = refused

legacy protected + exact signed roster + capability-less authentic genesis
  = accepted for that network/node/channel/genesis
```

The roster authorizes a historical exception but does not independently prove
wall-clock channel age. Deployment acceptance still requires the externally
approved frozen historical cohort and cutover digest.

## Integrated remediation boundary

The merged remediation makes the fresh/legacy class:

- independently authenticated;
- per channel, rather than inferred only from node enrollment generation;
- immutable or monotonically versioned through the policy/checkpoint;
- recoverable from join and snapshot evidence;
- checked by both peer and orderer genesis/startup paths; and
- unavailable as a way to relabel or silently migrate an existing channel.

The remediation does not make historical protected channels migrate to
`PactwayPQTransportV1`, and it must not allow a fresh protected channel to
claim the legacy exemption merely by omitting that capability.

## Recovery and shared-listener behavior

Channel-specific failures can quarantine one protected channel. Invalid
registry/checkpoint policy state closes all protected generations and can
quarantine the node. The activation store also serializes shared transport
publication: protected and baseline peer/orderer channel updates can be
committed independently, but a protected listener remains at the authenticated
strict floor. A failed publication keeps the transport barrier/fence retained
until recovery.

Existing native evidence demonstrates this behavior in managed mixed-channel,
three-orderer, stale ReadIndex, restart and VM fixtures. F01 adds direct fresh
refusal, approved legacy restart, missing/wrong roster, reclassification,
join/snapshot and journal-recovery classification evidence.

## Compatibility and exclusions

- Baseline channels retain existing unmanaged operation.
- A baseline channel sharing a protected node's listener receives the strict
  node floor rather than a weaker handshake path.
- Legacy PQ4.0E protected channels retain their signed enrollment/checkpoint
  lifecycle and original baseline genesis through exact roster-bound
  exceptions.
- Historical peer/orderer binary refusal is bounded to exact identified
  executables and the real capability. It is not a universal CLI/SDK claim.
- Protected SmartBFT, complete privileged-host rollback, production key
  custody, distributed supervisor guarantees, arbitrary external SDKs and
  whole-chain quantum-resistant PKI are out of scope.

## Roadmap

The F01 classification remediation is reviewed, accepted and merged. PQ4.2 is
technically complete for the stated boundaries and awaits final exact-head
integrated review. PQ4.3 remains dependent on that independent PQ4.2
acceptance decision; this integration does not authorize it.
