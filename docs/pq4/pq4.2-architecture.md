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
| Genesis/join provenance | enrollment, `orderer_join.go`, peer snapshot/provenance packages | Exact independently provisioned genesis and verified Fabric history are used for managed join/recovery. |
| Shared transport floor | peer/orderer transport publication workers | Strict policy is selected node-wide when a protected channel is present; baseline use cannot publish a weaker listener. |

## Existing transition sequence

1. **Authenticate startup authority.** Managed enrollment verifies the
   provisioner's manifest/history and pins the executable, signer, state and
   ledger locations.
2. **Authenticate local state.** `Store.AuthenticateRegistry` authenticates the
   checkpointed policy and rejects unbound or quarantined durable records.
3. **Authenticate channel provenance.** Peer/orderer code obtains a protected
   controller only for a policy-bound channel, verifies the separately
   provisioned exact genesis block and matches the policy's config binding.
4. **Authorize a candidate twice.** `verifyFabric` validates Fabric
   signatures/policies and capability compatibility. `verifyOperator`
   validates the separately signed local transition, policy, checkpoint and
   exact successor config.
5. **Fence.** Existing protected serving leases are stopped/canceled before
   the native candidate commit can be exposed.
6. **Persist intent.** The activation journal records base, candidate,
   previous/next checkpoint and operator authorization as `PREPARED`, then
   `COMMIT_PENDING`.
7. **Commit and verify.** The native peer/orderer commits. Recovery code reads
   the actual ledger tip/config and requires the expected block identity,
   predecessor and content; a commit error is uncertain rather than success.
8. **Advance durably.** Ledger state is synchronized, the authenticated
   replacement checkpoint is written and the new configuration is published.
9. **Open or remain closed.** Only an `ACTIVE` journal and reconciled serving
   generation permit protected admission to reopen. Publication, checkpoint or
   handoff failure retains a fence or quarantine.
10. **Recover from actual evidence.** Restart authenticates state again,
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

The first condition is not the same as the current capability-presence
immutability check. A fresh policy can currently bind the same
capability-less genesis shape accepted for a legacy PQ4.0E channel.

## Blocking gap

The following objects authenticate exact values but do not carry a channel
genesis class:

- node enrollment manifest/history;
- `pqtransport.Document` and `ChannelBinding`;
- `activation.checkpoint`;
- `genesis-<channel-hash>` anchor; and
- peer/orderer/snapshot join authorization.

`Channel.VerifyCapabilityBinding` and recovery preserve the capability state
between genesis and target. `validateProtectedPeerConfig` validates supported
capabilities and Fabric peer requirements but does not require transport
capability presence. The orderer validator behaves likewise. Consequently:

```text
signed baseline policy
  + matching checkpoint
  + exact baseline genesis anchor
  + matching config sequence/digest
  = accepted protected channel
```

That observation is required for a historical PQ4.0E protected channel, but
it is also sufficient for an unrelated newly provisioned baseline channel.
No current field or history allows the runtime to distinguish those cases.

## Required remediation shape

A future separately reviewed remediation must make the fresh/legacy class:

- independently authenticated;
- per channel, rather than inferred only from node enrollment generation;
- immutable or monotonically versioned through the policy/checkpoint;
- recoverable from join and snapshot evidence;
- checked by both peer and orderer genesis/startup paths; and
- unavailable as a way to relabel or silently migrate an existing channel.

The remediation must not make every historical protected channel migrate to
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
three-orderer, stale ReadIndex, restart and VM fixtures. Those controls do not
compensate for the missing genesis classification.

## Compatibility and exclusions

- Baseline channels retain existing unmanaged operation.
- A baseline channel sharing a protected node's listener receives the strict
  node floor rather than a weaker handshake path.
- Legacy PQ4.0E protected channels retain their signed enrollment/checkpoint
  lifecycle and original baseline genesis.
- Historical peer/orderer binary refusal is bounded to exact identified
  executables and the real capability. It is not a universal CLI/SDK claim.
- Protected SmartBFT, complete privileged-host rollback, production key
  custody, distributed supervisor guarantees, arbitrary external SDKs and
  whole-chain quantum-resistant PKI are out of scope.

## Roadmap

PQ4.2 is **incomplete** until the separately authenticated fresh/legacy
classification is designed, reviewed and proved. PQ4.3 remains dependent on
an independent PQ4.2 acceptance decision; this audit does not authorize it.

