# PQ42-F01 design: authenticated fresh and legacy genesis classification

## Decision

Use the existing independently signed enrollment/provisioning authority to
authenticate an optional, fixed legacy roster. The roster is node- and
network-specific, contains exact channel/genesis identities and is bound to the
authenticated checkpoint used at a controlled migration cutover. On the first
managed open, the activation store durably locks the roster identity. A later
manifest cannot add, remove, retarget or reclassify entries.

No new root authority, policy authority, journal or activation coordinator is
introduced.

The runtime enforces two classifications:

- `FRESH_PROTECTED`: no legacy-roster entry; authentic genesis block zero must
  contain `PactwayPQTransportV1`.
- `LEGACY_PROTECTED`: an exact, independently authenticated legacy-roster entry
  matches the network, node, channel and genesis hash; the genesis must be
  capability-less.

A signed roster is an operator-approved historical exception, not
cryptographic proof of when a block was created. A frozen migration ceremony
must select the genuine historical cohort. The runtime refuses later changes,
but the trusted provisioner remains responsible for the external cutover
decision and its durable approval provenance.

## Existing evidence assessment

The existing authenticated records provide the following guarantees:

| Record | What it proves | What it does not prove |
| --- | --- | --- |
| Signed enrollment manifest/history | Current network, node, generation, executable, policy signer, state and ledger locations, and `ProtectedEver`. | The date or historical origin of a channel, or that a newly asserted baseline genesis is an original PQ4.0E channel. |
| Authenticated policy/checkpoint | Exact current policy version/digest, network/node/profile and exact channel config sequence/digest. | A per-channel legacy classification or original genesis identity. |
| `genesis-<channel-hash>` anchor | Exact expected genesis block-header hash in operator-protected state. | Whether the state represents a newly protected baseline channel or a historical exception. |
| Protected genesis block and Fabric history | Native block/config continuity from the independently trusted genesis. | Chronology outside the trusted host/cutover approval. |
| Activation checkpoint/journal | Durable current generation and transition history for recovery. | An immutable grandfathering roster unless new migration state is added. |

The signature on a newly generated manifest or allowlist is therefore used only
as authorization from the already trusted provisioner. It is not described as
independent evidence that the channel existed before PQ4.2.

## Signed legacy roster

The signed record uses the existing `enrollment.Envelope` encoding and the
existing provisioner ML-DSA-65 authority. Its domain is:

```text
fabric-pq/legacy-genesis-roster/v1\0
```

The canonical payload is:

```text
LegacyGenesisRoster
  format_version
  cutover_id
  roster_version
  network
  node
  channels[]
    channel
    genesis_hash
    checkpoint_version
    checkpoint_digest
```

Rules:

1. `format_version` and the domain are fixed version 1.
2. `roster_version` and `cutover_id` are nonzero/nonempty and are stable
   deployment identifiers.
3. `network` and `node` match the independently verified enrollment.
4. Entries are unique by channel.
5. `genesis_hash` and `checkpoint_digest` are lowercase SHA-256 encodings.
6. Each entry is bound to the currently authenticated channel membership.
7. At first durable lock, every entry's checkpoint version and digest must
   equal the authenticated current node checkpoint. This ties roster creation
   to the checked migration boundary rather than an unrelated newly asserted
   policy.
8. The roster is signed by the existing provisioning authority. It is not
   signed by Fabric MSP identities, channel configuration, policy updates or
   runtime environment. When a roster is configured, its provisioning public
   key must differ from the authenticated policy/checkpoint signer even when
   no snapshot authority is configured.

The signed enrollment manifest pins the roster path and exact roster-file
digest. The manifest/history retain their existing canonical signatures and
digest relationship.

## Durable cutover lock

On managed protected registry open:

1. authenticate the enrollment manifest/history;
2. authenticate the policy/checkpoint;
3. authenticate and validate the pinned roster, if present;
4. if the store already has `genesis-classification`, require an exact match
   with the currently authenticated classification;
5. provide the verified exact legacy entry, or no legacy entry, to every
   channel controller; and
6. after authentic block-zero, native configuration, local policy and
   configuration-digest validation all succeed, durably install the exact
   lock before that channel is admitted or any protected transport is
   published.

A manifest with no roster initializes a `fresh-only` lock. It cannot later add a
legacy roster. A migrated manifest with a roster initializes the approved fixed
cohort; later manifests cannot alter the cohort. Changing an entry, cutover,
roster version, signer, network or node is a fatal protected-state conflict.

The lock uses the activation store's existing synchronized temporary-file,
rename and directory-sync mechanism. Removal or complete rollback of every
operator-protected file and service state remains outside the established
trusted-host model.

The first lock is not written by a standalone genesis-shape/classification
check. Invalid policy/configuration or a failed native validation therefore
leaves the node eligible for an authorized corrected bootstrap. The final
lock and comparison remain under the activation-store lock, so the durable
classification cannot race transport publication or a second onboarding path.

## Migration procedure

For an existing PQ4.0E protected node:

1. stop the managed service through the trusted rollout boundary;
2. identify the exact legacy channel set from the independently approved
   historical deployment roster;
3. read the exact block-zero hash and authenticated current checkpoint for
   every selected channel;
4. sign one canonical roster with the existing provisioning authority;
5. sign a new enrollment manifest that pins the roster path and digest, while
   retaining the existing signed history relationship;
6. start the managed node once so it validates the roster against current
   policy/checkpoint and exact authentic block zero, then persists
   `genesis-classification`;
7. retain the external approval identifying the cutover and exact roster
   digest; and
8. use the same roster digest for all subsequent protected generations.

No migration rewrites an existing policy/checkpoint document and no policy
schema changes. A previous manifest/history is not silently interpreted as a
legacy roster. Existing PQ4.0E baseline channels fail closed until this
authenticated migration record is supplied.

## Runtime enforcement

The activation `Channel` receives no general-purpose mutable `legacy` boolean.
It receives, from the verified registry, either:

- no legacy entry; or
- an exact immutable legacy entry for that channel.

Before any initial ledger creation or protected publication:

- capability-less genesis is rejected without an exact legacy entry;
- a legacy entry is rejected for a different network/node/channel/genesis;
- capability-bearing genesis is rejected if a legacy entry claims that
  channel; and
- the existing capability immutability rule remains unchanged.

The same check is invoked by:

- peer channel creation and startup ledger recovery;
- orderer genesis creation and follower/member startup;
- non-genesis orderer join/provenance;
- peer snapshot authentication;
- activation recovery; and
- capability binding between authentic genesis and the current/target config.

Thus no peer/orderer/snapshot/join path relies only on local policy membership
to grandfather baseline genesis.

## Why this does not expand the accepted trust boundary

- The provisioning authority already signs enrollment manifest/history.
- The policy signer and Fabric MSP continue to perform their existing roles.
- The new roster is external, domain-separated and independently authenticated.
- No environment variable, channel config or unsigned file authorizes an
  exception.
- The activation store only durably freezes a record that was already verified;
  it does not create or approve exceptions.
- Runtime code cannot add a legacy entry. Only the pre-existing provisioning
  authority can authorize the one-time frozen cohort, and the supported
  trusted-host model makes the stored lock durable.

The design intentionally does not claim cryptographic proof of channel age.
It requires the accepted operator cutover approval to establish historical
membership and records that distinction in the review/evidence package.

## Compatibility

- Fresh PQ4.2 protected channels use capability-bearing genesis and require no
  legacy roster.
- Independently approved legacy PQ4.0E channels require one exact roster entry
  and preserve their previous baseline genesis and activation contract.
- Separate unmanaged baseline channels are unaffected because no protected
  registry/controller is selected.
- Existing signed canonical policy documents are unchanged.
- Capability addition/removal remains prohibited after genesis.

## Residual limitations

- The frozen cutover roster is an operator-approved historical assertion, not
  a globally timestamped proof.
- A complete rollback of all trusted provisioner, service and state data remains
  outside the approved host model.
- Every deployment must provide the external cutover identity/approval if it
  has legacy channels.
- Adding a new legacy exception later requires a separately reviewed change to
  the cutover authority/contract; it cannot occur through ordinary manifest
  replacement or configuration update.
