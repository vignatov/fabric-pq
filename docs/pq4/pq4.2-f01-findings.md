# PQ42-F01 remediation findings

## Summary

The F01 remediation closes the originally identified missing inverse property:
a protected baseline genesis is no longer sufficient by itself. It requires an
exact, independently signed, frozen legacy-roster entry. Fresh protected
genesis requires `PactwayPQTransportV1`.

The implementation reuses the existing provisioning ML-DSA-65 authority and
activation store. It does not add a policy schema, new root key, independent
activation journal or consensus mechanism.

## Findings register

| ID | Severity | Status | Finding and closure |
| --- | --- | --- | --- |
| PQ42-F01 | Security P1 | CLOSED / INDEPENDENTLY REVIEWED AND ACCEPTED | Original gap: a signed policy/checkpoint could classify any baseline genesis as protected. PR #26 was accepted at `115c242b0342e4b3b8d30dec93bd57dc464530ef` after independent review of the signed per-node roster, exact identity/checkpoint binding, monotonic durable cutover, peer/orderer/join/snapshot/recovery enforcement, P2 key separation and P3 first-lock/recovery ordering. [Acceptance note](https://github.com/vignatov/fabric-pq/pull/26#issuecomment-7520562002) |
| F01-R01 | Assurance P2 | ACCEPTED BOUNDED LIMITATION | A roster signature authenticates the provisioner's historical-classification decision; it does not cryptographically prove the channel existed before a wall-clock cutover. The external, independently reviewed cutover approval must identify the frozen roster digest and the historical cohort. |
| F01-R02 | Trust-boundary P2 | CLOSED | No new root is introduced. The existing provisioner authority signs manifest/history and the roster; the existing policy signer continues to authenticate policy/checkpoint. The roster path requires a distinct provisioning key from the policy/checkpoint key, including deployments without snapshot authority. The activation store only freezes the already verified signed classification. |
| F01-R03 | Security P2 | CLOSED | A manifest cannot add a legacy exception after fresh-only classification is durably established, and it cannot replace/remove/reclassify an existing roster. `CheckGenesisClassification` fails before protected registry use when a lock conflicts. |
| F01-R04 | Security P2 | CLOSED | Peer and orderer precheck classification before initial ledger creation. Exact anchor/hash and config/class checks still occur before activation, join, snapshot or recovery. |
| F01-R05 | Compatibility P2 | CLOSED BY BOUNDED EVIDENCE | Existing legacy PQ4.0E component and native restart fixtures now use explicit signed roster evidence and continue to operate. Unmanaged baseline channels remain outside protected classification. |
| F01-R06 | Scope P3 | ACCEPTED LIMITATION | Trusted provisioner/root-owned service/state, no complete host rollback, no production key-custody certification, no whole-chain PQ PKI and no protected SmartBFT certification remain unchanged. |
| F01-R07 | Governance P2 | OPEN / INHERITED FROM PQ41-F01 | The separately authenticated PQ4.1 final-approval provenance record remains unavailable. This is not a substitute for, and is not changed by, F01 remediation. |
| F01-R08 | Evidence P3 | CLOSED / INTEGRATED EVIDENCE RECORDED | PR #26 and integrated PR #25 recorded 24/24 Verify Build on push/PR, both PQ3 runs, job IDs and native fingerprints. Final exact-head identities remain in the PR bodies. |
| F01-R09 | Security P2 | CLOSED | A valid legacy roster, manifest and history signed by the same key as the policy/checkpoint are rejected; key independence no longer depends on `SnapshotAuthority`. |
| F01-R10 | Availability P3 | CLOSED | First classification state is now locked only after exact genesis, native configuration, authenticated policy binding and config-digest validation succeed, and still before checkpoint completion or protected transport publication. In committed-journal recovery, `active` requires the authenticated next checkpoint and `commitPending` accepts only the authenticated previous/next transition positions before locking. Invalid bootstrap, restart or journal recovery leaves no lock; valid `commitPending` recovery from either checkpoint position establishes the same durable classification before publication. |

## Security review request

Independent F01 review was completed and closed P2/P3. Final integrated PQ4.2
review should verify:

1. the provisioning authority is sufficient and independent of ordinary channel
   policy;
2. the frozen roster/checkpoint binding cannot authorize a different
   network/node/channel/genesis;
3. the durable cutover cannot be expanded, removed or reinterpreted after first
   authentic genesis;
4. peer/orderer creation, join, snapshot and restart cannot bypass
   classification;
5. an external cutover approval is sufficient for the historical-cohort claim;
6. existing policy, journal, dual-authorization and transport guarantees remain
   unchanged; and
7. the roster authority is cryptographically distinct from the policy signer
   independently of snapshot configuration, and the first classification lock
   cannot precede complete authenticated bootstrap validation or the
   applicable journal/checkpoint consistency check; and
8. no P1/P2 code defect remains before merging this remediation.

## Blocking assessment

No unresolved production-code P1/P2 defect is identified; `PQ42-F01` and both
targeted review findings are closed. Exact external approval of a real
deployment's historical cohort remains an operational prerequisite, and the
inherited `PQ41-F01` remains separate. PQ4.2 itself awaits final integrated
review; PQ4.3 is not authorized.
