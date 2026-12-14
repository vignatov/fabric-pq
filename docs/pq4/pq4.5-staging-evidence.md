# PQ4.5 staging acceptance record

**Decision is no-go pending staging evidence.** The release guard and
merge-tree comparison passed on the controller. Staging needs an authorized
host inventory and access route, an outage window and a second operator for
the clean deployment replay.

| Gate | Status | Evidence and outstanding check |
| --- | --- | --- |
| Candidate | **not run** | The pinned guard passed. Each deployed executable and both installed CCAAS copies still need final per-host SHA-256 and package-ID receipts. |
| Fresh deployment | **not run** | Record fresh state, managed readiness, five block-zero receipts, strict TLS including both CCAAS links, and second-operator replay. |
| Settlement | **not run** | Record both endorsements, direct dual-peer VALID and Get receipts, block numbers and hashes, and every transaction attempt. |
| Quorum during outage | **not run** | Record the leader change, process absence and the exact blocks served by both surviving members for all ten settlements. |
| Catch-up and recovery | **not run** | Record a live MainPID in a new service invocation by T+12m. Within five minutes of the managed start request, match the returning orderer's direct receipt to the survivors' saved receipt. Record the pinned three-way outage comparisons, final checkpoint and last ten settlements. |
| Timing and evidence | **not run** | No staging samples or attempts. Record the three distributions, all retries and timeouts, first outage commit and catch-up time. |

## Controller preflight receipts

- Candidate commit 785b8e2f8659208edf917d55ad961d87411de96d and final merge
  e541bbdda97b4264d08d123945bab28db0182914 both resolve to tree
  2c61713c6e6a923860b14767c422b77f6d633683.
- The pinned release guard returned success with authenticated read-only
  GitHub access and confirmed manifest SHA-256
  e62da440c0a99f695ef0c2c65f0141702df0bbc1116f1772d18f143c0495e3e8.
  Verified guard SHA-256 c393e70f7e30ca6d49a7f828d644e118c8311e48f8d355afb6f99c67d3961021,
  inventory SHA-256 7aa82217faef8859c0c2230ed2df557c6af9ac00a4f40bd3e85e79f1cc15eef7,
  and maintainer Ed25519 SPKI SHA-256 7c83dfed8c06f070cb71309c05a7ecd3ba45a2712724f7af2bd3497b4c70c553.
  [Signed evidence and pins](https://github.com/vignatov/fabric-pq/pull/29#issuecomment-7679523696)
- Archive SHA-256 values are
  94a8852591506b0e8b465480256a8f5a5765ac3c04d595b945990f853ee52a0d for the
  candidate and 2bee9d5eb8e83c427697fce8251c583005a17de0ee15968da6466ff83c6be82d
  for PQ3 and compatibility. The guard verified both archives and checked
  the retained executable bytes and the expected package ID for both peers.
  [Candidate archive](https://github.com/vignatov/fabric-pq/actions/runs/49143468416/artifacts/16688762391)
  Â· [PQ3 and compatibility archive](https://github.com/vignatov/fabric-pq/actions/runs/49143468426/artifacts/16689276175)

## Governance and partner pilot

PQ41-F01 remains open for independent approval provenance.
[PQ4.1 findings](pq4.1-findings.md)

Partner-pilot authorization and partner-specific operational evidence are
pending a separate review. This matrix covers the staging rehearsal.
