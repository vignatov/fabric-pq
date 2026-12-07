# PQ4.0B.4-F02 supervisor acceptance

## Required evidence boundary

This document defines acceptance sources; implementation presence is not acceptance. F02 remains `INCOMPLETE` until the independent security review completes, even though the required exact-head Ubuntu 24.04 workflow job and native VM job are green.

The controlled runner is [run-pq40b4-f02-vm.sh](../../scripts/run-pq40b4-f02-vm.sh). It compiles real `orderer`, `pq-launcher`, `osnadmin`, and `pq-rollout-supervisor` binaries, hashes them, then executes the root-only disposable VM test with three real systemd units and native Fabric Raft.

## Case mapping

| Cases | Source | Evidence requirement/status |
| --- | --- | --- |
| F02-P01 | rollout config, enrollment and servicecred validation tests; `f02-missing` VM preflight | Reject missing/conflicting signed directory before stop. Covered by the exact-head native VM artifact. |
| F02-P02 | `TestPQ40B4F02DisposableVM` positive `step` sequence | One real systemd member at a time, replacement mTLS, old-identity remote TLS refusal, fresh Raft block and exact delivery for all three. Covered by the exact-head native VM artifact. |
| F02-P03 | Separate supervisor processes for each `step` | Fresh strict verification after a durable `VERIFIED` state before the next member. Covered by the exact-head native VM artifact. |
| F02-N01 | `f02-missing` VM selection | No member PID/invocation changes. Covered by the exact-head native VM artifact. |
| F02-N02 | VM client-material fault plus independent service-unavailable scenario | First, a post-local-validation supervisor-client corruption reaches native `osnadmin` and persists `BLOCKED`; second, a real managed replacement is stopped at `VERIFYING`, producing a remote admin outage while Raft remains healthy. Members 2/3 retain invocation IDs. Covered by the exact-head native VM artifact. |
| F02-N03 | New supervisor process executes `resume` after N02 | Durable refusal remains; no later unit changes. Covered by the exact-head native VM artifact. |
| F02-N04 | real supervisor-process termination plus state/journal tests | The VM kills the supervisor after the replacement process responds over strict admin TLS while state is still `STARTING`; a new process freshly verifies before advancing. Component crash tests cover interrupted VERIFYING and persistence boundaries. |
| F02-N05 | config, remote refusal, and replacement snapshot tests | Reject same, stale or unapproved snapshot/fingerprint, corrupt old client material, or a server that still accepts the revoked client. Covered by unit and exact-head workflow evidence. |
| F02-N06 | Linux lock test and VM `flock` competitor | Competing process cannot acquire the local protected rollout. Covered by exact-head workflow evidence. |
| F02-N07 | store/controller injected write and directory-sync failures | PERSISTED PENDING failure precedes stop; no unit side effect. **Component evidence only**; must remain separately classified. |
| F02-N08 | controller reconciliation, systemd selector unit tests, and final VM blocked-rollout restart | With `staged` material and durable `BLOCKED`, an unexpected member restart fails through `pq-launcher` and leaves the state unchanged. Covered by component and exact-head native VM evidence. |
| F02-R01 | VM N02 restores the exact approved client and invokes `recover`, then explicit `resume` | Same approved replacement, remote old-client refusal, fresh strict admin, Raft commit/exact delivery and members 2/3 continuation. Covered by the exact-head native VM artifact. |

The latest exact-head evidence links and immutable artifact IDs are recorded in the PR body. Earlier failed, canceled and retried attempts remain separate workflow observations and do not replace the passing final head.

## Required commands

```bash
go test -mod=vendor -race -count=1 \
  ./internal/pkg/pqtransport/rollout \
  ./internal/pkg/pqtransport/servicecred \
  ./cmd/pq-rollout-supervisor

go vet -mod=vendor \
  ./internal/pkg/pqtransport/rollout \
  ./cmd/pq-rollout-supervisor

bash scripts/run-pq40b4-f02-vm.sh
make basic-checks
```

The existing dedicated B.3 workflow and B.1/B.2/PQ4/PQ3 checks remain required regressions. A skipped VM or native failed-readiness scenario is not a pass. Shell capture must preserve the real test exit status.

## Evidence retention

The workflow artifact records:

- exact source commit/tree and Go/Ubuntu versions;
- SHA-256 of orderer, launcher, `osnadmin`, supervisor and VM test executable;
- installed unit fragments and source revisions;
- rollout identifier and canonical state transitions;
- public certificate fingerprints;
- systemd invocation/PID stop/start observations;
- exact strict rejection from the injected readiness failure;
- proof that later units retained invocation IDs;
- supervisor process restart and durable `BLOCKED`;
- recovery, new committed block number/hash and exact retrieval;
- failed attempts/retries as separate workflow attempts.

Private keys, session secrets, reusable tokens and provisioning secrets are never included.

## Security review gate

Reviewers must independently evaluate all ten items in the task checklist and mark every unproved property `INCOMPLETE`. No automatic merge is permitted. PR #22 remains a separate draft and may be updated only after the supervisor PR merge commit and immutable VM artifacts exist.
