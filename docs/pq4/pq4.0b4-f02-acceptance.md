# PQ4.0B.4-F02 supervisor acceptance

## Required evidence boundary

This document defines acceptance sources; implementation presence is not acceptance. F02 remains `INCOMPLETE` until the required Ubuntu 24.04 workflow job and the independent security review complete on the exact PR head.

The controlled runner is [run-pq40b4-f02-vm.sh](../../scripts/run-pq40b4-f02-vm.sh). It compiles real `orderer`, `pq-launcher`, `osnadmin`, and `pq-rollout-supervisor` binaries, hashes them, then executes the root-only disposable VM test with three real systemd units and native Fabric Raft.

## Case mapping

| Cases | Source | Evidence requirement/status |
| --- | --- | --- |
| F02-P01 | rollout config, enrollment and servicecred validation tests; `f02-missing` VM preflight | Reject missing/conflicting signed directory before stop. Required VM job; **PENDING exact-head run**. |
| F02-P02 | `TestPQ40B4F02DisposableVM` positive `step` sequence | One real systemd member at a time, replacement mTLS, old identity rejection, fresh Raft block and exact delivery for all three. **PENDING exact-head VM artifact**. |
| F02-P03 | Separate supervisor processes for each `step` | Fresh strict verification after a durable `VERIFIED` state before the next member. **PENDING exact-head VM artifact**. |
| F02-N01 | `f02-missing` VM selection | No member PID/invocation changes. **PENDING exact-head VM artifact**. |
| F02-N02 | VM kills member 1 immediately after the real supervisor persists `VERIFYING` | Native `osnadmin` readiness fails, state is `BLOCKED`, and members 2/3 retain their invocation IDs. The test requires the native verifier phrase in the failure reason/output. **PENDING exact-head VM artifact**. |
| F02-N03 | New supervisor process executes `resume` after N02 | Durable refusal remains; no later unit changes. **PENDING exact-head VM artifact**. |
| F02-N04 | crash/recovery state-machine tests and `STARTING`/`VERIFYING` journal tests | Must retain ambiguous state and require fresh evidence. Component evidence only until a real VM crash artifact is retained; **INCOMPLETE** for final disposition. |
| F02-N05 | config and replacement snapshot tests | Reject same, stale or unapproved snapshot/fingerprint without TLS reduction. **PENDING workflow evidence**. |
| F02-N06 | Linux lock test and VM `flock` competitor | Competing process cannot acquire the local protected rollout. **PENDING workflow evidence**. |
| F02-N07 | store/controller injected write and directory-sync failures | PERSISTED PENDING failure precedes stop; no unit side effect. **Component evidence only**; must remain separately classified. |
| F02-N08 | controller reconciliation and systemd staged-selector test | Unexpected restart cannot clear state or prove recovery. Real VM observation remains required; **INCOMPLETE** for final disposition. |
| F02-R01 | VM N02 block repairs root input and invokes `recover`, then explicit `resume` | Same approved replacement, old-client rejection, fresh strict admin, Raft commit/exact delivery and members 2/3 continuation. **PENDING exact-head VM artifact**. |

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
