# PQ4.0B.2 acceptance: INCOMPLETE

> Historical B.2 title and disposition preserved. The later B.4/F02 merge and
> owner-confirmed PQ4.1 continuation are reconciled in
> [pq4.1-gap-analysis.md](pq4.1-gap-analysis.md#administrative-baseline).

PQ4.0B.2 is ready for independent review within the bounded development
scope. Acceptance remains **INCOMPLETE** pending the independent security
decision. At this B.2 historical checkpoint, PQ4.0B remained **INCOMPLETE**
and PQ4.1 remained unauthorized; the later reconciliation is linked above.

The Linux evidence covers managed peer and orderer listeners, native CLI
and discovery clients, peer delivery, cross-organization gossip, Gateway
endorsement and submission, Raft RPCs on shared and separate listeners,
and a deployed Go chaincode invocation. The process tests observe
connection retirement and authenticated recovery during trust or peer
certificate rotation. Component tests provide additional coverage for
fence ownership, racing connection acquisition, and failed publication.

Capability-protected channel activation is Raft-only. The SmartBFT
process tests cover consensus traffic and peer block and header delivery
for a baseline channel sharing strict managed listeners. Full CCAAS,
full orderer administration and production certification are deferred.
The bounded claim relies on authenticated enrollment, the trusted
provisioner and managed startup. Competing startup with no trusted
provisioning evidence and total-host rollback remain outside this claim.
See the [transport policy and deployment boundary](transport-policy-enforcement.md).

The preliminary runs and earlier failures below record the development
history. The [P/N/R matrix](#linux-pnr-evidence-review) identifies the
scope and level of each observation. Both hosted Linux workflows passed
on `ce8765525f3add187180abbe3ce7ba62d243afc3` before independent review.
See the [exact-SHA CI results](#hosted-linux-ci-for-the-compatibility-follow-up)
and the [review follow-up](#independent-security-review-follow-up).

## Preliminary local checks

The private validation snapshot `b0f6238a55cb575984cb85f145d21f6013421ba9`
has passed the targeted managed peer startup and protected commit, nonblocking
channel-creation reservation, baseline isolation, asynchronous recovery and
protected block admission retry steps under the race detector. Both the
targeted gossip-fence job and the broader transport-lifecycle race and vet job
passed in [private run 46556174268](https://github.com/vignatov/fabric-pq-private/actions/runs/46556174268).
These results are not evidence that the P/N/R acceptance matrix passed. The
three-orderer process run against the same source tree passed on private
snapshot `75dfdf9bca35b38fcfdae56991b2f178278e8557`; the trees differ only in
their private validation workflow. This fixture does not establish the full
two-organization peer topology, direct Raft RPC attribution or live trust
rotation required by the P/N/R matrix.

The real managed-peer process run on private snapshot
`2918cb239a048ea1d78e21b685256286df4ebc18` failed both legacy and
transport-capability restart fixtures during the initial `peer channel join`.
The ledger was created, but the client connection was reset before the join
response. The timing is consistent with listener retirement during channel
creation; the exact cause needs further investigation. A diagnostic rerun
verified that the channel became available and proceeded through the fixture's
restart checks, but deliberately kept the failed join response as a test
failure. These runs are not passing restart or P/N/R evidence. See
[initial run 46557027013](https://github.com/vignatov/fabric-pq-private/actions/runs/46557027013)
and [diagnostic run 46557582697](https://github.com/vignatov/fabric-pq-private/actions/runs/46557582697).

The managed-peer join fix passed both `TestPQ40EManagedPeerRestart` and
`TestPQ40B1ManagedPeerRestart` with the race detector on Ubuntu 24.04 amd64
using Go 1.27.4 and `GOFIPS140=off`. Both fixtures required a successful
initial join RPC before checking readiness and restart. Focused listener
tests passed for additive trust, trust removal, and an intervening root
installation between preparation and publication. See
[private run 46723427107](https://github.com/vignatov/fabric-pq-private/actions/runs/46723427107)
for validation snapshot `6324c1deebbad2a533db86426f2e278ab6d6f36b` and
peer binary SHA-256
`315b9f419eab2cafaf1f2651588912dbadff24d82f974e17d7dd2648039e2348`.
This supplies focused join and restart evidence. The broader P/N/R
acceptance matrix remains open.

The following results were obtained from an uncommitted working tree based on
`9b747f15c2cc73ddb80c9b8fbab51e705fd37c84`, using Windows amd64, Go 1.27.4,
vendored dependencies and `GOFIPS140=off`. They are development checks, not
final-head hosted evidence or evidence of managed multi-node traffic.

- The focused `comm` tests for strict roots, verification time shifts, empty
  trust pools, time overrides and server credential clones passed. The PQ4
  feasibility package passed, including strict listener certificate replacement.
- Peer startup, orderer server and Gateway packages compiled without running
  tests. `go vet` passed for `comm`, `pqtransport` and PQ4 feasibility before
  the final additional time-override test was added.
- A full `internal/pkg/comm` run failed on Windows: a protected lease test could
  not sync a directory (`Access is denied`), and a listener test expected a
  Linux socket-error string. Neither failure is counted as a pass. The required
  Linux final-head suite has not been run.
- The first run of the added valid-certificate replacement test failed because
  its TLS-version assertion compared `int` and `uint16`; the assertion was
  corrected, and the full feasibility package passed on retry.
- The Windows multichannel test build and vet attempt failed because a test
  file references helpers available only in Linux-tagged tests. An additional
  attempt to suppress test vetting with `go vet -test=false` failed because
  that flag is unsupported; neither attempt is passing evidence. The Linux
  amd64 multichannel test binary subsequently cross-compiled with cgo disabled,
  but it was not executed in this Windows environment.
- The first focused cluster-store run was cancelled while stalled. A second
  run timed out in the existing lookup spy, whose notification channel assumed
  fewer lookups; the spy was adjusted to avoid blocking on additional lookups.
  A subsequent focused retry passed. Neither earlier attempt is passing evidence.
- Focused Raft connection-store tests reject an old-generation dial after a
  fence, prevent a late dial from replacing a new-generation connection, and
  close a cached connection. Remote-context tests cover retirement during stream
  creation and authentication, and a baseline TLS cluster fixture verifies
  retirement of an established stream. These do not exercise authenticated
  trust publication or a strict multi-orderer network.
- A focused test confirms `PredicateDialer.UpdateRootCAs` copies the supplied
  root bytes before publication. Twenty repeated runs of the controlled dial
  and stream-retirement interleavings passed without the race detector.
- The cluster cache separates endpoints sharing a certificate, and the
  focused test verifies certificate retirement closes both connections. A
  cache key alone is not a substitute for the trust-generation coordinator.
- A baseline TLS cluster fixture exercised the communicator's shared-store
  fence with two channels: existing streams were canceled, acquisition was
  rejected while fenced, and a connection was recreated after release. Five
  repeated runs passed. The fixture does not invoke authenticated publication.
- A controlled pending-dial interleaving checks that an already-active Raft
  remote context cannot bypass the communicator fence, and that an underlying
  fence failure leaves acquisition closed. Twenty repeated focused runs
  passed without the race detector. This does not establish live publication
  coordination or the complete R04/R08 acceptance scenarios.
- Baseline SmartBFT shared-pool component tests exercise real TLS streams on
  two channels, retirement and reconnection, and a controlled dial completing
  across a fence. An initial test run exposed a nil dereference in SmartBFT
  shutdown after retirement; it was fixed and subsequent focused retries
  passed. These tests do not invoke authenticated trust publication.
- Focused Raft replay tests verify that transport fencing invalidates old and
  during-fence quorum reads, and that a queued old replay result remains
  retryable rather than reopening admission or quarantining the channel. A
  controlled authenticated recovery test also starts the barrier inside the
  publication callback and verifies that the resulting race returns the
  retryable recovery signal with admission still closed.
  These tests and the activation fence tests passed 20 times without the race
  detector; they do not establish a live coordinated transition or quorum
  recovery in a multi-orderer network.
- Focused tests exercised the activation store's multi-channel admission fence
  and a strict listener's connection fence. The listener fixture observed a
  fresh TLS 1.3/X25519MLKEM768 handshake after release. The managed runtime
  now orchestrates these primitives, but that wiring has not been validated
  by this fixture.
- Focused tests also verify that client-configuration clones isolate mutable
  TLS material and that orderer replay completion cannot open a gate while the
  transport-admission fence is held. These checks do not establish a complete
  transport snapshot or runtime publication coordinator.
- The managed orderer trust staging test verifies that preparation is private,
  root bytes are copied, and publication rejects a stale staged candidate.
  A focused activation test verifies that an authenticated committed
  configuration reaches the pre-replay hook with admission closed, and that
  a failed hook or unauthenticated checkpoint cannot open admission. Native
  managed-process and concurrent protected-traffic evidence is still missing.
  A Linux-tagged registrar test for the startup-only hook cross-compiled but
  was not executed locally.
- An activation-level test stages an authenticated orderer configuration,
  rejects publication without an admission fence, and rejects a candidate
  after a different signed checkpoint is installed. The managed runtime now
  invokes this boundary through its worker, but the test does not exercise a
  live transition and is not end-to-end R06, R09 or R10 evidence.
- A focused component test exercises the candidate's coordination order with
  supplied fence callbacks, serialized concurrent coordination, and retained
  admission and transport fences after a simulated retirement failure. It
  also verifies baseline/protected mutual exclusion in both directions. The
  callbacks are test doubles, not the live shared transports; the newly wired
  production paths have not yet been validated together end to end.
- A strict TLS component fixture invokes the baseline coordination primitive
  with the real listener, Raft connection-store and SmartBFT connection-store
  fences. Both existing gRPC connections enter shutdown, new acquisitions and
  a listener handshake are rejected during the fence, and a fresh strict-profile
  TLS connection serves a health RPC after release. Ten repeated runs passed
  on Windows without the race detector. This fixture uses an empty activation
  store and a test publication callback; it is not a live baseline callback,
  authenticated channel transition, or multi-orderer acceptance result.
- A separate strict mutual-TLS component fixture replaces the listener's
  client root after coordinated retirement. It verifies that the established
  old connection closes, a client under the removed root gets a certificate
  rejection rather than a timeout, and a client under the replacement root
  completes a fresh TLS 1.3/X25519MLKEM768 connection. This does not exercise
  the production callback or prove the complete R01 scenario.
- Focused activation tests exercise nonblocking admission closure while the
  store lock and a serving lease are held, overlapping barriers, registration
  and publication races, an in-flight protected publication, and worker
  ownership through the post-commit fence.
  Twenty repeated runs passed without the race detector. Managed orderer apply
  paths now invoke these primitives, but the tests do not exercise that wiring.
- The baseline consenter block writer has a post-append observer seam, with
  tests for ordering and protected-channel exclusion. The Linux test binary
  cross-compiles on this host but has not been executed here. Initial and
  follower paths now hand off committed baseline configurations; a Windows
  follower fixture confirms its notification follows append and verifier
  update. The initial-channel test cross-compiled but was not executed. The
  managed runtime now installs the handoff and shared worker.
- Focused activation tests cover concurrent coordinator workers waiting for
  publication and fail-closed handling of preparation or publication failure.
  These exercise the coordinator directly, not the live orderer callback.
- A registrar handoff starts before a member applies a baseline config
  or a follower appends one, then delivers a ledger-derived bundle and block
  identity recheck after commit. The follower ordering test ran on Windows;
  the member and initial-channel tests were cross-compiled for Linux but have
  not run here. The managed runtime now installs this handoff.
- A baseline post-commit worker has focused tests for nonblocking handoff,
  queued transitions, retirement ordering and committed-block recheck failure.
  These tests use the activation coordinator and stub transport fences; they
  do not establish live orderer integration or real-network retirement.
- The activation owner and worker now support a protected post-commit handoff;
  focused tests cover authenticated candidate publication under a transferred
  barrier and fail-closed handling of worker staging failure. The runtime now
  installs the handoff, but its ordering has not been demonstrated in a real
  Raft deployment.
- A worker factory collects both cluster communicator fences and each unique
  listener fence and is installed by managed startup. Startup and live pre-replay
  handoffs address the identified ordering boundaries. The live recovery
  handoff is covered by a focused authenticated activation test; the startup
  ordering test cross-compiles for Linux but has not run here. The combined
  runtime path and unchanged-trust coalescing remain unvalidated end to end.
- The staged orderer trust candidate compares channel-scoped root sets and a
  focused test covers reordered and duplicated roots, removal, reassignment,
  and recovery with unchanged roots. This comparison does not establish R11:
  the complete effective-security comparison and runtime decision have not
  been validated for all inputs.
- The staged trust candidate also records a deterministic channel-security
  projection. Focused tests cover version and batching-only changes, consensus
  metadata changes and authorization-policy changes. Separate focused tests
  cover local TLS identity, policy generation, channel selection, root set
  ordering, hostname and combined channel-root assignments. Focused tests also
  observe a live strict listener and dialer and detect certificate rotation,
  dialer root changes and listener-root mismatch. Listener updates serialize
  with each listener snapshot and revision tokens invalidate observations
  after listener or dialer changes. A focused test covers a nonblocking
  multi-resource reservation, competing listener/dialer/manager updates,
  stale observations and release. A focused unchanged-candidate comparison
  additionally checks aggregate dialer roots before returning a reservation.
  The baseline handoff holds that reservation until a committed-block
  recheck and retains it if the recheck fails. Focused worker tests exercise
  this path, and managed startup now installs baseline and protected handoffs.
  Their combined runtime behavior and semantic normalization of embedded
  values remain unvalidated.
- Fabric MSP TLS roots and intermediates are now normalized as separate
  certificate sets for recognized organization paths. Global and per-orderer
  organization endpoint lists are normalized within their existing scopes.
  Focused tests cover reordered and duplicated roots and endpoints, role or
  organization reassignment, ambiguous multi-certificate entries and unknown
  groups. A real bundle fixture confirms duplicate TLS roots can use the
  unchanged-trust reservation. Raft consenter certificate bytes remain
  conservative because native membership compares their exact bytes.
- Known Raft timing and buffering options are now excluded from the transport
  projection, with consenter order, certificate bytes, consensus state and
  unknown fields retained. Known capability and policy envelopes use
  deterministic protobuf encoding without reordering rules or principals.
  Focused tests exercise these distinctions. Unknown or ambiguous embedded
  inputs remain conservative.
- A validation-only branch runs the Linux PQ4.0B.2 lifecycle job and the
  existing PQ3 and regression workflows. These jobs test the snapshot named
  in their workflow records, not subsequent local changes; no result is final
  until the reviewed commit has passed.
- The first hosted validation snapshot (`b37934a47db48ff1a1fb80f7fc18d568ac66f98f`)
  failed Basic Checks on formatting and lint findings and failed the new
  lifecycle job on two registrar test fixtures: one used a solo genesis for a
  Raft-only activation check, and one compared protobuf internal state.
  Unit and Integration jobs were skipped after Basic Checks failed. The
  fixtures were corrected locally; the failed run is not passing evidence.
- After those corrections, the pinned linter reported no issues in the six
  affected transport packages under Linux cross-analysis with the PKCS#11 build
  tag omitted. Focused snapshot, worker, connection-store, strict transport and
  activation tests passed on Windows; the Linux multichannel and server test
  binaries cross-compiled. These checks do not replace the full hosted lint,
  Linux execution, or race-enabled tests on the corrected snapshot.
- A gossip connection-store fence now rejects an outbound dial or inbound
  stream authentication that crosses its generation and retires cached
  streams. Controlled interleaving tests passed 20 times and the full gossip
  communication package passed on Windows. The pinned linter reported no
  issues for that package under Linux cross-analysis with PKCS#11 omitted.
  A private Linux race run of the full gossip communication package passed
  on validation snapshot `e7c71f3c5a2853ce5d3ebb0a34e15dd06238fcdc`. It
  includes a baseline gossip fixture that exercised an established connection,
  rejection during the fence and creation of a replacement connection, plus
  receive-byte accounting and delegation tests. It does not use the
  authenticated peer publication path or prove strict TLS.
  The fence is not yet connected to peer trust publication, and these results
  do not establish network-wide retirement.
- An authenticated peer staging API rejects open admission, unreconciled
  journals and stale checkpoints before publication. An opt-in peer apply
  hook begins a barrier after authorization and hands off only after durable
  commit and release of the store lock. Focused staging and real peer-ledger
  handoff tests and the full lifecycle race suite passed on private snapshot
  `5bc7c6d940636ee7a68025fba075cd1e1810c50b`. The managed peer does not yet
  install this handoff or coordinate recovery of all affected channels.
- On private snapshot `8766496e0fb7a5f439bdc1dbd62beb85f83c69dd`, ten
  race-enabled Linux iterations of peer transport preparation passed,
  including rejection of changed bundles or consumer registrations and a TLS
  root-publication failure followed by retry. The peer coordinator entry point
  supplies listener and gossip fences, but no production commit, baseline or
  recovery path invokes it. These component results do not demonstrate live
  gossip retirement or complete any end-to-end P/N/R acceptance scenario.
- A private three-orderer process fixture uses separately enrolled nodes and
  distinct TLS identities. Its first run failed before startup because the
  validation workflow named the binary `pq40-orderer`, which the managed
  launcher rejects. The workflow was corrected to build an `orderer` binary;
  the failed run is not multi-orderer evidence.
- The corrected private fixture passed on snapshot
  `91f770f1b9294394edebcb742a1bebc1a74462d6`: three managed orderer processes
  with distinct node policies and TLS certificates delivered a committed
  configuration block, then all delivered another after one process restarted.
  Six directed TLS probes using the node identities observed TLS 1.3 and
  X25519MLKEM768. These probes do not directly record the TLS state of Raft's
  internal connections, and the fixture is not the complete P09/P10 or
  trust-retirement acceptance evidence.
- A subsequent run on private snapshot `966b21cec5c3ae6e44baf9b679141a3dd39022c4`
  also recorded an outbound TLS 1.3/X25519MLKEM768 connection from each managed
  orderer to another orderer, in addition to the six directed probes and both
  committed configuration blocks across restart. The logs identify source and
  destination endpoints but do not tie each handshake to a particular Raft RPC.
- Private snapshot `18454f084f2c281f5bc359ba0e9f94e9d4a432ae` repeated that
  three-process test, observed a managed outbound strict handshake after the
  restarted orderer returned, and rejected six incompatible TLS cases on each
  general listener: TLS 1.2, X25519-only key exchange, an untrusted server
  root, wrong hostname, missing client identity and a classical client leaf
  signed by the trusted root. The checks require explicit errors rather than
  timeouts. This is path-specific evidence, not the full P/N/R matrix.
- Private snapshot `af13ed5098b48e7f58a280a329af098bd96dabbf` repeated the
  managed three-orderer fixture successfully on the current peer recovery and
  lifecycle source. Its tree differs from private peer snapshot
  `470465886406ede8fbf217ea9e95dfd5197d4c97` only in the private workflow.
  This repeat does not add the missing multi-organization, trust-rotation or
  end-to-end Raft identity evidence.
- The first private real-ledger peer recovery handoff test failed because its
  test cleanup released an undrained admission barrier, leaving recovery
  fenced. After draining before release, a second run failed because the new
  scenario retained the old genesis-sequence expectation after reopening the
  committed ledger. Both assertions were corrected; neither failed run is
  counted as passing recovery evidence.
- Private snapshot `2d2a73254ffaf865ecbde95fbf239ff1b00dcde9` passed both
  PQ4.0C and PQ4.0B.1 real-ledger recovery-handoff scenarios with the race
  detector, and exercised the peer coordinator with the actual strict listener
  and gossip-service fences. These tests do not install the handoff in the
  managed runtime or exercise live connection retirement during a commit.
- Private snapshot `3cd7c3c0b20f83b61edc0cd01e3c9627ab76457c` passed ten
  race-enabled Linux iterations of both baseline/protected group coordination
  and concurrent protected-stage registration. The live baseline commit,
  protected commit and startup paths still do not invoke these boundaries.
- Private snapshot `0acffa2ac6a85bf487117db68fe19e8e0fc9f7e1` passed ten
  race-enabled iterations of the peer worker's nonblocking handoff, recovery
  wait, failure retention and overlapping-barrier tests. Private snapshot
  `f6db801f55078f67606842a7741d7b076e619a09` passed five race-enabled
  iterations of the baseline committed-block and world-state rechecks. Neither
  result establishes production worker installation or the P/N/R matrix.
- Private snapshot `3aad830a00363c41e43bccd7f1bcf2bb8a8bda7e` passed the
  worker-to-coordinator integration test with the real listener and gossip
  fences and passed the lifecycle race suite. The private three-orderer run
  on snapshot `3695805c314ef620af6e4e8648c601af96fe3687` also passed; its
  source matches the current worker validation snapshot apart from the private
  CI workflow. These results do not cover the full P/N/R acceptance topology.
- Private snapshot `8a482341fc11aae69003c7e94726e87175780edd` passed five
  race-enabled iterations of baseline validation isolation and protected
  lifecycle snapshot registration. The extended real-ledger commit test on
  `77ec3025f159bbfbab0125e136d3f3ab2a246aa8` failed because the fixture had
  not installed the channel MSP manager before transaction validation; that
  failure is not counted as passing evidence. A corrected fixture is pending
  private validation. Those snapshots did not install the worker in production.
- The current working tree installs the shared worker for strict managed peer
  startup, protected commits and baseline commits. This wiring is under active
  validation and is not evidence that the required P/N/R scenarios pass.
- Private snapshot `e89aaa62cf99ef4e26f65033d3857bce28169d2b` passed the
  managed startup and protected commit fixture but failed mixed-channel tests:
  asynchronous retirement failure did not notify gossip payload admission.
  Snapshot `bfd7d11eb802270295f64cadafaae866262c9ed7` added that notification;
  its mixed test then failed because the test expected the shared listener to
  remain available after its fence was deliberately retained. The current test
  checks closed streams and listener, rejects a later baseline config, and
  requires authenticated recovery after restart. These failed runs are not
  passing acceptance evidence.
- Private snapshot `a8108de7f7701f1f2c217548b458b680b39b8d5b` passed its
  targeted managed startup, protected commit, baseline isolation, asynchronous
  gossip recovery and mixed-channel failure/restart steps under the race
  detector. Broader lifecycle validation and the P/N/R matrix remain separate
  acceptance gates.
- Private snapshot `bbf223676edba623c79d9f3ccfaa6aebb2b5ae42` passed the
  managed startup, protected commit, uncertain-commit and mixed-channel
  failure/restart steps with the resource publisher able to re-enter staging
  without holding the activation-store lock. The overlap-worker tests passed
  on `5eeb766872faa169f2fce52a93212ce9b66c1e86`. A matching-source private
  three-orderer fixture passed on `e98f6ad41d60c55307d2e69cac913399164bf8b2`;
  its tree differs only in the private workflow. These do not constitute the
  complete P/N/R acceptance topology.
- Private snapshot `b7016be5e84edfb7bc05bba1e007dcba67b34d5d` passed the
  baseline publication wait, managed peer, mixed-channel and full lifecycle
  race and vet jobs. This does not establish cross-channel liveness under all
  protected leases or the required end-to-end P/N/R scenarios.
- Private snapshot `44d0e4f4d5ac0f7260bab58f9a84ad44e1c00b57` passed the
  controlled managed peer test with an outstanding protected lease across
  both a successful config commit and an injected native commit failure. It
  also passed the targeted mixed-channel failure/restart scenarios. The full
  P/N/R matrix and additional concurrent block delivery remain unvalidated.
- The first full lifecycle race run for private snapshot
  `aaeb284581d7958e0d4266f3586c454956c5e8c0` failed the 15-second wait for
  follower failure in `TestPQ40DFollowerQuarantinePreservesQuorum` after its
  approval was removed. The log shows a leadership change and a dropped
  configuration proposal; the selected follower became leader, so a blind
  retry would not establish the intended follower-quarantine property.
  A parallel run on `9e9b9e3744af5ede6821ebbd54dd2c8e506078f4` failed the
  proactive-election timing case in `TestEtcdraft`. The peer package passed
  in both runs. Neither failed lifecycle run is counted as a pass. The second
  attempt of the current snapshot's private lifecycle job passed its race
  suite and vet checks; the first-attempt failure remains part of the evidence.
- The first corrected private Linux lifecycle run failed its startup fixture:
  the generated Raft certificate's CA was absent from the fixture MSP. The
  fixture now adds that CA to a temporary MSP shared by the application and
  orderer organizations. The corrected fixture passed under the Linux race
  detector on private validation snapshot `2aab82fd0ce6cbcef9f04bba7062081510f9fba5`;
  the complete lifecycle race and vet rerun subsequently passed on private
  snapshot `e7c71f3c5a2853ce5d3ebb0a34e15dd06238fcdc`, including the direct
  gossip probe and handshake cancellation and interleaving tests.
- The private snapshot `1adb141d6ca61005d14e47a70f7ea6cf9aa9d00f` passed
  Basic Checks and the PQ4.0B component, PQ4.0B.1, PQ4.0C, PQ4.0D, PQ4.0E,
  PQ4.0E.1, PQ4.0E.2, PQ4.0E.3 and feasibility jobs. Its lifecycle job
  failed as described above. The separate private PQ3 acceptance run passed
  on the same snapshot. Broader unit and integration runs must be assessed
  separately; all general integration matrix jobs passed, and the original
  unit job failed on the fixture described above. A complete private unit
  rerun passed on corrected snapshot `d9b8da1a0cb6fa7aa2a65290cc70e6d7ef5f99b9`.
  None of those results validates subsequent local changes.
- The initial private snapshot `77af65f53d5411e1ed75fc3b1fdc9cec6e3d4605`
  did not complete these workflows: SHA enforcement exposed a malformed
  setup-go action pin, and the history-free snapshot omitted compatibility
  commits needed by PQ3. The action pin was corrected and the private-only
  workflow fetches the explicitly pinned public compatibility commits. Its
  artifact uploads and Go caches are disabled.
- The managed initializer now installs the worker and its listener, Raft and
  SmartBFT fences, along with baseline, protected and pre-replay handoffs.
  Focused worker and Raft quorum-read tests pass on Windows. A Linux-tagged
  registrar test for avoiding duplicate post-replay trust publication was
  cross-compiled, not executed. No real managed multi-orderer transition has
  yet demonstrated the combined wiring.
- A full Windows cluster-package run failed on two protected-generation tests
  that could not sync a directory and on `TestBlockingSend`, which reported a
  zero elapsed duration. A focused retry of `TestBlockingSend` also failed on
  the same assertion. These runs are not passing regression evidence.
- No final-head race-enabled result, passing complete hosted CI, process-level
  binary provenance or negotiated multi-node TLS evidence has been collected
  for this work. The
  Windows race-test attempt failed first because cgo was disabled, then the
  cgo-enabled retry reported that the GCC compiler was unavailable.

## Linux P/N/R evidence review

The following status combines the managed-process results below with the
historical component evidence above and the current lifecycle race suite. **Process**
means an assertion against a built, managed node. **Component** means a
controlled Linux fixture. **Open** means the required observation is still
missing. A process result covers only the paths named in its row.

All new runs use Ubuntu 24.04 amd64 and Go 1.27.4. The strict transport jobs
use vendored dependencies, race-enabled tests and `GOFIPS140=off`.

- [Managed-node and lifecycle run](https://github.com/vignatov/fabric-pq-private/actions/runs/46724818227)
  on `0dd2b93da75637a77a0b9e9471128e7f2ddbe639`. The process job passed
  all four managed restart fixtures and `TestPQ40B2ManagedThreeOrderers`.
  Peer SHA-256 `2cec5aaa1885a694f2e05313b84989a9e6343c6fe13cc43d020cfe1f51f7cd7b`.
  Orderer SHA-256 `d4fc957c0ee845a6ec710c15e7c8ef23c48cc3e425d00d0251b87f8642d8be1c`.
  The lifecycle race suite passed in all 19 selected packages, and vet
  passed. The direct race invocation skipped the controlled snapshot
  provisioner and its two child entry points, `TestDisseminateAll2All`,
  and the direct crash and Raft worker entry points. Those skips do not
  count as passes.
- [Managed-peer Discovery and events](https://github.com/vignatov/fabric-pq-private/actions/runs/46725301320)
  passed both restart fixtures on `159407ca1df3f02f725c50a0d1f1a5feb0ae6387`,
  with a signed Discovery config query and a signed DeliverFiltered seek
  bound to the client TLS certificate. Peer SHA-256
  `ea4cbae7f278a3a763c4c989aba363858047a712e46c62ec1a3837a78a1d031c`.
- [PQ3 isolated network](https://github.com/vignatov/fabric-pq-private/actions/runs/46724985296)
  passed both enrollment profiles, protected evidence verification and the
  real-capability compatibility tests on `bbb0b989935f7e195ef635fd87b7fe41b469dc56`.
  Its source matches the managed-node run apart from the private validation
  workflow.
- The [initial full regression](https://github.com/vignatov/fabric-pq-private/actions/runs/46726231991)
  on `56e05eb3bb9a00e33d656094036b03615c59e454` failed Basic Checks because
  the Discovery import was out of order. Unit and integration were skipped.
  The dedicated lifecycle, feasibility and capability jobs passed.
- The [corrected full-regression run](https://github.com/vignatov/fabric-pq-private/actions/runs/46727722724)
  on `564306cfcafe220200a72a2658641e245281a7ad` passed Basic Checks, the ten
  focused PQ4 jobs, the full unit suite and eight integration groups.
  [Attempt 1](https://github.com/vignatov/fabric-pq-private/actions/runs/46727722724/attempts/1)
  failed the private-data purge/end-to-end group. In the legacy Docker
  chaincode case using ccenv 3.1.3 and Go 1.25.2, chaincode installation
  did not exit within the 60-second assertion at
  `integration/e2e/e2e_test.go:921`. The root cause is unconfirmed.
  [Attempt 2](https://github.com/vignatov/fabric-pq-private/actions/runs/46727722724/attempts/2)
  retried only that job on the same commit and failed the same legacy Docker
  chaincode spec. The install process again did not exit within 60 seconds.
  The retry completed on December 1, 2026. The full regression remains red
  and the repeated timeout does not establish its root cause.
  The two validation commits differ only in the test import order.

| Case | Evidence and remaining scope |
| --- | --- |
| P01 | Process. Authenticated peer and orderer startup in the legacy and capability restart fixtures. |
| P02 | Process. Managed peer listener accepted verified TLS 1.3/X25519MLKEM768 with its configured ML-DSA-65 leaf before and after restart. |
| P03 | Process. Both organizations endorsed the same definition commit over strict TLS. The deployed Go shim fixture also endorsed a real chaincode write, and both peers marked it VALID. |
| P04 | Process. Strict client Broadcast accepted signed configuration updates by the three-orderer fixture and all three served the committed blocks. |
| P05 | Process. Both Raft-backed peers attributed accepted blocks to their native orderer streams. The baseline SmartBFT peer committed a block from one orderer and verified header-only attestations from three others. |
| P06 | Process. Both managed peers observed the other organization's protected gossip state at height 3 before and height 7 after the authorized trust change. |
| P07 | Process. Gateway routed endorsements across the two organizations and submitted commits before and after the trust change. Both peers validated both commits. |
| P08 | Process. Signed Discovery identified the other organization on both managed peers before and after trust rotation. Each query matched its listener leaf. Managed restart exercises signed Discovery and all three peer Deliver methods. Both organizations observed filtered commit events. |
| P09 | Process. Three independently managed Raft orderers committed and served blocks before and after a node restart. |
| P10 | Process. Native Raft receivers observed strict RPCs from a restarted member. The shared and separate cluster listener fixtures independently exercised reconnection and trust rotation. |
| P11 | Process. Both managed node types recover authenticated admission or retain quarantine after interrupted transitions. |
| P12 | Process and historical CI. Unmanaged peer and orderer baseline controls served normally in R13. The earlier isolated Linux PQ3 run passed both enrollment profiles. Both profiles also passed on the exact pre-review commit. See the hosted Linux CI results below. |
| P13 | Process. Both managed peers acknowledged a baseline join, served baseline configuration, and rejected a classical-only client on the same listener as the protected channel. |
| P14 | Process. A trusted live reload replaced two managed peers' server and client certificates with both PIDs unchanged. Held peer Deliver streams and the tracked gossip, Gateway and orderer delivery connections retired. Both peers recovered on fresh strict transports and committed blocks 16 through 21. |
| N01, N02 | Process. Capability-managed peer and orderer general listeners and separate Raft listeners reject TLS 1.2 and classical-only key exchange. |
| N03 | Process and component. Native peer/orderer-facing CLI, discover and shim clients rejected a trusted classical server leaf. Internal strict constructors and the listener-side profile have separate component and native path evidence. |
| N04, N05 | Process. Managed peer/orderer and separate Raft listeners rejected classical and absent client certificates on required mTLS. Managed operations also refused absent client credentials. |
| N06, N07 | Process. Native orderer probes and standalone client commands rejected an untrusted chain and the wrong hostname. The client matrix verified those failures before any application RPC. |
| N08 | Process and component. The peer CLI, its orderer path, discover and the actual Go shim refused expired and incompatible-usage ML-DSA-65 server leaves before any application RPC. Strict mTLS component tests cover invalid client credentials. |
| N09 | Process. Managed startup refused missing protected checkpoint or signed enrollment history. Unmanaged nodes refused admission of a capability channel and continued to serve baseline controls. |
| N10 | Process and component. A managed peer and orderer restarted with independently authenticated same-sequence checkpoints that disagreed with their capability-bearing ledgers. Both persisted the policy conflict and denied protected channel service. The orderer continued baseline Deliver. |
| N11 | Process and component. Strict native standalone factories refused absent roots and plaintext configuration. Shared comm rejects those inputs and the managed native paths inherit its authenticated TLS profile. The endpoint inventory records attribution. |
| N12, N13 | Component plus runtime corroboration. Credential clone and replacement tests enforce the strict floor and reject a classical replacement leaf. Managed restart and Raft certificate rotation exercise actual replacement connections. |
| N14 | Process. One signed CA replacement retired held Deliver streams, cross-organization gossip links, the Gateway endorsement and Submit sockets exercised on both peers, and native Raft connections across two managed peers and three managed orderers. All four paths recovered on fresh authenticated transports. |
| N15 | Process. Both live mixed peer listeners rejected a classical-only client attempting the baseline configuration query. |
| N16 | Process. Managed peer and orderer startup rejected TLS or mTLS disablement, weakened operations TLS and profiling. The separate Raft listener also refused a partial listener configuration and a verification time shift. |
| N17 | Process. The shared and separate Raft listeners rejected TLS 1.2, classical-only exchange and incompatible client authentication before Raft dispatch. |
| N18 | Process. Native Raft rejected a TLS-authenticated superseded consenter leaf at membership checking and accepted the replacement member after authenticated recovery. |
| N19 | Process and component. A live capability-bearing orderer returned BAD_REQUEST for a Fabric-signed removal before the next valid update committed. Focused capability and activation tests cover policy/checkpoint disagreement and admission closure. |
| N20 | Process and component. The live publication failure happened after checkpoint preparation and commit. The affected peer stayed closed after fault removal, the other peer served the new config, and authenticated restart recovered the durable ledger and checkpoint. Retirement failure is covered in components. |
| N21 | Process and component. Repeated HTTP/2 connections with an enabled client session cache observed no tickets or resumption before and after peer restart and across both Raft listener layouts. Strict client configuration removes the cache and refuses a resumed state. |
| N22 | Process and component. In-scope attribution covers managed CLI, discovery, event, gossip, Gateway and Raft paths, deployed Go shim execution, and native SmartBFT consensus and peer-side block/header delivery. SmartBFT was exercised on a baseline channel sharing strict managed listeners. Protected-channel activation remains Raft-only. |
| R01 | Process. Live authorized CA removal ended an established Deliver stream and its client certificate could no longer open a fresh connection. |
| R02 | Process. In both Raft listener layouts, authorized roots changed while membership leaves were retained. Old streams were retired, and the same sender leaf was observed on a fresh accepted native Step connection. |
| R03 | Process. A native outbound gossip dial crossed a signed CA revocation. Its completed TLS and gossip authentication was discarded by the retired cache generation. A fresh outbound dial to the same endpoint was authenticated and cached, and protected gossip resumed. |
| R04 | Process and component. The authorized CA removal retired the cached cross-organization gossip connections. The fence rejects stale acquisition and the managed peers rebuilt strict cached links under the new roots. |
| R05 | Process. Concurrent signed baseline and protected trust updates retired both channels’ held Deliver streams on each shared peer connection and replaced the cached cross-organization gossip transport. |
| R06 | Process and component. Each managed peer serialized publication of both committed channel updates and installed both trust changes. The worker test held a baseline publication open while a protected handoff was queued and verified that publication waited its turn. |
| R07 | Process. Live revocation canceled a protected cross-organization state reply held in the gossip writer by HTTP/2 flow control. The retired stream closed without delivering that reply. A fresh authenticated stream returned the signed rotation block. |
| R08 | Process, shared and separate Raft listeners. Authenticated root removal closed an in-flight bidirectional Raft Step RPC. The same member leaf was accepted by the same receiver on a fresh strict TLS connection, and native Raft traffic resumed on replacement connections. |
| R09 | Process. A TLS root publication fault after a signed commit and transport retirement kept the failed peer closed while the other organization served the rotated config. Removing the fault left admission closed. Authenticated restart recovered the same ledger and checkpoint. |
| R10 | Process. Managed restart fixtures exercise interrupted transitions, authenticated recovery and persistent quarantine. |
| R11 | Process and component. A batch-size-only update advanced the checkpoint and delivered on the original orderer TCP connection with redial disabled. Peer join publication preserves existing connections only when their listener trust remains intact. |
| R12 | Process. The three general orderer listeners served the rotated block to the newly trusted client and refused the removed CA. Gossip and Gateway separately recovered on fresh strict links. |
| R13 | Process. A plaintext peer and TLS 1.2 orderer served normal baseline controls and refused to activate a capability-bearing channel. With its ledger present at startup, the peer excluded the capability channel and the orderer exited before serving. Authenticated managed startup also refused disabled TLS or client authentication. |
| R14 | Component and process. Three protected Raft chains elected a new leader while all transport admission fences were held. The fence cancelled an in-flight forward and rejected that generation after recovery. A fresh submission reached the new leader and committed on all three replicas. The managed rotation process separately demonstrated safe resubmission and continuity through the signed rotation block. |
| R15 | Process. Stale forwarding from the former leader was fenced and the surviving quorum committed the signed CA and member-leaf replacement. The old leaf was refused. Managed restart fetched the missing rotation block over native strict Deliver and proceeded with the replacement leaf. |

The two-organization managed Raft fixture exercises a capability-bearing
channel and baseline controls. The SmartBFT fixtures share the strict
managed transport with protected Raft and exercise baseline SmartBFT
consensus and delivery. The current checkout reconciliation below lists
the exact Linux selections and remaining review blockers.

### Live rotation and transaction topology follow-up

[Ubuntu run 46738784670](https://github.com/vignatov/fabric-pq-private/actions/runs/46738784670)
on `22f3ca848e0e3698aec65500936276776ec87919` passed
`TestPQ40B2ManagedThreeOrderers` under the race detector. The signed update
replaced a channel TLS CA without replacing Raft member certificates. The
previously admitted Deliver stream returned `SERVICE_UNAVAILABLE`.
A new handshake using the removed root failed with a certificate
diagnostic, and a client under the replacement root delivered committed
configuration block 3 from all three orderers. Each receiver accepted a
Raft consensus RPC with a previously observed sender leaf digest on a
different TCP connection after publication. These records come from the
successfully dispatched RPC and record verified ML-DSA-65, TLS 1.3,
X25519MLKEM768, and a non-resumed session. The orderer SHA-256 was
`3c72e8b2367db542540b3c94eb2c8b2eef478f98a5c04e2b4bc81a9120439fc4`.

The rotation fixture's [first run](https://github.com/vignatov/fabric-pq-private/actions/runs/46736606695)
stopped at startup on an invalid logging selector. The initial
two-organization [run](https://github.com/vignatov/fabric-pq-private/actions/runs/46737718414)
had the same selector problem. The [next run](https://github.com/vignatov/fabric-pq-private/actions/runs/46737853134)
reached both fixtures. Its rotation read raced the expected listener fence,
and SecondOrg's join was rejected because the CLI used a peer identity.
After those fixes, the rotation test passed in run 46738784670. The
two-organization test still failed because the channel-less SecondOrg
readiness query was signed by SampleOrg, even though the SecondOrg ledger
committed both configuration blocks.
[Ubuntu run 46739769210](https://github.com/vignatov/fabric-pq-private/actions/runs/46739769210)
passed both managed process tests with the race detector on
`927a184bd3c9837f0b33f294f688ac9fd90b169f`, Go 1.27.4 linux/amd64 and
`GOFIPS140=off`. The formatter reported no changes. SampleOrg and SecondOrg
approved the definition in blocks 3 and 4, then endorsed the same lifecycle
commit. Both peers independently reported transaction
`ba93739f77d23be675b941e51efd11ed715ab9487f3fdf5f7eae3bbc0545e66b`
as VALID in block 5 after receiving it through native orderer delivery.
The reported TLS state was obtained from each endorsement RPC. It showed
TLS 1.3, X25519MLKEM768, a verified ML-DSA-65 leaf and no resumption.
The orderers repeated the live-rotation and direct Raft assertions.

Peer SHA-256 `b4ffe526b4389e3c51c88b1be1c4e4684511f5027b7ae02f997f9fd05e98da53`.
Orderer SHA-256 `a715a2561fc39a1a20259d5ffa2b434318cf1e0a1f196f4c6460a7fd2ca59d17`.

### Separate Raft listener and Docker comparison

[Ubuntu run 46745679837](https://github.com/vignatov/fabric-pq-private/actions/runs/46745679837)
passed both `TestPQ40B2ManagedThreeOrderers` and
`TestPQ40B2ManagedSeparateRaftListener` with the race detector on
`d1d4d1f3f99a699948a481919af2b3498e0f226d`. The separate fixture used
independent general and cluster TCP ports. It checked strict peer-to-peer
handshakes and six cause-checked incompatible TLS cases on the cluster
ports. Accepted Raft RPCs reported the receiving cluster port from the
gRPC context and used fresh TLS 1.3/X25519MLKEM768 connections with the
same verified ML-DSA-65 leaf digests after rotation. Orderer SHA-256
`12d26576e4ac4c9e0018866ecf36dfae19685827822bd96baef30714806a64b4`.

The repeated broad-regression failure was during the baseline network's
legacy ccenv chaincode install. The test's 60-second process-exit wait
expired before the CLI returned. Peer teardown then closed the RPC.
The earlier logs leave Docker build timing unresolved.
[Focused Docker comparison 46745300638](https://github.com/vignatov/fabric-pq-private/actions/runs/46745300638)
passed the current and legacy ccenv cases with the unmodified 60-second
assertion on `249ce2506ff40784864cd541785e1b91e924933a`. It ran two of
18 specs and skipped the other 16. The four longer-lived builder containers
ran 27–30 seconds for the current image and 24–35 seconds for the legacy
image. These times exclude image lookup and outer installation work.
The module requires Go 1.27.0. The legacy builder's Go 1.25.2 triggers a
toolchain download and extraction before compilation. That adds a candidate
source of variation to the deadline without establishing the cause of the two
earlier failures. No timeout was changed. The
[full-group timing run](https://github.com/vignatov/fabric-pq-private/actions/runs/46747067314)
passed on `5f353ba3d6ce5319cc78128b6df88e6f6aff973a` with the existing
60-second assertion. Both private-data purge specs and all 18 end-to-end
specs passed. The instrumented full group did not reproduce the earlier
legacy install timeout, so its cause remains unconfirmed. Matched start and
exit events show 30–33 seconds for 22 current-image build containers and
28–37 seconds for four legacy build containers lasting more than two seconds.

### R08 live Raft RPC retirement

On December 2, 2026, `TestPQ40B2ManagedThreeOrderers` and
`TestPQ40B2ManagedSeparateRaftListener` each passed three times under Ubuntu 24.04.5
on WSL2 (Linux 6.6.87.2, amd64, Go 1.27.4, vendored dependencies,
`GOFIPS140=off`, and the race detector on the Go test harness).
The full `orderer/common/cluster` and `internal/pkg/comm` race suites
passed with `GOFLAGS=-buildvcs=false`. Without that flag, the cluster
suite failed when its nested `cryptogen` build tried to stamp VCS metadata
from the Windows-mounted checkout.

Before publication, each receiving orderer logged an accepted Raft message
on the exact TCP connection of a bidirectional Step RPC using a pinned
member leaf. The client kept the stream open with a receive pending and
redial disabled. A signed channel update removed the previous TLS CA.
On both the shared and dedicated Raft listener, the held Step RPC ended with
`Unavailable` from a TCP reset on all six runs.
The retired CA's client certificate was also refused on a new connection.

The original sender and receiver then exchanged a Step message on a
different TCP connection with the same member leaf. Receiver-side logs
confirmed TLS 1.3, X25519MLKEM768, verified ML-DSA-65, and no resumption.
Each receiver independently accepted native Raft traffic on replacement
connections after applying the signed rotation block. Orderer SHA-256
`59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### Mixed peer and Gateway follow-up

The [first run](https://github.com/vignatov/fabric-pq-private/actions/runs/46746528314)
stopped at a focused test build error because a worker test still called
the old callback signature. The [next run](https://github.com/vignatov/fabric-pq-private/actions/runs/46747452175)
passed the focused peer and Gateway checks under the race detector.
The managed process test failed before baseline ledger creation. Its
genesis fixture had removed the whole channel capability map, so Fabric no
longer used the native capability that allows organization-scoped orderer
endpoints. The fixture now removes only `PactwayPQTransportV1`.
[The corrected process test](https://github.com/vignatov/fabric-pq-private/actions/runs/46780027977)
passed on `ed8459323f97892f5f763f572867a46d8f4c4d93` on Ubuntu 24.04
amd64 with Go 1.27.4, vendored dependencies, the race detector and
`GOFIPS140=off`. The focused peer and Gateway lifecycle checks also passed.

Both managed peers joined and served the baseline channel on their shared
strict listeners and rejected a classical-only client trying to query that
channel. Each peer observed its counterpart's protected gossip state at
height 3 before the change and at height 7 after the authenticated change.
Gateway routed endorsements to both organizations and submitted commits
that both peers reported VALID in blocks 5 and 9. Following SecondOrg's
TLS root update, the Gateway-to-SecondOrg endorsement RPC used a replacement
TCP connection and directly reported TLS 1.3, X25519MLKEM768, verified
ML-DSA-65, and no resumption. The rotated endpoint and leaf were retained.

Peer SHA-256 `83e54bcbab83a520118691f801eef335ff2f92b423a47f90ca507b346bd879f1`.
Orderer SHA-256 `621aff1f418fe47dddf764c2b2a871536948d6636ca5b432886ec65d1a79e0bf`.

### N14 one trust rotation across the managed topology

On December 2, 2026, `TestPQ40B2ManagedTopologyTrustRotation`
passed twice with native TCP retirement checks and once in the prior
fixture revision on Ubuntu 24.04.5 under WSL2 (Linux 6.6.87.2, amd64,
Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the race
detector on the test harness). The full Gateway race suite and the
managed shared and separate Raft listener regressions also passed.

One Fabric- and operator-authorized update replaced SecondOrg's TLS CA
at configuration sequence 3, block 9. The fixture established real
traffic before the update and checked the same rotated config on both
peers and the same block header on all three orderers.

- Listener. Both held peer Deliver streams and all three held orderer
  Deliver streams ended. The orderer probes used the removed CA and
  delivered the rotation block through fresh connections using the
  replacement CA. Both peer listeners refused the removed CA and
  accepted clients under the replacement.
- Gossip. Both peers removed the exact cached cross-organization links.
  They established fresh authenticated links and reported protected
  gossip state at the post-rotation height.
- Gateway. On both peers, successful endorsement and Submit RPCs
  identified exact source and destination sockets before the update.
  gRPC connection-end events confirmed those sockets closed before
  post-rotation Gateway calls. Both Gateways then endorsed and submitted
  transactions on fresh authenticated sockets, and both peers committed
  the transactions as VALID.
- Raft. All three orderers closed a held, authenticated Step stream and
  stopped using the pre-rotation native TCP connections. The Linux
  socket table confirmed that all four previously established
  native sockets left the established state. Each receiver accepted
  native consensus traffic on a new connection and a fresh Step with
  the same verified member leaf.

The authenticated replacement connections observed in the gossip,
Gateway, and Raft checks used TLS 1.3, X25519MLKEM768, verified
ML-DSA-65, and no session resumption. The first attempt reached
retirement but selected R08's earlier block in its follow-up Deliver
check. The shared helper now selects the block requested by each test.

Peer SHA-256 `e0a74613ee2d99ede1ffb51acf6397589b6597a3bd10381a92bd3ee753b6b198`.
Orderer SHA-256 `59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### R03 outbound gossip dial across live revocation

On December 2, 2026, `TestPQ40B2ManagedGossipDialRevocation`
passed three times on Ubuntu 24.04.5 under WSL2 (Linux 6.6.87.2, amd64,
Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the race detector
on the test harness). The full `gossip/comm` race suite passed.
The managed two-organization R04/R07 fixture also passed after the
shared fixture changes.

A loopback TCP relay closed the established gossip connections, then held
an outbound native cache dial before TLS authentication. While the relay
was paused, both managed peers applied the signed channel update. Both
refused the old CA and accepted its replacement on their direct listeners.
Releasing the relay let the original dial complete TLS and gossip
authentication with a retained member leaf. The original sender logged
that the completed connection belonged to a stale cache generation and
closed it without caching it.

With the reverse relay still paused, that sender established and cached
a new outbound connection to the same endpoint with the same verified
member leaf and a different TCP source port. Receiver credentials and
gossip authentication were provided by the peers. The observed TLS
connection used TLS 1.3, X25519MLKEM768, verified ML-DSA-65, and no
resumption. Both peers then reported protected gossip state at height 4.
The production change adds debug diagnostics to the existing rejection
path.

Peer SHA-256 `68360dd657822ab39c54bd735da036c0b38ff649a4ab96f7e76ba88b6e6a8bfa`.
Orderer SHA-256 `59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### R04 cross-organization gossip cache retirement

On December 2, 2026, `TestPQ40B2ManagedTwoOrganizationTransaction`
passed twice under Ubuntu 24.04.5 on WSL2 (Linux 6.6.87.2,
amd64, Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the race
detector on the test harness). The full `gossip/comm` suite also passed with the race detector.

SecondOrg contributed the original CA exclusively. Before the signed
update, both managed peer listeners accepted a Gossip Ping with a
certificate issued by that CA. After both peers served config sequence 3,
the same certificate produced a TLS unknown-authority error and both
listeners accepted a client under the replacement CA.

Debug events at the gossip cache identified the old and replacement
connections by TCP endpoints and the other peer's verified TLS leaf.
Both old entries closed, both stores applied the gossip transport fence,
and both peers cached fresh connections authenticated with TLS 1.3,
X25519MLKEM768, verified ML-DSA-65 and no resumption. Discovery reported
the other organization's protected gossip state at height 7 or later.
The mixed-channel and Gateway rotation assertions also passed. In the
second run, the opposite peer initiated the replacement TCP connection.

The first fixture revision required a cache entry to still be present
when the gossip store fence ran. The listener fence closed the shared
TCP connection first and the gossip caches evicted it. The final fixture
checks closure of the exact old entries and execution of the store fence
on both peers separately.

Peer SHA-256 `150fd06e2978a7a8334df1b4669c1ae3d8351ca4d84c9367efd53402aef9925d`.
Orderer SHA-256 `59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### R05/R06 concurrent baseline and protected transport publication

On December 2, 2026, `TestPQ40B2ManagedConcurrentMixedTransportUpdates`
passed twice on Ubuntu 24.04.5 under WSL2 (Linux 6.6.87.2,
amd64, Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the race
detector on the test harness). The focused peer and activation
regressions passed. Five overlap and serialization tests each passed ten
race-detector runs, and the managed R04/R07 regression also passed.

Two separate orderer Broadcast RPCs submitted the signed trust updates
concurrently. Each update removed a CA owned by its channel and added
its replacement. Both exact config blocks were read back from orderers
before the paused peers resumed their native delivery and commit paths.
Each peer's worker log showed that one publication finished before the
other started. The second run recorded overlapping reservations on both
peers. Both peers served the exact baseline sequence 1 and
protected sequence 3 configurations and rejected the two removed CAs
while accepting both replacements.

Each peer had an active baseline Deliver stream and protected Deliver
stream on the same pre-update TCP connection, with client redial disabled.
Both streams ended during the updates. Both gossip caches closed their
pre-update links and cached fresh authenticated connections using TLS 1.3,
X25519MLKEM768, verified ML-DSA-65 and no resumption. Bilateral protected
gossip advanced to height 4.

The first fixture attempt with a baseline trust update failed native Fabric
validation because SampleOrg's Application and Orderer MSP entries had
different TLS roots. Those entries now move together. The next run passed
retirement, trust, and publication-order checks but failed an extra
requirement for overlapping worker reservations. The managed fixture
now proves that both signed updates were durably pending at peer resume.
The controlled mixed-handoff test separately forces overlapping worker
handoffs and checks that the second publication stays queued.

Peer SHA-256 `ff55d12f964608fa9c345dc61d6eca0c3cf3d0e0d0b8efabc9a9f4fbcd8dd076`.
Orderer SHA-256 `59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### R07 in-flight protected gossip reply during revocation

On December 2, 2026, `TestPQ40B2ManagedTwoOrganizationTransaction`
passed twice on Ubuntu 24.04.5 under WSL2 (Linux 6.6.87.2, amd64,
Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the race detector
on the test harness). The full `gossip/comm` and `gossip/state` race
suites also passed.

A signed SecondOrg gossip identity opened a strict connection to SampleOrg
using a leaf issued by the CA being removed. Signed gossip authentication
bound that identity to the TLS leaf. With the client withholding reads,
the HTTP/2 receive window and the server write quota held a protected
state response in the writer. The receiver logged that response's nonce
before the signed trust update and logged cancellation for the same nonce
when its admission generation was revoked. The old stream ended with
`Unavailable` without delivering the held response.

The recovered connection used a leaf issued by the replacement CA. It
negotiated TLS 1.3 and X25519MLKEM768, verified the expected server leaf,
and did not resume a session. It returned config block 6 in response
to a fresh request. The block header and data matched the signed rotation
block delivered by the orderers. Both native peers resumed protected
gossip, and the cache, mixed-channel, and Gateway checks passed.

The first harness build used an assertion absent from the vendored
library. The next attempt proved reply cancellation and resumed native
gossip, then received a TCP reset before reading the revoked-CA TLS alert.
The final fixture polls for a certificate rejection while failing
immediately if it observes acceptance of the revoked CA.

Peer SHA-256 `64b2ddbd1fbf8751fdfaf3f27c60df672b79bec234ac6da907ec24aedb57fb7e`.
Orderer SHA-256 `59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### R09 live trust publication failure and authenticated recovery

On December 2, 2026, `TestPQ40B2ManagedTrustPublicationFailure`
passed twice on Ubuntu 24.04.5 under WSL2 (Linux 6.6.87.2,
amd64, Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the race
detector on the test harness). The focused peer, activation, gossip
service, and gossip state failure and recovery race suites also passed.
The R05/R06 managed mixed-channel regression also passed. The initial
R09 attempt observed the injected failure in the peer log. The fixture
needed to match the publisher’s error wrapper to proceed to recovery.

A test-only Go build overlay stopped SampleOrg immediately before
installing the authenticated replacement TLS roots for config sequence 3.
The signed update was already durable, and the real listener and gossip
retirement path had run. SampleOrg logged the publication failure and
closed the pre-update Deliver stream. The original process stayed alive,
but fresh protected requests failed before and after the fault marker was
removed. Its durable checkpoint authenticated and bound the channel to
sequence 3. SecondOrg independently served that exact config, rejected the
removed CA, and accepted its replacement.

A managed restart attempted without the signed enrollment history was
refused by the launcher. Restart with the original signed enrollment,
ledger and checkpoint reconciled the committed config and reopened
protected admission. The recovered peer rejected the old CA, accepted
the replacement, and returned the signed rotation block on a fresh
authenticated gossip stream. Both organizations resumed protected gossip.
The fault exists only in the fixture binary built through the overlay.

### R13 capability admission on baseline listeners

On December 2, 2026, `TestPQ40B2BaselineListenerRejectsCapabilityChannels`
passed four times on Ubuntu 24.04.5 under WSL2 (Linux 6.6.87.2,
amd64, Go 1.27.4, vendored dependencies, `GOFIPS140=off`, and the
race detector on the test harness).

The unmanaged peer served the baseline control over plaintext. Its live
CSCC JoinChain request for fresh genesis declaring `PactwayPQTransportV1`
returned the authenticated-managed-protection error before creating a
ledger. A channel listing and chain query exposed only the baseline
control. The fixture then seeded the capability ledger while the peer was
stopped. The peer logged the same cause during native startup, omitted
that ledger from serving, and continued serving the baseline channel.

The unmanaged orderer delivered the baseline genesis over TLS 1.2.
Its participation API rejected the capability genesis with HTTP 400
and the managed-protection diagnostic. Native Deliver returned
`NOT_FOUND` for the capability channel, and the baseline control stayed
available. The rejected join left no ledger. With the capability ledger
seeded, startup terminated at registrar initialization before the
orderer logged that it had begun serving requests.

Both capability-bearing managed peer and orderer restart tests also
passed. Their signed-enrollment startup probes configure disabled TLS or
disabled client authentication and require rejection before serving.
The focused capability and activation race suites in
`common/channelconfig`, `core/peer`, `orderer/common/multichannel`, and
`internal/pkg/pqtransport/activation/testfixture` also passed.

Peer SHA-256 `ff55d12f964608fa9c345dc61d6eca0c3cf3d0e0d0b8efabc9a9f4fbcd8dd076`.
Orderer SHA-256 `59701441f89a18f37b4d09ed880f569fcbd5216cd3bfa9f003456b0bb6599036`.

### Raft leader certificate rotation follow-up

The [initial Ubuntu run 46786604064](https://github.com/vignatov/fabric-pq-private/actions/runs/46786604064)
on `b6a82db3565a84d579f63abaa3f9a65e14d9eb3a` failed to deliver the
combined root and leader certificate rotation block. Native Raft transferred
leadership, but the old leader's automatic forwarding attempt was rejected
because its admission generation was closed or stale. This attempt shows
that stale forwarding was fenced. It does not establish that the original
Broadcast acknowledgment resulted in a committed rotation.

The [expanded first attempt](https://github.com/vignatov/fabric-pq-private/actions/runs/46786940664)
on `70064b7c08409c85f5aad06978b2dc534c84f85e` reproduced the forwarding
failure. Seven other managed fixtures passed. The four restart fixtures
rejected disabling general TLS or client authentication. The three-node
fixtures showed a batch-size-only config update preserved an established
strict client connection with redial disabled.

[Ubuntu run 46787355679](https://github.com/vignatov/fabric-pq-private/actions/runs/46787355679)
on `24e7dc3e922bf192e3a7cf58628b0f10ff491566` explicitly resubmitted the
Fabric-signed update for fresh admission by the new leader after seeing
the stale rejection. The surviving quorum committed the rotation block
and rejected the previous member leaf at the authenticated Raft RPC
membership check. The fixture failed waiting for the retired process to
apply the block. It was still presenting the superseded leaf.

[Ubuntu run 46788221435](https://github.com/vignatov/fabric-pq-private/actions/runs/46788221435)
on `19381ffbf48d82079e7136f74fc1d30745355539` restarted the retired member
with its replacement certificate and unchanged ledger and WAL. Its
follower puller tried the test template's default port 7050, so the
fixture did not demonstrate native catch-up. Separately, the shared-root
fixture's per-receiver before/after comparison required identical RPC
directions even after leadership moved. The fixture now requires every
receiver to observe fresh connections, rejects a previously observed
connection after publication, and separately compares at least one
retained sender/receiver leaf across rotation.

[Ubuntu run 46788992192](https://github.com/vignatov/fabric-pq-private/actions/runs/46788992192)
on `0b3dcc4d5a3751d1bab2c45034b94909ff57bfc1` passed all eight selected
process fixtures with the race detector on Ubuntu 24.04 amd64, Go 1.27.4,
vendored dependencies, and `GOFIPS140=off`. No formatter changes were
reported. The earlier [endpoint-only correction](https://github.com/vignatov/fabric-pq-private/actions/runs/46788834323)
also passed.

Raft transferred leadership from member 1 to member 3, refused automatic
forwarding with the stale generation, and committed the combined update
after fresh client submission. Both surviving nodes delivered the same
rotation block under the new CA. The old client stream ended and the old
member leaf received a cause-specific Raft RPC authorization rejection.
The former leader restarted with its replacement certificate and existing
ledger and WAL. Its follower caught up over native Deliver and returned to
Raft participation. The receiving cluster listener logged an accepted
TLS 1.3/X25519MLKEM768 RPC with the verified replacement ML-DSA-65 leaf
and no resumption. All three orderers delivered block 4 with the exact
rotation block 3 header hash as its predecessor.

The managed process case follows native Raft's transfer-before-commit sequence.
It required fresh submission after the previous generation was cancelled.

Peer SHA-256 `30ecfc34e2a0c9c7c1d62ec97702ea3c85da0fff4c2966267dec73ebba477c27`.
Orderer SHA-256 `b115b95331a9d5a41aa27a54ac6b2b65c73093e71f531697337558b43c6c681`.

### R14 election with the transport fence held

On December 2, 2026, `TestPQ40B2RaftElectionWhileTransportFenced` passed all
ten repetitions with the race detector under Ubuntu 24.04.5 on WSL2
(Linux 6.6.87.2, amd64, Go 1.27.4, vendored dependencies and
`GOFIPS140=off`). The full `orderer/consensus/etcdraft` and
`internal/pkg/pqtransport/activation` suites also passed with `-race -count=1`.
All ten focused runs elected member 2 in term 3 after member 1 led term 2.

The fixture uses three native Fabric Raft chains with WALs, authenticated
genesis and node-specific local policies. It cancels an in-flight forward
from a follower to the original leader by holding the transport admission
fence on every replica. Native Raft leadership transfer elects another
member in a higher term while all three gates remain closed. Every replica
rejects fresh admission during the fence. The old admission generation
remains rejected after recovery and sends no second request to the
transport. A fresh submission forwards to the elected leader and becomes
the sole transaction in the next block on every replica, with the expected
predecessor hash.

The fixture connects the Raft chains through a test RPC adapter and uses
an in-memory Fabric block ledger. The managed process run above supplies
the live TLS rotation and Raft RPC evidence. The fixture makes no changes
to production admission or consensus code.


### N22 native transport attribution

The December 2, 2026 run used Ubuntu 24.04.5 on WSL2, Linux 6.6.87.2
amd64, Go 1.27.4, vendored dependencies and GOFIPS140=off. The Go test
processes used the race detector. The managed peer, orderer and discover
executables were regular Linux builds.

- TestPQ40B2ManagedTopologyTrustRotation passed. SampleOrg and SecondOrg
  both accepted block 8 directly from a native orderer Deliver stream, then
  accepted block 10 after the authenticated rotation at block 9. The test
  matched the orderer address and verified ML-DSA-65 leaf digest for all four
  observations and confirmed that each peer changed TCP connections.
- TestPQ40B2ManagedLeaderCertificateRotation passed. The former leader
  pulled and verified block 3 from a surviving orderer's general Deliver
  listener. The received stream matched the surviving orderer's leaf.
  The restarted process then used its replacement member leaf in accepted
  Raft traffic on the separate cluster listener.
- Both capability and both legacy managed restart tests passed. The
  fixtures attributed signed Discovery, full and filtered block delivery,
  and DeliverWithPrivateData to the expected peer leaf before and after
  restart. The private-data method returned the genesis block. The orderer
  fixture attributed accepted Broadcast and Deliver RPCs to the expected
  orderer leaf. Managed operations returned HTTP 200 from /version with
  verified TLS and rejected classical-only key exchange and absent client
  certificates. Participation requests on the separate admin listener also
  matched the configured orderer leaf.
- The standalone peer CLI joined the channel, fetched and matched block 2,
  and broadcast a signed update that committed the expected configuration
  in block 3. The peer and orderer CLI handshakes both verified the
  configured listener leaf. The original discover binary negotiated
  strict TLS but was rejected by Discovery because it hashed the PEM
  credential file. The fixed binary hashes the DER leaf that the server
  observes in the TLS connection. Its signed config request returned
  channel configuration before and after peer restart.
- TestPQ40B2NativeChaincodeRegistrationTransport passed. An actual Go
  shim process used its generated, chaincode-specific certificate to send
  Register through the native TLS listener and production registration
  authenticator. The receiving stream matched the certificate given to
  that shim. The fixture ends at registration and does not start a Docker
  chaincode or run a chaincode transaction.
- The comm, block provider, orderer cluster, follower, etcdraft, CLI comm
  and three Discovery package regression suites passed on Linux with
  the race detector.

The asserted application connections negotiated TLS 1.3 and
X25519MLKEM768, used verified ML-DSA-65 leaves and did not resume.
The standalone tools in this initial attribution run depended on the
managed listener for the strict floor. The follow-up below verifies
independent enforcement at their client factories and records the scope
still open in N22.
CCAAS and full orderer-admin certification remain deferred. See the
[factory and endpoint inventory](transport-coverage.md#pq40b2-current-audit).

Linux binary SHA-256 digests

- peer
  `190b3726c08d84581a0b894f89160650e368ad7aa39e89c9905189388f25dad1`
- orderer
  `ea23c2ce47cce2b3e2b9f7d9ee1551ae8f1e80c0f09569b54cef9aaae359621f`
- discover
  `c363936824160d080b6ce94fe08f0f0ac5b7d271b46d6edf4fc5a06aaef59e1c`


### N22 independent native client enforcement

The December 2, 2026 follow-up ran under Ubuntu 24.04.5 on WSL2
(Linux 6.6.87.2 amd64, Go 1.27.4, vendored dependencies, GOFIPS140=off).
The Go test processes used the race detector.

- TestPQ40B2StandaloneClientTransport ran the actual peer CLI against
  peer and orderer services, the discover CLI, and the vendored Go shim
  process against configurable gRPC listeners. All 56 client and endpoint
  cases passed. Each client reached its
  application RPC over fresh TLS 1.3 and X25519MLKEM768 with verified
  ML-DSA-65 credentials. Each independently refused TLS 1.2-only and
  X25519-only servers, a trusted classical server leaf, a classical client
  leaf, an untrusted root, the wrong hostname, missing roots, plaintext
  configuration, and unknown or explicitly empty profile settings. Every
  rejection left the application RPC count unchanged. With the profile
  unset, the same clients completed TLS 1.2, classical TLS 1.3 and
  plaintext control calls.
- TestPQ40B2NativeChaincodeRegistrationTransport used an authenticated
  managed policy, the actual runtime launcher to issue chaincode
  credentials, the Docker launch environment factory, and the real peer
  listener and registration authenticator. The Go shim process registered
  with the exact issued certificate. TestPQ40B2BuilderStrictTLSProfile
  confirmed the managed selection overrode a propagated host value and
  reached both the external builder's environment and launch JSON.
- Both capability and both legacy managed restart tests passed with the
  protected CLI settings. The managed topology and leader certificate
  rotation tests also passed. Shared TLS, policy, CLI, Discovery and
  chaincode suites passed. The standalone TLS component test confirmed
  that session caching is removed and resumed connections are refused.
- The external builder suite passed from a native Linux staging directory
  with LF shell fixtures. The initial Windows-mounted fixtures retained
  CRLF shebangs and could not execute. The Docker controller unit suite
  passed. TestIntegrationPath requires a Docker daemon and was excluded
  from the successful rerun because this Linux environment has no Docker
  socket.

The independent client enforcement portion of N22 is covered for the
executables and supported Go shim tested here. The trusted launch setting
selects the standalone profile. The authenticated managed policy directly
supplies it for peer-launched Go shim clients. See
[trusted standalone client configuration](transport-policy-enforcement.md#standalone-native-clients).
This run stopped at Go shim registration. The Docker invocation follow-up
below records deployed Go chaincode execution. Distinct SmartBFT runtime
attribution remains open.

Linux binary SHA-256 digests

- peer
  `f3b65b0a3958755a7d32cf9620319a8d8756289b86e16a579c7497edcc8fdcd8`
- discover
  `777b0aa3499fa8a644233882a761633be550cce558a3f3672153f26dd7e9c91c`
- orderer
  `0f0d5a23d927bd90dbf7a8ec6741edb5c5899394bc6eb1f8dbce5f0d0b0e5757`


### N22 deployed Go chaincode invocation with Docker

On December 2, 2026, `TestPQ40B2ManagedDockerChaincode` passed in 241.71s on Ubuntu 24.04.5
under WSL2, Linux 6.6.87.2 amd64, with Go 1.27.4 and Docker Engine
29.9.3. The Go test harness used the race detector. The test used an
isolated Linux Docker daemon on a private Unix socket and Docker host
networking with loopback addresses between the chaincode containers and the two managed peers.

Fabric packaged the existing Go KV executor with this checkout's patched
vendored shim, built it in the Go 1.27.4 Docker builder and installed the
same package on SampleOrg and SecondOrg. Both organizations approved the
local package and committed its definition. Both deployed containers
endorsed the write in transaction `dc827eee6dcc1babb46ec75676f5ff0f12aa4a7cdb396b6d5c9a645995b51e3a`, which committed VALID on
both peers in block 6. A separate query to each peer returned
the committed value `n22-proof=strict-shim-committed`.

For the write and the query, each peer matched the transaction ID and
package ID to the shim stream that returned COMPLETED on its dedicated
chaincode listener. Docker inspect confirmed that both running containers
received `FABRIC_PQ_TLS_PROFILE=pactway-pq-tls-v1` from managed launch. Each peer matched the
stream's verified ML-DSA-65 leaf digest to the public certificate copied
from that exact running container. The write and query used the same
connection per peer, with TLS 1.3, X25519MLKEM768 and no resumption.

| Managed peer | Verified shim client leaf SHA-256 |
| --- | --- |
| SampleOrg | `2a3082f3b5c29674e435b0a0cb844b4c7b582b8734bc90151c2026a8a812074e` |
| SecondOrg | `f584bdd86e1e3b649878bff71c554db45d2906d4bc9b41bf73c4fa45d3b13c6a` |

The first run built and installed both packages and reached the shim,
but the Go KV executor rejected the fixture's capitalized JSON field
names. The successful rerun marshaled the executor's typed input. The
managed topology rotation test, the full chaincode and Docker controller
package tests, including the Docker integration path, and go vet for
the affected packages also passed on Linux.

Package ID `n22-docker-kv:a42481d025467430170485d2dc2b6eed68679f522963f53127ce24fcd14d21db`. Peer SHA-256 `0c35d784d2e6759b643798806feae6a9bf432ef13bd1a75776454cbe902fc3a3`. Orderer SHA-256 `0f0d5a23d927bd90dbf7a8ec6741edb5c5899394bc6eb1f8dbce5f0d0b0e5757`.
The [Ubuntu workflow](../../.github/workflows/verify-build.yml) records the
builder and runtime base image digests and includes the deployment test.

The native SmartBFT follow-up is recorded below. CCAAS and full orderer
administration certification remain deferred.


### N22 native SmartBFT consensus transport

On December 2, 2026, `TestPQ40B2ManagedSmartBFTConsensusTransport`
passed twice on Ubuntu 24.04.5 under WSL2, Linux 6.6.87.2 amd64, with
Go 1.27.4, vendored dependencies and `GOFIPS140=off`. The test harness
used the race detector.

Four independently managed orderers hosted a baseline SmartBFT channel
and a protected Raft channel. The managed policy applied strict TLS to
all connections on the shared or separate cluster listener. Each layout
rejected a trusted client offering classical-only key exchange on all
four cluster addresses. All four replicas then served the same SmartBFT
configuration block, and each copy passed the configured BFT quorum
signature verification policy.

After the signed update was submitted, each replica dispatched native
consensus messages from at least two distinct members. Every replica was
also observed as a sender. The receiver logged the authenticated sender
ID and both socket addresses after native `ClusterNodeService/Step`
membership and TLS session binding checks and successful
`OnConsensus` dispatch. Each counted link presented the expected
sender leaf with a verified ML-DSA-65 identity, TLS 1.3, X25519MLKEM768 and
no resumption.

| Layout and run | Verified directed links | Common block 1 header hash |
| --- | ---: | --- |
| Shared, first | 11 | `0e5027a63cca83eb3d598392794cbf6dce5c1484f81bb6264a3638bbbb3cf9ba` |
| Separate, first | 12 | `78c98b049ec414ca650c20cc794bbf33e690f8bd4dba75094c912c97e3cd0388` |
| Shared, second | 11 | `0402e36f567efc609c0ca071742caae065acd85a1324e274b469e457b01ed772` |
| Separate, second | 11 | `82addba5c3b6b2ae7b7105e5c1ebadeba5e23cc4b33932c4268e534b937f2164` |

The initial capability-bearing SmartBFT fixture was quarantined with
`protected orderer activation requires etcdraft`. The supported
mixed-channel fixture retains that guard and exercises SmartBFT transport
under the managed node's existing strict TLS policy. PQ4.0B.2 activation
and recovery of a protected channel remain Raft-only. This run covers
native SmartBFT consensus. The follow-up below covers the peer-side
block and header delivery paths.

The cluster, SmartBFT and orderer server package suites passed with the
race detector. Native orderer SHA-256
`13fa59e0c0aa4febddcc73a6d43b169000a93b4ef46956dec36a9203662bb456`.
The [Linux CI workflow](../../.github/workflows/verify-build.yml) includes
the native test.


### N22 peer-side SmartBFT block and header delivery

On December 2, 2026, `TestPQ40B2ManagedSmartBFTPeerDeliveryTransport`
passed twice in both cluster listener layouts under Ubuntu 24.04.5 on WSL2, Linux 6.6.87.2 amd64, with Go 1.27.4
and vendored dependencies. The Go test harness used the race detector
with `GOFIPS140=off`.

The fixture runs one managed peer and four managed orderers. The peer
joins the protected Raft channel and the baseline SmartBFT channel, then
uses the native cluster delivery policy. It follows the SmartBFT config
block and endorses a normal lifecycle approval. The orderers commit the
approval in block 2, which passes the configured SmartBFT quorum signature policy. The peer's
filtered Deliver API reports that transaction VALID at the same height.

The peer accepted the full block from one orderer and verified
header-only attestations for block 2 from the other three. The
[block receiver](../../common/deliverclient/blocksprovider/block_receiver.go)
records transport after verifying and handling the payload. The
[header receiver](../../common/deliverclient/blocksprovider/bft_header_receiver.go)
records it after verifying the attestation, with no block data on those
responses. Each record matched the expected orderer's general Deliver
address and verified ML-DSA-65 certificate digest. All four native
streams per run used TLS 1.3 and X25519MLKEM768 without resumption. The
same general listener serves peer delivery when the cluster consensus
listener is separate.

| Cluster listener and run | Full-block streams | Header-only streams | Block 2 header hash |
| --- | ---: | ---: | --- |
| Shared, first | 1 | 3 | `503d33dfd4f937fed6905093f7d4ab6efcba404dfd3fe754a1c1e0b9019a3e20` |
| Separate, first | 1 | 3 | `60674509143ef481514897245c7e6465ffb2f3edc4a1669b0e8383a704cd06dc` |
| Shared, second | 1 | 3 | `f7f1a80b56e82dbe8f7ba0125ce46857338a91f9ff4517969456ec0f51cf909c` |
| Separate, second | 1 | 3 | `0e44981861f8009d1cd00868338db69638dd22c45a73030423f944932d6f7ef7` |

The SmartBFT consensus process tests, relevant comm, block provider,
delivery service and cluster package suites also passed with the race
detector. The Raft leader certificate rotation and managed topology trust
rotation tests passed as well. The
[Linux CI workflow](../../.github/workflows/verify-build.yml) includes
the native peer delivery case.

Peer SHA-256 `952bd0c504a71fefef5bb1f040576534d750cbe511a3b7f79d65d67565f9ef44`.
Orderer SHA-256 `8aea189efc8c5ba3e9c0be177ed0b6dbeb14368d2a7162b61293322d86632d95`.

The SmartBFT channel in this fixture uses the managed node's strict
transport policy. Protected-channel activation and recovery remain Raft-only.


## Current checkout Linux reconciliation

On December 2, 2026, the local Linux pass used Ubuntu 24.04.5 on
WSL2, Linux 6.6.87.2 amd64, Go 1.27.4, vendored dependencies and
`GOFIPS140=off`. Go test used the race detector. The worktree was based
on `9b747f15c2cc73ddb80c9b8fbab51e705fd37c84` with uncommitted PQ4.0B.2 changes.
The results are local working-tree evidence. An immutable reviewed commit
and its hosted CI run remain pending.

| Linux selection | Result |
| --- | --- |
| Focused PQ4.0B.2 package set | 23 packages passed initially. The orderer server package passed on retry after the early-admission rejection assertion was corrected. |
| Managed restart and listeners | Capability and legacy managed peer/orderer restart and baseline capability refusal passed. Shared and separate native Raft listeners passed. The final peer rerun verified TLS 1.2, X25519-only, missing client leaf and trusted classical client leaf refusal, before and after restart. |
| Managed Raft topology and races | Two-organization transactions, gossip dial revocation, concurrent mixed trust updates, injected publication failure and recovery, and topology trust rotation passed. The Raft fence/election test passed three repetitions. |
| Managed certificate rotation | Two runs passed after the fixture forced the former leader to fetch the missing rotation block during authenticated restart. Each matched the recovered member and native TLS traffic. |
| SmartBFT and native Go shim | Both SmartBFT listener layouts passed for consensus and peer delivery. The Linux Docker fixture passed with strict authenticated shim traffic for the committed chaincode write and the subsequent query. |
| Standalone clients | The peer CLI against both endpoint types, discover and the actual Go shim passed the native transport matrix. The two new invalid-certificate cases matched the X.509 expiry or usage diagnostic and left the application RPC count unchanged. |
| Static checks | `go vet` passed for the changed acceptance packages. |

New P/N checks attributed bilateral Discovery after live trust changes,
refused partial separate cluster configuration and time-shifted TLS
verification, and attempted two TLS connections with an enabled session
cache at each examined native listener. The peer before and after
restart and the general and separate Raft listeners issued no tickets.
The running orderer rejected capability removal with BAD_REQUEST and
committed the next valid update at its expected height.

The first batched process launch reached its binary-build wait limit
before the discovery binary was available. It ran no tests. During
parallel validation, the topology fixture timed out waiting for a peer
commit and passed on a focused retry. The earlier certificate fixture
could let the former leader receive the rotation block before restart.
The revised fixture stops that leader after the stale forward is
rejected and before the surviving quorum commits. The strict peer
negative case initially failed at TLS close notification after a valid
server rejection. The rerun checks the rejection itself. The initial
SmartBFT process run timed out waiting for all replicas to deliver the
first block. The fixture now waits for observed native consensus
traffic from the initial leader before submitting its update.

The orderer server package initially failed
`TestDeliverConcurrencyBetweenSeeksBound` when the server rejected the
stream before the client could send. The test now accepts send EOF only
when Recv still returns SERVICE_UNAVAILABLE followed by EOF. The complete
package passed again. No timeout or early EOF alone counts as enforcement
evidence.

| Native Linux binary | SHA-256 |
| --- | --- |
| peer | `952bd0c504a71fefef5bb1f040576534d750cbe511a3b7f79d65d67565f9ef44` |
| orderer | `8aea189efc8c5ba3e9c0be177ed0b6dbeb14368d2a7162b61293322d86632d95` |
| discover | `9f2bce7631e7dee5b8431f9b9f1e560186bc4c9ed2ddf3b47ff6c0bbc5394b66` |

### P14 pre-implementation TLS leaf diagnostic

The December 2, 2026 Linux run used the same Ubuntu 24.04.5 WSL2
environment, Go 1.27.4, race detector and native binary hashes recorded
above. The logs are under the Linux test directory
'`'/home/r14/pq40b2-review'`'.

| Linux race-enabled test | Result |
| --- | --- |
| '`'TestPQ40B2ManagedTopologyTrustRotation'`' | Passed the diagnostic and root-rotation assertions in 68.70s ('`'p14-topology.log'`'). Both peers continued serving their startup server leaf on fresh strict handshakes after valid ML-DSA-65 server and client replacement files were staged, before and after the signed root update at block 9. Both original PIDs remained live. SecondOrg authenticated a fresh native gossip connection from SampleOrg using SampleOrg's startup client leaf. |
| '`'TestPQ40B1ManagedPeerRestart'`' | Passed in 10.63s ('`'p14-peer-restart.log'`'). Staging new server and client key pairs while the peer was stopped and recovering through the managed launcher loaded the replacement server leaf. Signed Discovery and Deliver verified the new server leaf and the native CLI query succeeded with the replacement client files. The test performs no native peer-outbound identity attribution on restart. |
| '`'TestPQ40EManagedPeerRestart'`' | Passed the legacy managed restart control in 9.98s ('`'p14-peer-restart.log'`'). |

The signed **root update** retired held peer Deliver streams and
the previously authenticated gossip and Gateway sockets. Both peers
resumed cross-organization gossip, Gateway remote endorsement and
submission, and native peer-to-orderer block delivery on fresh
connections. The replacements on disk and the peer certificate digests
observed by TLS were recorded independently. Since the live peers kept
using their startup identities, this pool recovery establishes the root
update path on that build.

The shared listener, gossip TLS message binding and client credentials,
Gateway outbound factory, and orderer delivery dialers take local
credentials at startup. The existing protected configuration publisher
can replace channel roots under the transport fence and has no managed
local leaf reload operation. The common server certificate setter alone
would update future server handshakes without retiring all affected
pools or replacing their copies of the client identity.

A live implementation needs a trusted provisioning operation that
validates both replacement key pairs and prepares their consumers before
using the existing admission fence to retire, publish and reopen the
affected listener, gossip, Gateway and delivery transports together.
The supported deployment alternative is to stage credentials with the
trusted provisioner and restart under the managed launcher. That
alternative requires changing the live-rotation acceptance requirement
if it is to close P14.


### P14 managed live leaf rotation

The December 2, 2026 local Linux run used Ubuntu 24.04.5 on WSL2,
Linux 6.6.87.2 amd64, Go 1.27.4, vendored dependencies,
`GOFIPS140=off` and the race detector. SampleOrg and SecondOrg
ran with three managed Raft orderers. The fixture first completed a
signed root change, then exercised live leaf replacement independently
with those roots held fixed.

| Linux test | Result |
| --- | --- |
| `TestPQ40B2ManagedPeerTLSRotation` | Passed in 83.69s. A staged classical client leaf was rejected without retiring the cached Gateway connections. For the valid candidate, SIGHUP retired held Deliver streams on the mixed baseline and protected channels, cached cross-organization gossip, Gateway endorsement and submit sockets, and the exact native orderer Deliver TCP connections. Both original PIDs remained live. |
| `TestPQ40B1ManagedPeerRestart` and `TestPQ40EManagedPeerRestart` | Passed in 10.73s and 8.70s. |
| Affected packages | `internal/pkg/comm`, `internal/pkg/gateway`, `common/deliverclient/blocksprovider`, `core/deliverservice`, `core/peer`, and `internal/peer/node` passed with the race detector. Gateway and blocksprovider also passed after the final retirement and seek-validation changes. |
| Native regressions | SmartBFT peer block and header delivery passed in 21.41s. Concurrent mixed-channel transport publication and retirement passed in 42.84s. |

Fresh listener and Discovery connections matched the replacement server
leaves. Fresh gossip cache entries matched replacement leaves. For both
organizations, the receiving peer and orderers independently verified the
new client leaf on the exact sockets used for Gateway endorsement,
Gateway submission and native Deliver. The TLS evidence matched
TLS 1.3, X25519MLKEM768 and a fresh session. Both peers read their mixed
baseline configuration and validated each protected transaction in blocks
16 through 21 after the leaf reload.

The first topology launch used binary basenames outside the launcher
contract and stopped before orderer activation. The successful retry used
the required `peer` and `orderer` names. Logs are in
`/home/r14/pq40b2-review` as `p14-native-topology.log`,
`p14-live-packages.log`, `p14-native-packages.log`, and
`p14-native-regressions.log`.

| Native Linux binary | SHA-256 |
| --- | --- |
| peer | `66954834713b747bbf2afe95c38fb7134eda6cae7422283bfd08d0e358d2f258` |
| orderer | `3cf10b9fec956bc595bd5d2f52d6b1820ef8cd7b232eec45de605d9778c74809` |

The managed provisioner stages credentials at configured paths and the
trusted Unix service manager requests publication. See
[Managed peer TLS leaf rotation](transport-policy-enforcement.md#managed-peer-tls-leaf-rotation)
for the authority and trust material used by the reload.

### N10 native restart with conflicting policy

The December 2, 2026 run used Ubuntu 24.04.5 on WSL2, Linux
6.6.87.2 amd64, Go 1.27.4, vendored dependencies, `GOFIPS140=off`
and the race detector. The native peer and orderer hashes are the same
as the P14 run recorded above. N10 extended the existing managed restart
fixtures with no runtime code changes.

Each fixture first served its capability-bearing ledger under matching
authenticated state. The restart used a fresh signed enrollment manifest
and history for the same node and the same native ledger, plus an
independently authenticated checkpoint with the same channel and ledger
sequence. The checkpoint binds the digest of a configuration with
`PactwayPQTransportV1` removed. The native ledger and its genesis
anchor were preserved. The alternate state was isolated from earlier
quarantine and transition records. Both binaries persisted and logged
the exact cause `committed configuration conflicts with protected checkpoint`.

| Linux race-enabled test | Result |
| --- | --- |
| `TestPQ40B1ManagedPeerRestart` | Passed. At sequence 0, the protected channel was absent from the native channel list. CSCC and QSCC returned 503 with empty payloads, and peer Deliver returned NOT_FOUND over a verified strict TLS session. |
| `TestPQ40B1ManagedOrdererRestart` | Passed. At sequence 3, the protected channel reported failed. Deliver returned NOT_FOUND without a block and Broadcast returned BAD_REQUEST with `channel does not exist`, both over verified strict TLS. The unchanged baseline channel continued Deliver. |
| Legacy managed restart controls | The peer and orderer PQ4.0E restart fixtures passed. |
| Policy components | The `pqtransport`, `activation`, and `enrollment` packages passed. |

The first native run confirmed the quarantine and uncovered a test
assertion that expected NOT_FOUND for Broadcast. Native Broadcast maps
a failed channel lookup to BAD_REQUEST with the specific channel-absence
reason. The corrected assertion verifies that exact response. Logs are
under `/home/r14/pq40b2-review` in `n10-native-final.log` and
`n10-policy-packages.log`.

### Exact review commit and Linux CI

The signed-off review commit is
`2b418abfba06c376e34131bf9c77ba1fe46edaf1` on
`codex/pq40b2-strict-transport`. Local runs started from clean, detached
copies of that SHA on Ubuntu 24.04.5 WSL2 with Go 1.27.4. Git's tracked
tree stayed unchanged by module and vendor regeneration. This evidence
record was written after the commit.

The local Linux runs below preceded the authorized push. GitHub Actions
started both required workflows on the exact branch SHA after publication.
[Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/46995873186)
and [PQ3 Isolated Network](https://github.com/vignatov/fabric-pq/actions/runs/46995873060)
are the hosted evidence for this commit.

| Linux check | Result |
| --- | --- |
| Basic Checks | Module and vendor regeneration passed. Lint reported 41 findings and exceeded its timeout. Command reference, metrics, filename and Swagger targets passed separately. |
| PQ4 feasibility, B component, B.1 capability, C activation, E.1 provenance and E.2 snapshot | Passed locally. The separate unsupported-binary compatibility check passed both native cases. |
| E.3 controlled provisioning | Passed on retry. The first run reached evidence writing and hit Git's root ownership check. The scoped retry recorded the exact SHA and a clean tree. |
| PQ4.0D and B.2 broad runs | Failed on Raft assertion timeouts. The follower and snapshot timeouts also reproduced on the parent commit. Native Raft restart and membership promotion passed in the D job. |
| B.2 managed processes | The broader selection failed R09, topology rotation and P14. R09 and topology rotation passed focused retries. The P14 retry passed in a separate Linux network namespace with a non-loopback test interface. Standalone strict clients, managed shim registration, native SmartBFT and the deployed Docker Go shim passed. |
| PQ4.0E bootstrap | Its shared launcher suite hit R09 and P14 failures. The separately scoped native B.1 restart job passed, including N10. |
| Full unit tests | Passed on the exact Linux commit. |
| Both isolated PQ3 profiles | Temporary and permanent acceptance passed, and both protected evidence packages verified. The job-summary command passed when given a local summary path. |
| Full integration matrix | The Raft group completed with 35 passes and one failure at 42 TPS against a threshold above 500. The private-data group passed 14 of 14 specs. The purge/end-to-end group failed, including 60-second chaincode-install timeouts. The ledger group completed with six passes and three failures. Lifecycle, SmartBFT, discovery/gossip/devmode/pluggable, and Gateway/Idemix/PKCS#11/configtx/configtxlator passed locally. SBE/NWO/MSP also failed locally. The local matrix completed. |

Linux logs are under `/home/r14/pq40b2-review` with prefix
`local-ci-2b418abfb-`. The parent-control logs start with
`local-ci-parent-`.

### Hosted Linux results for the exact review commit

GitHub Actions verified the published SHA
`2b418abfba06c376e34131bf9c77ba1fe46edaf1` in both push workflows.
Verify Build concluded **failure** in both attempts. The second attempt
reran the bootstrap job. PQ3 Isolated Network concluded **success**.
[Verify Build attempt 1](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/attempts/1)
[Verify Build attempt 2](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/attempts/2)
[PQ3 Isolated Network](https://github.com/vignatov/fabric-pq/actions/runs/46995873060)

| Hosted Linux check | Result |
| --- | --- |
| Basic Checks | **Failed.** Module and vendor regeneration passed. Lint reported 41 findings, including 23 protobuf getter findings, six formatting findings and three vet findings. [Basic Checks log](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143875008277) |
| Unit Tests and integration matrix | **Skipped by GitHub Actions.** Both jobs require successful Basic Checks. The matrix did not run. [Unit Tests](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143876432082) [Integration Tests](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143876430590) |
| PQ4.0B.2 Transport Lifecycle | **Passed.** The dedicated job passed live peer leaf rotation (P14), managed trust publication failure and recovery (R09), native SmartBFT consensus and peer delivery, and deployed Docker Go shim execution (N22). [Transport Lifecycle log](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143875007959) |
| PQ4.0E Bootstrap and Admission | **Failed twice.** `TestPQ40B2ManagedPeerTLSRotation` got EOF at the first post-rotation TLS dial at line 91 in both attempts. The remaining managed service and vet steps were skipped in this job. [First attempt](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143875008263) [Focused retry](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143882472454) |
| PQ4 feasibility, B components, B.1 capability, C activation, D Raft, E.1 provenance and E.2 snapshot | **Passed.** The B.1 native peer and orderer tests verified and persisted the authenticated policy conflict for N10. [B.1 capability log](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143875008418) |
| PQ4.0E.3 controlled provisioning | **Passed.** The downloaded acceptance JSON confirmed the exact commit, `worktree_clean=true`, job `pq40e3-provisioning-gate` and hosted attempt 1. [Provisioning job](https://github.com/vignatov/fabric-pq/actions/runs/46995873186/job/143875008339) |
| PQ3 isolated acceptance | **Passed.** The temporary and permanent enrollment profiles, unsupported-binary compatibility, and both protected evidence packages verified. The workflow retained the sanitized report. [PQ3 acceptance log](https://github.com/vignatov/fabric-pq/actions/runs/46995873060/job/143875006839) |

### Lint and P14 fixture follow-up

The follow-up addresses the 41 hosted lint findings. The P14 fixture
captures each peer's log position before sending SIGHUP and waits for the
corresponding publication-complete event before its fresh TLS handshake.
Socket retirement can finish while the listener is still fenced. The
fixture preserves the retirement, process identity, replacement leaf,
strict TLS, and post-rotation application assertions.


The signed-off follow-up commit is `f3404bcc907bfc74405c0267a02a053e6b39ec06`. Linux
`make linter` reported zero issues for Fabric and `ccaas_builder`.
The native P14 fixture passed twice with the race detector. Standalone
strict TLS and native shim registration passed in the same environment.
Both hosted workflows started on the exact SHA.
[Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47016556659)
[PQ3 Isolated Network](https://github.com/vignatov/fabric-pq/actions/runs/47016556665)


### Follow-up hosted Linux results

On the follow-up SHA, Basic Checks passed. Module and vendor regeneration
left the tracked tree unchanged and both linter runs reported zero issues.
[Basic Checks](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143947351919)

The bootstrap job passed its launcher suite and the disposable-VM
managed-service check. The dedicated B.2 job passed P14 in 77.52 seconds
and also passed R09, native SmartBFT consensus and peer delivery, and
deployed Docker Go shim execution. These are the hosted follow-up
results for the original P14 bootstrap EOF.
[Bootstrap and Admission](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143947351965)
[B.2 Transport Lifecycle](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143947351997)

The controlled-provisioning JSON identifies the exact follow-up SHA and
a clean checkout. PQ3 Isolated Network passed the temporary and permanent
profiles and verified both protected evidence packages.
[Controlled provisioning](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143947352009)
[PQ3 Isolated Network](https://github.com/vignatov/fabric-pq/actions/runs/47016556665)

The hosted integration matrix completed with eight passing groups.
Raft, private data, Ledger, Lifecycle, SmartBFT,
discovery/gossip/devmode/pluggable, Gateway/Idemix/PKCS#11/configtx/configtxlator,
and SBE/NWO/MSP passed. The private-data purge suite passed within the
combined purge and end-to-end group. The end-to-end suite finished with
17 passes and one failure. Its legacy ccenv 3.1.3 case uses Go 1.25.2,
whose standard library cannot compile the shared Go shim's
`crypto/mldsa` import. The case failed during chaincode install.
[Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47016556659)
[Purge and end-to-end job](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143948736906)

The full hosted Unit Tests job passed on its same-SHA retry. Its first
attempt timed out after 20 minutes in the fatal-error subcase of
`TestBFTDeliverer_CensorshipMonitorEvents`. The blocksprovider package
also passed in the dedicated B.2 job. Verify Build remained red on
attempt 2 because the legacy ccenv integration failure was still open.
[First Unit Tests attempt](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143948736747)
[Successful Unit Tests retry](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/job/143959068080)
[Verify Build attempt 2](https://github.com/vignatov/fabric-pq/actions/runs/47016556659/attempts/2)


### Review blockers on the preceding commit

1. **Legacy Go chaincode build.** The hosted end-to-end case for
   ccenv 3.1.3 fails to compile the shared shim under Go 1.25.2.
2. **Independent security acceptance.** The gate assessment remains open.


PQ4.0B.2 remains **INCOMPLETE** for independent security acceptance.
Full CCAAS, orderer administration, and production certification are
deferred under the existing milestone scope.

### Go 1.25.2 chaincode compatibility

The compatibility follow-up is `ce8765525f3add187180abbe3ce7ba62d243afc3`.
The shared Go shim continues to accept an unset profile for baseline
operation. It rejects a strict profile on toolchains older than Go 1.27
before reading TLS credentials or dialing. The Go 1.27 build uses the
existing strict handshake checks. The source and vendored files match.

On local Ubuntu 24.04, the original ccenv 3.1.3 image reported
`go version go1.25.2 linux/amd64`. The focused EndToEnd case passed in
176.63 seconds. It built and deployed both module and GOPATH chaincode,
executed queries and transactions, and repeated them after a chaincode
upgrade. The legacy profile regression passed on the same compiler.
Recreating the vendor directory left the exact checkout clean, and both
lint invocations reported zero issues.

### Hosted Linux CI for the compatibility follow-up

Basic Checks passed with reproducible module and vendor contents and zero
lint findings. The B.2 transport lifecycle job passed, including the new
Go 1.25.2 profile regression, standalone strict shim checks, managed shim
registration, peer TLS rotation and strict deployed chaincode invocation.
`TestPQ40B2ManagedDockerChaincode` passed in 41.18 seconds.
[Basic Checks](https://github.com/vignatov/fabric-pq/actions/runs/47081076904/job/144164866461)
[B.2 transport lifecycle](https://github.com/vignatov/fabric-pq/actions/runs/47081076904/job/144164866471)

The full Verify Build workflow passed on attempt 1. Unit Tests, all nine
integration groups and all dedicated PQ4 jobs succeeded. The combined
private-data purge and EndToEnd job passed both suites. The hosted
ccenv 3.1.3 case built and executed transactions with Go 1.25.2 in
60.18 seconds, clearing the compatibility blocker from the preceding
commit. The strict Docker invocation also passed locally under the race
detector on the exact commit.
[Verify Build](https://github.com/vignatov/fabric-pq/actions/runs/47081076904/attempts/1)
[Private-data purge and EndToEnd](https://github.com/vignatov/fabric-pq/actions/runs/47081076904/job/144167083629)
[Unit Tests](https://github.com/vignatov/fabric-pq/actions/runs/47081076904/job/144167083604)

PQ3 Isolated Network passed and verified the protected evidence for both
`rfc5612-test-only-v1` and `pactway-hybrid-certificate-v1`. The sanitized
artifact is `pq3-acceptance-47081077068`.
[PQ3 Isolated Network](https://github.com/vignatov/fabric-pq/actions/runs/47081077068)

### Remaining review blocker

Independent security acceptance remains open. PQ4.0B.2 remains
**INCOMPLETE** pending that assessment.

## Independent security review follow-up

The first [review pass](https://github.com/vignatov/fabric-pq/pull/20#issuecomment-7375520369)
identified a reservation lifetime issue in the orderer's baseline
configuration handoff. The unchanged-trust path holds the manager,
listener and dialer reservations through the committed candidate and
ledger recheck. The handoff now releases those reservations on success
or error. If the append, verifier update or earlier ledger recheck
prevents completion, the caller uses the same one-shot abort. The
follower and latest-config publication can return errors while the
orderer process continues, so their cleanup is explicit. The block
writer also releases the reservation during panic unwinding.

The changing or uncertain trust path keeps its admission barrier when
completion is skipped or its input is incomplete. The ledger may already
contain a config the worker could not authenticate and publish. The
store releases admission barriers through the authenticated publication
and recovery path. The regression tests cover both reservation cleanup
and the retained barrier.

### Source boundaries and Linux evidence

The test names below identify the selections in the hosted
**PQ4.0B.2 Transport Lifecycle** job. A process test observes the
specified traffic on built nodes. Component rows give direct evidence
of internal failure paths which the process fixture does not inject.

| Boundary | Linux test and observation |
| --- | --- |
| Admission fence in `activation.Store.BeginTransportAdmission` | Process: `TestPQ40B2BaselineListenerRejectsCapabilityChannels` rejected capability-bearing service on baseline listeners while baseline controls served. Component: `TestTransportBarrierRacingPublicationKeepsGateClosed` and `TestTransportBarrierDrainsExistingPublicationAndRejectsNew` verify overlapping publication cannot admit new protected work. |
| Listener retirement in `comm.GRPCServer.FenceAndRetireConnections` | Process: `TestPQ40B2ManagedTopologyTrustRotation` retired held Deliver streams and refused old trust. `TestPQ40B2ManagedPeerTLSRotation` observed replacement leaves and fresh transports after live peer rotation. |
| Raft cache in `cluster.Comm.FenceAndRetireConnections` and `RemoteContext.Retire` | Process: `TestPQ40B2ManagedThreeOrderers` and `TestPQ40B2ManagedSeparateRaftListener` closed held native Raft Step RPCs under root revocation and observed accepted fresh strict Step connections. Component: `TestCommFenceRetiresRemoteContextsAndReconnects` covers cached context replacement directly. |
| Shared SmartBFT pool in `cluster.AuthCommMgr.FenceAndRetireConnections` | Component: `TestAuthCommFenceRetiresSharedChannelStreams` retired streams for two channels sharing the connection and reacquired a fresh connection. `TestAuthCommFenceFailureKeepsAcquisitionClosed` covers failed retirement. Process: `TestPQ40B2ManagedSmartBFTConsensusTransport` and `TestPQ40B2ManagedSmartBFTPeerDeliveryTransport` attribute strict consensus and block/header delivery for baseline SmartBFT. |
| Gossip stream and dial generations in `gossip/comm` | Process: `TestPQ40B2ManagedTwoOrganizationTransaction` canceled the held state reply, retired cached links and recovered on fresh authenticated transport. `TestPQ40B2ManagedGossipDialRevocation` discarded a dial that crossed the trust generation. |
| Gateway endpoint caches in `gateway.registry` | Process: `TestPQ40B2ManagedTopologyTrustRotation` tracked retirement and replacement of remote endorsement and orderer Submit sockets. Component: `TestProtectedGatewayRetiresOrdererWhenEndpointIsUnchanged` covers retirement with an unchanged endpoint. |
| Trust snapshot and partial publication | Process: `TestPQ40B2ManagedTrustPublicationFailure` injected a post-commit publication fault. Affected admission stayed closed after fault removal and recovered only after authenticated restart. Components: `TestPeerTransportGroupFailureRetainsFences` and `TestBaselineTransportPublicationFailureRetainsFences` assert that a failed publication cannot reopen the protected generation. |
| Synchronized unchanged-trust reservations | Components: `TestLocalTransportProjection` checks manager, dialer and listener reservations and revision comparisons. `TestUnchangedBaselineReservationHeldUntilCommittedRecheck`, `TestBaselineHandoffTransfersOnlyCommittedBlock` and `TestFollowerPullUpToJoin` exercise reservation lifetime and failures. `TestIncompleteBaselineHandoffRetainsAdmissionBarrier` covers the separate uncertain transition. Process: `TestPQ40B2ManagedThreeOrderers` delivers the batch-size-only change on the original strict connection with redial disabled. |
| Older-Go shim strict refusal in `pqtls.RequiredByEnvironment` | Component: `TestLegacyToolchainTLSProfile` on Go 1.25.2 rejects a strict or explicitly empty profile at startup. Process: the legacy ccenv 3.1.3 end-to-end case exercises baseline chaincode, and `TestPQ40B2ManagedDockerChaincode` exercises strict TLS during an actual Go 1.27.4 chaincode invocation. |

### Mixed-channel Broadcast during a transport fence

The pull-request lifecycle run on `2d426096e8b68d6cd3ecba88e1a6459ad74481f9` observed
`SERVICE_UNAVAILABLE: context canceled` on the protected Broadcast while
the concurrent baseline update was taking effect. The exact-head push
lifecycle run passed. The process fixture now starts both submissions
concurrently and checks Deliver for the exact signed config before
retrying an interrupted submission. During the bounded retry it uses a
new Broadcast stream, and a replay rejection after an ambiguous response
requires the exact config block to be durable. Both peers still must
serve the exact committed configs, retire their held Deliver streams and
cached gossip links, and serialize the two transport publications.
[Pull-request lifecycle failure](https://github.com/vignatov/fabric-pq/actions/runs/47089460890/job/144194215171)
[Exact-head push lifecycle result](https://github.com/vignatov/fabric-pq/actions/runs/47089446283/job/144194163960)

A subsequent hosted run observed the same fence at an earlier admission
boundary. The registrar returned
\`BAD_REQUEST: protected channel admission is closed\` before Broadcast
could obtain a protected generation. The fixture also retries that
specific response while waiting for recovery. Other bad requests still
require evidence of the exact committed update after an ambiguous
submission.
[Hosted lifecycle admission response](https://github.com/vignatov/fabric-pq/actions/runs/47093739943/job/144209119022)

### Linux verification of the review follow-up

On local Ubuntu 24.04 with Go 1.27.4, the focused race tests passed for
the orderer server, registrar, block writer and follower. They exercised
unchanged reservation cleanup, failed ledger rechecks, append and
verifier errors, and retention of admission on an incomplete change.
Both lint invocations reported zero issues.

The final mixed-channel fixture passed three race-enabled process runs
with real peer and orderer binaries in 127.85 seconds total. Both
peers logged overlapping reservations in the last run and each
serialized the two publications. The tested Linux source matches
`fa3e12555fed838250df358f6318a897682ff134`.

### Raft replay after a canceled config proposal

Hosted Linux logs showed a baseline trust update committing while shared
transport retirement canceled a protected config proposal. The leader
had created protected block 3 and marked a config in flight, but never
appended that block to Raft. The speculative flag then prevented the
fresh replay required to reopen protected admission. The same hosted
run family recorded a leader change after acknowledgement and before
the topology rotation block committed. The held Raft Step subsequently
reached its test deadline, which gives no evidence of retirement.
[Mixed-channel recovery failure](https://github.com/vignatov/fabric-pq/actions/runs/47095626084/job/144215691581)
[Topology rotation failure](https://github.com/vignatov/fabric-pq/actions/runs/47095617039/job/144215659312)

The Raft owner now retires the speculative flag only when the proposal
generation is canceled, a fresh transport-epoch quorum read has settled,
the durable Raft log is fully applied, and no committed membership
change is pending. Authentication, checkpoint reconciliation and
ordinary admission publication still go through the existing replay
path. `TestRetiredConfigProposalRequiresSettledFreshReplay` checks
that stale observations, unapplied entries, live proposals and pending
membership changes cannot clear the flag or reopen admission. The
managed tests now confirm the exact committed Fabric config even after
an acknowledged proposal is lost during a leadership change. The
topology test still requires the held Step to close with
`Unavailable`, and verifies recovery over a fresh strict connection.
