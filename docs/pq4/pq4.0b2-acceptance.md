# PQ4.0B.2 acceptance: INCOMPLETE

The current work has not demonstrated network-wide strict transport and is not
ready for independent security acceptance. PQ4.0B remains INCOMPLETE and PQ4.1
is not authorized. The accepted PQ4.0E trusted-launcher boundary and the
fresh-genesis-only PQ4.0B.1 capability contract remain unchanged.

## Preliminary local checks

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
- No race-enabled result, hosted CI, process-level binary provenance or
  negotiated multi-node TLS evidence has been collected for this work. The
  Windows race-test attempt failed first because cgo was disabled, then the
  cgo-enabled retry reported that the GCC compiler was unavailable.

## Open acceptance gates

The approved [connection lifecycle direction](pq4.0b2-transport-review.md)
has not been integrated across Raft, gossip, Gateway and delivery. A local
Raft connection-store fence and remote-context abort guard have focused tests,
and the managed coordinator now invokes the fence. The
P01–P14 and N01–N22 scenarios and R01–R15 retirement scenarios have not been
demonstrated. In particular, production trust-root publication has not yet
been shown end to end to retire old pooled connections and Raft contexts. The
[transport inventory](transport-coverage.md) records path-level status.

Endpoint leaf authentication does not establish a quantum-resistant CA or
intermediate certificate chain. CCAAS and orderer administration certification
remain deferred. Do not interpret the preliminary component tests as FIPS,
production deployment or independent security approval.
