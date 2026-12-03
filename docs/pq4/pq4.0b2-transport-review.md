# PQ4.0B.2 transport lifecycle review

**Status: design direction approved; implementation and validation incomplete.**
This is a source audit, not runtime evidence. The audit base is
`9b747f15c2cc73ddb80c9b8fbab51e705fd37c84`.

## Existing boundaries

- Managed peer startup obtains the authenticated registry policy before
  constructing its general gRPC server. It supplies the policy to delivery,
  gossip dial options and Gateway. The shared `comm` listener applies the
  strict TLS configuration before serving.
- Managed orderer startup supplies that policy to its general listener,
  cluster dialer and separate cluster listener. The cluster dialer retains
  the policy when its configured roots are updated.
- Strict `pqtransport` TLS configuration requires TLS 1.3, the hybrid group,
  verified ML-DSA-65 endpoint identities, and rejects resumed handshakes.
  These code paths do not establish full native networking coverage.
- The peer activation owner stages trust publication and has an explicit
  retirement hook. Gateway registers a stage that retires endorser connections
  and stale orderer connections. Existing protected stream leases can abort a
  strict inbound connection on generation revocation.

## Review issue: shared connections across trust generations

Orderer `caManager.publishManagedTrust` publishes listener roots and invokes
`PredicateDialer.UpdateRootCAs`. The latter changes roots for future dials;
it does not close established connections. At the audit base,
`cluster.ConnectionStore` reused connections indexed by expected server
certificate. The working-tree implementation also binds the endpoint; it
does not yet bind a complete effective trust snapshot. Its membership cleanup
disconnects certificates no longer used by any channel, so a trust change
that retains the same certificate can leave an existing connection in use.
The audit has not established an activation-owned retirement barrier for that
case or an equivalent barrier for the shared gossip connection store.
Raft's active `Stub` also retains a `RemoteContext` independently of the
connection-store lookup. A retirement implementation must invalidate these
contexts and their streams as well as the cached gRPC connections; merely
changing the store would leave `Comm.Remote` able to return an active stub.

Consequently, source inspection alone cannot establish that an existing
connection ceases protected work after a relevant trust or policy revocation.
A successful new handshake would not prove retirement of the old connection.
The effect on independently serving baseline channels and on Raft readiness,
reconnection, replay and lease ordering must be resolved before changing the
shared connection lifecycle. No claim is made that a particular exploit has
been demonstrated.

## Approved design direction

The approved direction stages the new trust snapshot, closes affected protected
admission, fences new and in-flight connection creation, retires affected
shared inbound and outbound connections before publication, and reopens only
after existing activation and Raft recovery barriers succeed. Specify how to
identify affected channels and connections, handle concurrent baseline updates,
avoid lock cycles, and recover if retirement or publication fails. Where safe
scoping cannot be proven, consider retiring all connections sharing the trust
snapshot, with the resulting temporary impact on baseline traffic made explicit.
Use the existing authenticated checkpoint and generation owners; do not add an
independent transport-generation authority. These steps are not yet implemented
or demonstrated across all required paths.

The cluster communication lock still covers membership operations and can
be held while a stub activates a remote context. A local connection-store
fence now removes cached entries and rejects in-flight old-generation dials;
its dial and connection close operations run outside the store lock. The cluster
communicator can fence its store and retire the remote contexts shared across
its channels. A retired remote context also cancels pending streams and rejects
new ones. The communicator now also fences active-context acquisition while
retirement is in progress and reads the stub context under the retirement
lock. A failure to fence the underlying store leaves acquisition closed.
The managed orderer now supplies these fences to the shared publication
worker. Their interaction with real concurrent Raft and SmartBFT traffic still
requires end-to-end validation; component tests alone do not establish the
approved invariant.

The publication seam is channel-scoped while orderer cluster roots and
connections are shared. `Channel.recover` holds the activation store mutex
through its publication callback, and publishes the committed bundle only
after the Raft replay barrier. Closing other channel gates from that callback
and synchronously invoking their recovery would re-enter the store mutex.
Furthermore, a restarted orderer that needs a newly authenticated root to
reach quorum may be unable to reach the barrier before that trust is published.
A distinct authenticated pre-replay transport publication step and a
shared-channel admission coordinator are needed, followed by the existing
per-channel replay and readiness checks. Ordinary channel-resource publication
must retain its existing readiness boundary. The authenticated store now offers
a fence that cancels and drains all registered channel generations and prevents
recovery publication while held. Establishing and releasing that fence both
invalidate the process-local Raft replay epoch: the native Raft loop discards
prior quorum reads, and admission publication checks the epoch under the store
lock. A read obtained during retirement cannot establish readiness afterward.
The strict listener also has a connection
retirement fence. Managed orderer initialization publishes committed startup
trust before channel loops and listeners start. Live recovery now hands an
authenticated candidate to the shared worker before replay; the integrated
path still requires a real multi-orderer test.

For live coordination the activation owner now provides a process-local
orderer transport candidate: it authenticates the committed configuration
with the channel gate already closed, permits private preparation, and
reauthenticates both checkpoint and committed block under the store lock before
calling a publisher while shared admission is fenced. A stale candidate or
publication without a fence is rejected. The candidate can now coordinate
private preparation, the store admission fence, caller-supplied transport
fences and reauthenticated publication; failure after fencing retains the
acquired fences. The runtime supplies the actual listener and connection-store
fences, and baseline publications use the same serialization boundary. The activation store exposes the
same coordination slot and fence sequence for baseline and protected candidates;
the baseline publisher must recheck its committed block before changing trust.
The publisher must not re-enter activation, and coordination must not block the
Raft apply loop while draining.

Baseline SmartBFT channels use a separate `AuthCommMgr` and `ConnectionsMgr`,
even when they share the orderer listener with a protected Raft channel. Those
components now expose their own generation fence and retire their cached
connections and active remote contexts across channels. The runtime coordinator
includes this pool as well as the Raft pool and listeners. A baseline
bundle callback runs synchronously before its config block is durably appended;
it cannot safely drain protected leases on the Raft apply path or report a
failed asynchronous trust publication through the callback's void signature.
It needs a post-commit handoff that preserves native configuration semantics.
The consenter block writer now exposes a nonblocking baseline-only observer
after the config block append and local activation checks, with installation
before managed registrar initialization. Protected blocks do not use that
observer. Initial member and follower paths now hand off the latest on-ledger
baseline configuration, and a follower hands off pulled configurations after
append and verifier update. Initial handoff checks the supplied block against
the ledger before constructing its bundle. The managed runtime uses the
pre-commit handoff described below, and its bundle callback no longer publishes
baseline trust synchronously.

The registrar has a managed pre-commit handoff. The member block writer
starts it before applying a validated bundle, and a follower starts it before
appending a pulled configuration. Completion is handed off after the append
and the applicable activation or follower verifier checks. Initial-channel
handoff starts from the latest committed configuration. The registrar rebuilds
the candidate bundle from the ledger and supplies a block identity recheck to
the consumer. Failure before handoff does not release the consumer's barrier.
The managed orderer installs this consumer before channel initialization.

An orderer-side baseline worker now accepts the registrar handoff, queues it
without waiting for retirement, and coordinates its claimed barrier with
caller-supplied transport fences. It prepares private trust and rechecks the
committed block immediately before publication. Worker failure retains the
coordinator's fail-closed state. The managed runtime installs the worker;
the complete effective security snapshot and integrated validation remain
open.

The same worker also accepts a protected orderer handoff. An
activation callback starts admission fencing after operator authorization and
before committing a config block, then enqueues only after the durable commit
and after releasing the activation store lock. The worker drains that barrier,
stages the authenticated checkpoint and ledger, and reauthenticates them while
the shared transports are fenced. Failure stops subsequent queued work and
keeps admission closed. The managed runtime installs the handoff for commits
and live pre-replay recovery; the integrated path still needs validation.

The server now has a worker factory that collects the real strict listener
fences and both the Raft and SmartBFT communicator fences, deduplicating a
shared listener. Managed orderer startup calls this factory. A startup publisher
builds baseline trust from the committed ledger synchronously before channel
loops start, rather than enqueueing a baseline barrier during protected startup.
A live recovery callback can close admission after ledger and
checkpoint authentication, then transfer the barrier outside the activation
lock for authenticated pre-replay publication. The callbacks are installed
but have not yet been exercised together in a real multi-orderer deployment.

Post-commit delivery alone does not close the window between a baseline
configuration taking effect and its asynchronous worker fencing protected
admission. A live integration must establish a nonblocking pre-publication
admission barrier, then drain and retire outside the Raft apply loop. The
managed handoff implements this ordering; startup, follower catch-up and
concurrent recovery still need integrated evidence.

The activation store now provides a process-local admission barrier that
closes registered gates and cancels their generations without acquiring the
store mutex or waiting for leases. A post-commit worker can claim and drain
the barrier, coordinate publication, and release it only after success;
overlapping barriers prevent reopening. Gate registration and publication
check the shared barrier state. The managed baseline and protected handoffs
invoke these primitives and the orderer transport pools. Protected
activation publication callbacks now take process-local publication leases:
a barrier rejects later callbacks and its drain waits for earlier callbacks to
finish. The managed baseline bundle callback no longer publishes trust; its
post-commit worker enters the shared coordination boundary.

Concurrent workers entering the shared transport coordinator now wait for the
active transition instead of immediately failing. Waiting uses a completion
signal without holding the coordination bookkeeping mutex during retirement
or publication. If a fenced transition fails, or preparation fails after a
post-commit worker claims its barrier, waiting workers are notified that
recovery is required and their barriers remain closed.

The managed orderer trust manager now stages copied root maps and listener
pools before publication. Its process-local revision rejects a candidate if
another trust publication intervened. This is only a stale-candidate check: it
does not authenticate a candidate, fence admission or connections, compare the
complete effective transport snapshot.
The staged candidate also compares per-channel application and orderer root
certificate sets. It ignores ordering and duplicates, and detects removal or
reassignment between channels. This is a partial comparison only: it is not
used on its own to authorize publication or decide whether retirement is
unnecessary.

The trust manager now stages a deterministic per-channel security projection
alongside the root maps. It retains the channel's policies, MSP configuration,
endpoints, consensus metadata, capabilities and unknown values, while
excluding Fabric version counters and the two orderer batching controls.
The projection now canonicalizes single-certificate TLS root and intermediate
sets in Fabric MSP organization configurations, and endpoint sets within their
existing channel or organization scope. It keeps root and intermediate roles
distinct and retains ambiguous multi-certificate MSP entries and unknown
configuration values verbatim. Raft consenter certificate bytes remain
unchanged because Fabric's membership logic uses those bytes as identities.
Known Raft timing, buffering and snapshot-size options are excluded, while
consenter order, certificates, consensus state and unknown fields are retained.
Known capability and policy envelopes use deterministic protobuf encoding
without reordering policy rules or principals. The projection remains
conservative for unrecognized embedded configuration values. A separate local
projection covers the authenticated profile and channel set, TLS floor and
key exchange, local certificate chains, root sets, client-auth requirement,
server name and cipher settings. Opaque verification callbacks are rejected.
A combined projection binds local inputs to per-channel configuration and
root assignments. A live observation now reads the strict listener's current
certificate, TLS floor and client roots, plus a copied current cluster dialer
configuration, under the trust manager's lock. It rejects a listener root
pool inconsistent with the manager's channel assignments. Listener certificate
and root updates now serialize with each listener observation, and listener,
dialer and manager revision tokens detect updates during or after collection.
A nonblocking reservation can now pin the observed manager, listeners and
dialer against their update APIs. It releases partial acquisitions on
contention, rechecks revisions and permits handshakes and connection
acquisition while held. The caller holds it through configuration commit
and retains it if the commit outcome is uncertain. A
focused comparison can now reserve an unchanged candidate after comparing
channel projections, channel-scoped roots, the live listener state and the
candidate's aggregate dialer roots. This comparison does not authorize a
commit. The managed baseline handoff receives the private candidate before
commit and can retain an unchanged reservation through the committed-block
recheck; changed or uncomparable candidates use the admission barrier. The
production initializer installs this path and the managed synchronous TLS
callback no longer publishes trust. Protected commit and recovery paths also
attempt the comparison after authentication; ordinary protected resource
publication no longer republishes trust after replay when the coordinator is
installed. A configuration or snapshot application invalidates the previous
Raft quorum-read observation even when transport trust is unchanged. The exported dialer
configuration must be immutable after construction; direct field mutation
bypasses the update API.

The approved decision rejects activation on a running baseline node if its
shared listener would continue to admit weaker handshakes. A staged listener
replacement requires a separately reviewed lifecycle design.

## Peer integration in progress

The current working tree installs one shared worker for peers with an
authenticated strict transport policy. Protected commits begin an admission
barrier after authorization and hand off after durable checkpoint publication.
Recovery registers the lifecycle before requesting a fenced publication.
Baseline validation uses private resources and publishes committed trust and
serving callbacks only through the same worker. Serving callbacks run outside
the activation-store lock while listener and gossip fences remain held.
Baseline configuration commits wait for serving publication before the state
provider validates another block, preventing the old serving MSP from being
used after a new baseline configuration is durable. This wait must be checked
for cross-channel liveness in the remaining acceptance tests.
Registration is rejected during a snapshot or publication rather than waiting
inside a callback that may re-enter peer setup. Channel-creation failures after
registration poison the worker and retain protected admission closed.
Protected resource publishers also run in the unlocked fenced phase. Startup
recovery waits across overlapping barriers until a later coordinated
publication succeeds or the worker reports a terminal failure.
The managed block-delivery path holds a protected lease through validation
and commit, then releases it before retrying a transient publication barrier.
Terminal recovery remains distinct and stops protected block processing. This
path has focused private race coverage; multi-node traffic validation remains
outstanding.

This runtime wiring is new and has not yet passed the required end-to-end
validation. Outstanding risks include concurrent channel creation and transport
publication, failures before handoff, unchanged-trust coalescing, recovery after
partial publication, and the full Gateway, delivery and mixed-channel traffic
matrix. A failed publication must retain protected admission closed; the same
requirement applies after an uncertain ledger commit. The implementation must
not be considered accepted on the basis of component tests alone.

A lifecycle registration rejected after ledger creation can leave that ledger
for restart recovery. The early creation reservation prevents callback re-entry
from creating another ledger, but does not itself serialize ledger creation
against a publication that starts before registration. This availability case
and baseline waits under concurrent protected traffic need end-to-end testing.

When shared transport retirement fails, the current worker deliberately keeps
the listener and gossip fences closed. Protected gossip payload ingress is
marked as requiring recovery; a subsequent baseline config commit also
returns a recovery signal instead of panicking the peer. This may make baseline
traffic unavailable until restart and is being tested as fail-closed behavior.

The gossip connection store fences inbound authentication, outbound dials,
cached connections and direct probes by generation. Gateway protected
publication retires channel-scoped orderer connections even when the endpoint
key is unchanged. These component protections require live production and
multi-node validation, including trust removal and reconnection.
## Required evidence after review

Test concurrent root removal and dials, a retained Raft certificate under
changed roots, shared baseline/protected channels, in-flight gossip and Raft
streams, failed publication and restart recovery. Verify the old connection is
closed or blocked, new connections use the published trust, and Raft retains
its native authorization, lease, quarantine and replay guarantees. Complete
the full path inventory and P01–P14/N01–N22 network evidence in the task brief.
