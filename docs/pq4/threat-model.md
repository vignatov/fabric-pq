# PQ4.0 threat model: review draft

**Current status: retained and in force for PQ4.1.** PQ4.1 uses this bounded
operator-protected development model and does not widen it to production
host attestation, distributed supervisor certification or quantum-resistant
PKI. The integration statements below remain historical snapshots; current
ownership and evidence are in
[pq4.1-gap-analysis.md](pq4.1-gap-analysis.md) and
[pq4.1-architecture.md](pq4.1-architecture.md).

## Isolated development baseline

PQ4.0 development assumes a trusted operator and approved Pactway binaries.
Protected local bootstrap configuration, trust anchors and a local policy
checkpoint are treated as trustworthy. Network attackers and incompatible or
compromised remote participants are in scope. Unauthorized channel-policy
downgrade and mismatched transport configuration must be rejected.

The baseline does **not** cover complete privileged-host compromise or the
simultaneous restoration of all local files, private keys, secrets and
checkpoints to an earlier state. It therefore cannot detect a complete
host-state rollback. External or hardware-backed freshness remains a
separately documented production requirement for a stronger threat model.
The independent witness remains research evidence and is not a mandatory
runtime dependency for the isolated demonstration.

For the focused PQ4.0B component, the policy verifier receives its signing
key, node/network identity and checkpoint from its caller. The component
does not yet provision or protect those values on disk, recover checkpoint
updates, or prevent a node from starting without selecting the policy.
Those are unproved integration requirements, not properties of the verifier.
General listeners may retain server-only TLS; CCAAS and administration
require mTLS. No TLS client-authentication claim applies to a server-only
connection.

## Assets and scope

Protect confidentiality and integrity of session traffic and authenticate
the intended TLS endpoints on every required path in the
[coverage matrix](transport-coverage.md), including CCAAS and administration.
Preserve transaction signatures, channel validation, endorsement policy,
ledger integrity and the separation between enrollment and transport keys.
Current baseline transport is not PQ4 protected.

Assume an active network attacker can inspect, replay, delay, drop, inject or
redirect traffic and attempt TLS version, KEM, identity, hostname, endpoint
or policy downgrade. A passive attacker may retain captured encrypted
traffic for later cryptanalysis. TLS 1.3 hybrid key establishment and
ML-DSA authentication address different portions of that threat.

## Trust and policy questions requiring proof

- A TLS peer must verify its intended hostname, normal certificate path,
  validity and applicable usage before additional algorithm checks.
  Required mTLS paths must verify both endpoints. TLS credentials must be
  freshly generated and separate from enrollment keys.
- The focused transport profile constrains the TLS endpoint leaf key and
  CertificateVerify authentication to ML-DSA-65. It does not constrain the
  CA/intermediate public keys or certificate-signature algorithms; a normally
  verified trust path may contain classical signatures. This is not a
  quantum-resistant PKI claim.
- TLS starts before channel identification; bootstrap policy and its
  authenticated trust anchor must exist before network connections. Channel
  configuration alone cannot prevent a pre-channel fallback.
- A signed or authenticated node policy must not be silently replaced by
  an older or contradictory policy. The trusted operator-protected local
  checkpoint is the selected development assumption; policy distribution,
  checkpoint update and recovery procedures remain unproved.
- A shared listener must not allow a weaker channel or client to downgrade a
  strict channel. Administration and CCAAS cannot be left outside policy
  merely because they lack channel context.
- Unsupported or older software, missing policy, stale trust, changed
  certificates, reused connections and configuration reloads must not
  produce a silently weaker accepted connection. Prove these cases with
  cause-specific tests.
- Disable or explicitly restrict session resumption until its security
  properties are established. A resumed TLS 1.3 session is not evidence of a
  fresh ML-KEM exchange. Do not introduce 0-RTT.

## Limits

An attacker who controls a node's process, private keys or trusted local
configuration can generally bypass local enforcement; the eventual design
must state its operational trust and rollback assumptions instead of claiming
protection against arbitrary host compromise. Denial of service, traffic
analysis, trusted time, certificate revocation, external interoperability,
and third-party assessment remain production gates. A passing transport
handshake does not establish transaction validity; a committed transaction
does not establish the security of all its network paths.

In a [local baseline test](validation-and-evidence.md#live-baseline-configuration-and-rollback-experiment),
a single orderer served an older channel configuration after its ledger and
Raft state were restored, despite rejecting a stale signed update against the
newer state. This does not model an independently protected freshness source
or a multi-orderer cluster.

No certificate private keys, TLS secrets, session tickets or reusable
credentials may be included in CI evidence. The demo remains isolated,
development-only and subject to existing release guards.
