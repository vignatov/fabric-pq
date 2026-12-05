# PQ4.0B.3 service credential provisioning

Use the existing signed enrollment provisioner to set `service_credentials` to an absolute directory for each managed peer and orderer. Give the independent CCAAS launcher its separate directory with `FABRIC_PQ_SERVICE_CREDENTIALS` and select `FABRIC_PQ_TLS_PROFILE=pactway-pq-tls-v1`. Launch the service with the package ID and bind address supplied through `CHAINCODE_ID` and `CHAINCODE_SERVER_ADDRESS`. Use the project-pinned Go runtime for each strict binary.

## Private files and public packages

Each process receives only its own role's private keys. Set directory mode `0700` and file mode `0600`. The loader checks Linux ownership and permissions, rejects symlinks and nonregular files, and bounds reads. Protect enclosing directories, the process account, and the supervisor from untrusted writers. The fixture uses separate role directories and distinct keys. A deployment should use separate service accounts or equivalent protected mounts with restricted process access.

The credential directory contains an `active` selector naming a private `snapshot-*` subdirectory. Stage a fresh subdirectory with a unique name, leave its contents immutable, and atomically rename small selector files in the same directory. Persist the snapshot and selectors before advancing supervisor state. The files below contain public filenames or public leaf fingerprints. The referenced PEM keys live in the private snapshot.

A peer snapshot has a `peer.json` with a `connections` map keyed by the complete calculated chaincode package ID. Each entry supplies `address`, `server_name`, `server_roots`, `server_leaf`, `certificate`, and `private_key`. The hostname must match the service leaf. The roots belong to the service role. Each leaf fingerprint is the lowercase hex SHA-256 of the DER leaf certificate.

An independent CCAAS server or orderer admin snapshot has a `server.json` with `server_name`, `certificate`, `private_key`, `client_roots`, and `client_leaves`. Use the CCAAS peer's client fingerprint as the single CCAAS entry. Use separately issued administration identities and explicitly list their fingerprints for admin. The orderer rejects reusing a general or Raft endpoint public key for admin TLS. Keep `Admin.TLS.Enabled` and `Admin.TLS.ClientAuthRequired` enabled, with zero handshake time shift. The signed service directory supplies the managed admin credentials in place of the legacy TLS file paths.

Publish a CCAAS lifecycle archive containing `metadata.json` and `code.tar.gz`, whose only entry is `connection.json`. Use package type `ccaas`, an empty package code path, and a normal label. A descriptor such as `{"tls_required":true,"dial_timeout":"3s"}` needs no endpoint or credential material. Optional `address` and `domain` assertions must match provisioning. Deploy the executable and private material separately. Managed install and the external builder reject packaged credential fields or extra payload files. Baseline packages retain the earlier format.

## Rotate CCAAS

1. Stage and validate fresh snapshots for the peer and the independent service. Record the intended peer and server certificates and the authenticated deployment reference. Leave `active` on the running peer snapshot while staging.
2. Select the peer candidate in `staged` and signal the authenticated peer process with SIGHUP. Wait for the peer log to confirm the matching snapshot is fenced. The protected admission barrier and outbound connection fence remain held during handoff.
3. Stop the old CCAAS process and confirm exit. Select the staged service snapshot and start the managed strict service. Use a local readiness probe to confirm it is listening. Select the staged peer snapshot in `active` and use `ready` to acknowledge that exact snapshot after replacement.
4. Wait for the peer to complete a fresh strict connection under the staged trust and publish the snapshot. Verify a real invocation and commit, then clear the peer's `ready` and `staged` markers.
5. If the handoff fails, stop the rollout. Keep the marker and preserve the ledger and checkpoint. Reconcile the intended snapshots, confirm the old process is gone, and perform a supervised restart after selecting and validating the intended replacement. An unresolved `staged` marker prevents startup.

The supervisor controls those files and signs no new policy. It must never mark a weak or previous service instance ready for a replacement. The peer performs its own cryptographic readiness check.

## Roll orderer admin credentials

Prepare the next admin snapshot and verify its key, hostname, trusted client roots and authorized client fingerprints. Rotate one member at a time. Withdraw the member from external admin routing, mark the operation pending in the service manager, and send SIGTERM. The managed orderer refuses new HTTP requests while the admin server drains, and closes any connections left after its graceful deadline. Confirm the process exits before changing `active`.

Select the staged snapshot atomically and restart through the signed launcher. From the authorized operator context, use strict `osnadmin` with an explicit `--ca-file`, `--client-cert` and `--client-key`. Check the replacement identity and participation result, verify rejection of the revoked client, and observe a new block committed by the quorum and delivered by the recovered member. Continue only after these checks succeed. There is temporary admin unavailability for the rotating member.

Leave the next member untouched on error. Recover the affected member with the protected ledger and checkpoint, approved replacement files, and existing replay and quarantine checks. The supervisor's pending state must survive interruption and prevent ordinary restart on ambiguous material. Keep admin TLS credentials separate from Raft TLS identities. This rotation changes neither membership nor channel configuration.

For monitoring, traverse the strict operations listener using separately provisioned credentials. Disable StatsD for this deployment, keep profiling off, and avoid publishing the native chaincode registration listener or local liveness interface. Treat a loopback health check as a local liveness observation. Record binary revisions, TLS facts and public certificate fingerprints. Exclude keys, TLS session secrets, tokens and confidential provisioning data from CI artifacts.
