# PQ4.5 staging deployment and settlement recovery

This runbook rehearses a fresh protected channel with three orderers, two
organizations and synthetic assets. Record the decision and link the
sanitized results in the [staging acceptance record](pq4.5-staging-evidence.md).

## Inputs and authorization

Use isolated Linux amd64 systemd hosts with cgroup v2 and a Linux controller.
Assign three distinct orderer hosts, one peer per application organization,
and one independently provisioned CCAAS service per organization. Record
hosts, service accounts, ports, key owners, access route and the approved
outage window in a restricted inventory. Name the primary operator, second
operator and credential custodians. Verify pinned SSH host keys, DNS, clock
synchronization, staging-only sudo access and fresh ledger, WAL and activation
directories. Use a new channel and new test identities on each clean run.

| Path | Allowed access |
| --- | --- |
| Controller to individual peers | Strict Gateway, Endorser and Deliver. A test MSP member signs requests. Pins identify each peer. |
| Peer to peer | Strict gossip and remote Gateway endorsement. Publish each peer DNS endpoint. |
| Peers and controller to orderers | Strict Broadcast and Deliver on the general listener. The channel publishes all three orderer endpoints. |
| Orderer to orderer | Strict Raft over the general listener. Each consenter uses its own provisioned TLS leaf. |
| Peer to its CCAAS service | Strict mTLS with a dedicated client identity and pinned server leaf. Allow only the assigned peer. |
| Controller to admin and operations | Management segment only, with separate admin and operations identities and trust. |
| Controller to host management | Restricted SSH for systemd, journal and cgroup access. The watchdog runs locally on the stopped orderer host. |

Use fresh test MSPs for both application organizations and the orderer
organization. Provision administrator and regular test-member identities.
Keep Fabric signing keys separate from TLS keys. Require ML-DSA-65 TLS
identities with the intended SANs and client or server usage on all strict
links. Keep CA and enrollment and policy signing keys with their named
custodians. Each service receives only its own private material and the
applicable trust anchors. Prepare fresh active snapshots for CCAAS and orderer
admin through the [service credential procedure](pq4.0b3-service-credentials.md).

## Verify the release before staging

Use the retained signature and the maintainer public key obtained through
the established authenticated channel. Set BUNDLE, TRUSTED, EVIDENCE and STAGE
to approved private absolute paths. BUNDLE/artifacts contains 16688762391.zip
and 16689276175.zip. Save the guard output and archive digests. Stop on any
mismatch.

~~~bash
set -euo pipefail
umask 077
candidate=785b8e2f8659208edf917d55ad961d87411de96d
tree=2c61713c6e6a923860b14767c422b77f6d633683
merge=e541bbdda97b4264d08d123945bab28db0182914
manifest=e62da440c0a99f695ef0c2c65f0141702df0bbc1116f1772d18f143c0495e3e8
guard=c393e70f7e30ca6d49a7f828d644e118c8311e48f8d355afb6f99c67d3961021
inventory=7aa82217faef8859c0c2230ed2df557c6af9ac00a4f40bd3e85e79f1cc15eef7
fingerprint=7c83dfed8c06f070cb71309c05a7ecd3ba45a2712724f7af2bd3497b4c70c553
test "$(git rev-parse "$candidate^{tree}")" = "$tree"
test "$(git rev-parse "$merge^{tree}")" = "$tree"
printf '%s  %s\n' "$manifest" "$BUNDLE/manifest.json" \
  "$guard" "$TRUSTED/pq45-release-guard.py" \
  "$inventory" "$TRUSTED/pq45-required-inventory.json" | sha256sum --check --strict
python3 -B "$TRUSTED/pq45-release-guard.py" \
  --inventory "$TRUSTED/pq45-required-inventory.json" --inventory-sha256 "$inventory" \
  --commit "$candidate" --tree "$tree" \
  --manifest "$BUNDLE/manifest.json" --signature "$BUNDLE/manifest.sig" \
  --public-key "$TRUSTED/pq45-maintainer-ed25519-public.pem" --fingerprint "$fingerprint" \
  --artifacts "$BUNDLE/artifacts" | tee "$EVIDENCE/release-guard.txt"
unzip -q "$BUNDLE/artifacts/16688762391.zip" 'bin/*' 'builder/bin/*' 'ccaas.tar.gz' -d "$STAGE"
~~~

[Maintainer verification inputs](https://github.com/vignatov/fabric-pq/pull/29#issuecomment-7679523696)
Ã‚Â· [Candidate archive](https://github.com/vignatov/fabric-pq/actions/runs/49143468416/artifacts/16688762391)
Ã‚Â· [PQ3 and compatibility archive](https://github.com/vignatov/fabric-pq/actions/runs/49143468426/artifacts/16689276175)

## Provision and start

1. On the controller, build configtxgen from the pinned candidate and
   pq45-staging from the handoff source using Go 1.27.4 and vendored
   dependencies. Record the controller tool digests. Render a PQ45Staging
   profile from the candidate's SampleAppChannelEtcdRaft template. Include
   both application MSPs with their TLS roots and anchor peers. Use a separate
   ordering MSP with its TLS roots, all three general orderer endpoints,
   and three Raft consenters. Use each orderer's exact hostname, port and TLS
   leaf in its consenter entry. Add PactwayPQTransportV1 under the channel
   capabilities and retain the template's other capabilities and lifecycle
   policies. Save the rendered config and block-zero hash.

   ~~~bash
   (cd "$CANDIDATE_SOURCE" && go build -mod=vendor -trimpath -o "$TOOLS/configtxgen" ./cmd/configtxgen)
   (cd "$HANDOFF_SOURCE" && go build -mod=vendor -trimpath -o "$TOOLS/pq45-staging" ./cmd/pq45-staging)
   FABRIC_CFG_PATH="$CHANNEL_CONFIG" "$TOOLS/configtxgen" \
     -profile PQ45Staging -channelID "$CHANNEL" -outputBlock "$GENESIS"
   ~~~

2. Generate two separate raw 32-byte private seeds for enrollment and policy
   signing with an approved random source, for example OpenSSL rand. Use
   private files under separate custody. Generate a new output directory for
   each node. Give orderers their managed admin credential directory and give
   peers their own managed CCAAS credential directory.

   ~~~bash
   "$TOOLS/pq45-staging" provision -channel "$CHANNEL" -network "$NETWORK" \
     -node "$ROLE_NAME" -role "$FABRIC_ROLE" -genesis "$GENESIS" \
     -authority-seed "$AUTHORITY_SEED" -policy-seed "$POLICY_SEED" \
     -service-credentials "$HOST_SERVICE_CREDENTIALS" -out "$NODE_BUNDLE"
   ~~~

   Install enrollment under /etc/fabric-pq/enrollment. Give those files
   root ownership, fabric-pq group-read permissions and protected ancestors.
   Copy activation under /var/lib/fabric-pq/activation. Keep the genesis
   anchor root-owned and group-readable in a root-owned, group-writable
   sticky state directory. The service owns the checkpoint and mutable
   records. For orderers copy the generated block-zero ledger into
   /var/lib/fabric-pq/orderer with service ownership. The controller writes
   it through Fabric's file ledger API. Initialize empty WAL and snapshot
   paths. Leave the peer ledger empty for managed join.

3. Stage the signed binaries in /opt/fabric-pq/bin. Orderers need orderer
   and pq-launcher. Peers need peer, pq-launcher, builder/bin/detect,
   builder/bin/build, builder/bin/release, and ccaas.tar.gz. CCAAS services
   need the signed ccaas executable. Verify signed controller CLI copies too.
   Install the candidate unit using the
   [managed service installer](../../scripts/install-pq-managed-service.sh)
   from a root-owned copy of the pinned source. Hash the unit's launcher
   copy at /usr/local/libexec/fabric-pq/pq-launcher as well.

   On every host, verify every applicable file at its final path before
   starting any service. Substitute the manifest-relative paths for that
   role. Keep the per-host output.

   ~~~bash
   python3 - "$SIGNED_MANIFEST" bin/peer bin/pq-launcher \
     builder/bin/detect builder/bin/build builder/bin/release ccaas.tar.gz <<'PY'
   import hashlib, json, pathlib, socket, sys
   files = json.loads(pathlib.Path(sys.argv[1]).read_bytes())["files"]
   for name in sys.argv[2:]:
       path = pathlib.Path("/opt/fabric-pq") / name
       with path.open("rb") as handle:
           actual = hashlib.file_digest(handle, "sha256").hexdigest()
       print(f"{socket.gethostname()} {actual} {path}")
       if actual != files[name]:
           sys.exit(f"candidate hash mismatch: {path}")
   PY
   receipt=$(sha256sum /usr/local/libexec/fabric-pq/pq-launcher)
   printf '%s\n' "$receipt"
   test "$(cut -d' ' -f1 <<<"$receipt")" = "$(jq -r '.files["bin/pq-launcher"]' "$SIGNED_MANIFEST")"
   ~~~

4. Render core.yaml and orderer.yaml under /etc/fabric-pq/fabric from the
   pinned samples. Set each node's own MSP, listen address, TLS certificate,
   private key, roots and client authentication. Set peer filesystemPath
   to /var/lib/fabric-pq/peer, orderer FileLedger.Location to
   /var/lib/fabric-pq/orderer, and orderer Raft WAL and snapshot paths under
   /var/lib/fabric-pq. Set orderer BootstrapMethod to none. Enable channel
   participation and strict admin and operations listeners. Use Prometheus
   for operations metrics. Use the general TLS leaf for each orderer's Raft
   identity in this shared-listener deployment. Enable peer Gateway and
   external gossip. Use a static org leader for the single peer per
   organization. Point the external builder at /opt/fabric-pq/builder,
   disable the VM endpoint, and restrict the native chaincode listener.
   Keep all units and configuration root-controlled. Give each service only
   its owned runtime state and private files.

   Use peer.json to map the complete signed package ID to that peer's own
   CCAAS endpoint and strict TLS credentials. Run each CCAAS service under
   its own provisioned account with the matching server.json, the signed
   ccaas executable and these environment variables.

   ~~~text
   FABRIC_PQ_TLS_PROFILE=pactway-pq-tls-v1
   FABRIC_PQ_SERVICE_CREDENTIALS=<private-service-directory>
   CHAINCODE_ID=b3-assets:d9e9c61bff87849b5abd7725c3a4bd3f97e3283aab15a70b895be31a357f491d
   CHAINCODE_SERVER_ADDRESS=<service-address:port>
   ~~~

5. Start both CCAAS services, then the orderers and the peers through systemd.
   Allow five minutes for managed readiness. Record service PID, readiness,
   Raft participation and both managed peer CCAAS startup checkpoints.
   Join each peer to the same block using its own organization administrator.
   Use the signed peer CLI with the pinned CLI config, selected peer endpoint
   and explicit mTLS credentials. Compare each live block zero to the
   provisioned hash using the controller inventory below.

   ~~~bash
   export FABRIC_PQ_TLS_PROFILE=pactway-pq-tls-v1
   export CORE_PEER_TLS_ENABLED=true CORE_PEER_TLS_CLIENTAUTHREQUIRED=true
   # For each org, set CORE_PEER_ADDRESS, CORE_PEER_LOCALMSPID,
   # CORE_PEER_MSPCONFIGPATH, CORE_PEER_TLS_ROOTCERT_FILE,
   # CORE_PEER_TLS_CLIENTCERT_FILE and CORE_PEER_TLS_CLIENTKEY_FILE.
   "$OSNADMIN" channel list --channelID "$CHANNEL" -o "$ORDERER_ADMIN_ADDRESS" \
     --ca-file "$ADMIN_CA" --client-cert "$ADMIN_CERT" --client-key "$ADMIN_KEY"
   "$PEER" channel join -b "$GENESIS"
   "$TOOLS/pq45-staging" blocks -inventory "$CONTROLLER" -journal "$EVIDENCE/genesis.jsonl" \
     -roles peer-a,peer-b,orderer-1,orderer-2,orderer-3 -numbers 0 -timeout 60s
   ~~~

6. Install the unchanged archive on each peer. As each org admin, retrieve
   the installed archive directly from that peer and verify both the ID and
   archive bytes. Approve the same b3-assets definition separately in both
   organizations. Confirm the two approvals and commit once. Record the
   definition and receipts.

   ~~~bash
   id=b3-assets:d9e9c61bff87849b5abd7725c3a4bd3f97e3283aab15a70b895be31a357f491d
   "$PEER" lifecycle chaincode install "$STAGE/ccaas.tar.gz"
   "$PEER" lifecycle chaincode queryinstalled --output json
   "$PEER" lifecycle chaincode getinstalledpackage --package-id "$id" --output-directory "$RECEIPTS"
   printf '%s  %s\n' "${id#*:}" "$RECEIPTS/$id.tar.gz" | sha256sum --check --strict
   policy="AND('${ORG_A_MSP}.member','${ORG_B_MSP}.member')"
   definition=(--channelID "$CHANNEL" --name b3-assets --version 1 --sequence 1 --signature-policy "$policy")
   ord=(-o "$ORDERER_ADDRESS" --tls --cafile "$ORDERER_CA" --clientauth \
     --certfile "$CLI_TLS_CERT" --keyfile "$CLI_TLS_KEY")
   "$PEER" lifecycle chaincode approveformyorg "${definition[@]}" --package-id "$id" "${ord[@]}"
   "$PEER" lifecycle chaincode checkcommitreadiness "${definition[@]}" --output json
   "$PEER" lifecycle chaincode commit "${definition[@]}" "${ord[@]}" \
     --peerAddresses "$PEER_A_ADDRESS" --tlsRootCertFiles "$PEER_A_CA" \
     --peerAddresses "$PEER_B_ADDRESS" --tlsRootCertFiles "$PEER_B_CA"
   "$PEER" lifecycle chaincode querycommitted --channelID "$CHANNEL" --name b3-assets
   ~~~

Capture successful inbound Gateway, cross-org endorsement, orderer Broadcast
and Deliver, Raft and both peer-to-CCAAS transports. Record actual endpoint
and leaf SHA-256, TLS 1.3, X25519MLKEM768, ML-DSA-65 endpoint identity and no
session resumption. Correlate timestamps with the successful transactions.
Use managed package, endpoint and server-leaf receipts on each peer and the
corresponding client-leaf log on each CCAAS process. Enable candidate
comm.tls debug logs and the gateway, chaincode and extcc debug scopes on the
relevant nodes during the evidence window.

## Rehearsal and recovery

The private controller JSON has fields Channel, MSPID, MSPDir, ClientCert,
ClientKey, Gateway, Peers and Orderers. Gateway names one peer role. Each
Peers or Orderers row has Role, Address, ServerName, Root and LeafSHA256.
Add MSPID only to peer rows. Supply address host:port, matching DNS SAN,
root PEM path, and lowercase SHA-256 of the DER server leaf. Name the roles
peer-a, peer-b, orderer-1, orderer-2 and orderer-3. The private operations
JSON maps each orderer role to ssh, unit and raft_id. Supply the approved
SSH destination, fabric-pq-managed.service, and the matching Raft ID
verified from genesis and startup logs. Preflight access to systemd, the
journal and service cgroup files.

Example private inputs with role names and addresses to replace before use.

~~~json
{
  "Channel": "pq45-staging",
  "MSPID": "SampleOrg",
  "MSPDir": "/run/pq45/settler/msp",
  "ClientCert": "/run/pq45/settler/tls.crt",
  "ClientKey": "/run/pq45/settler/tls.key",
  "Gateway": "peer-a",
  "Peers": [
    {"Role":"peer-a","Address":"peer-a.stage:7051","ServerName":"peer-a.stage","Root":"/run/pq45/peer-a-ca.pem","LeafSHA256":"<peer-a-pin>","MSPID":"SampleOrg"},
    {"Role":"peer-b","Address":"peer-b.stage:7051","ServerName":"peer-b.stage","Root":"/run/pq45/peer-b-ca.pem","LeafSHA256":"<peer-b-pin>","MSPID":"SecondOrg"}
  ],
  "Orderers": [
    {"Role":"orderer-1","Address":"orderer-1.stage:7050","ServerName":"orderer-1.stage","Root":"/run/pq45/orderer-ca.pem","LeafSHA256":"<orderer-1-pin>"},
    {"Role":"orderer-2","Address":"orderer-2.stage:7050","ServerName":"orderer-2.stage","Root":"/run/pq45/orderer-ca.pem","LeafSHA256":"<orderer-2-pin>"},
    {"Role":"orderer-3","Address":"orderer-3.stage:7050","ServerName":"orderer-3.stage","Root":"/run/pq45/orderer-ca.pem","LeafSHA256":"<orderer-3-pin>"}
  ]
}
~~~

~~~json
{
  "orderer-1": {"ssh":"staging-ops@orderer-1.stage","unit":"fabric-pq-managed.service","raft_id":1},
  "orderer-2": {"ssh":"staging-ops@orderer-2.stage","unit":"fabric-pq-managed.service","raft_id":2},
  "orderer-3": {"ssh":"staging-ops@orderer-3.stage","unit":"fabric-pq-managed.service","raft_id":3}
}
~~~

Verify the leader from the strict operations Prometheus endpoint and
cross-check all three orderers' channel-specific consensus_etcdraft_is_leader
metrics against the Raft leader logs. The driver checks the leader again
after baseline and aborts before stopping a member if the target changed.
Use a new run ID and output directory.

~~~bash
python3 -B "$HANDOFF_SOURCE/scripts/pq45-staging-rehearsal.py" \
  --run-id "$RUN_ID" --client "$TOOLS/pq45-staging" --inventory "$CONTROLLER" \
  --operations "$OPERATIONS" --expected-leader "$LEADER_ROLE" --output "$RUN_EVIDENCE"
~~~

- Run 30 baseline, 10 outage and 10 post-rejoin settlements serially.
  The driver submits fixture InitAsset through Gateway. For each result
  it requires both organizations' endorsements, direct peer VALID, the
  same transaction ID, block number and header hash, and a direct Endorser
  Get returning the same expected value. The TLS pin and endpoint appear
  on each peer receipt.
- Allow one retry for transient endorsement failures before Submit. On
  ambiguous Submit, reconcile the original ID against both peers. If its
  outcome stays unresolved at the 60-second logical deadline, fail it and
  retain the attempt. Count each logical key once, retaining all transaction
  IDs, errors, timeouts and retries.
- Arm a host-local watchdog before stopping the leader. It requests managed
  restoration at 11 minutes. Confirm continuous absence with the unit
  journal, inactive state, MainPID and cgroup population. Require agreement
  on a surviving leader within 60 seconds. Stop starting settlements at
  T+9m30s and finish outage block collection at T+10m30s. Fetch each outage
  block from both survivors as it commits. Save the agreed header hash and
  ordered transaction digests before requesting restoration. Any incomplete
  batch fails Quorum. Request a managed start on completion, abort or timeout.
  If the controller disconnects, the armed timer requests restoration.
  The named operator checks the timer and original unit and immediately
  requests a managed start if it is still inactive at the watchdog deadline.
  By T+12m, require the unit to be active with a positive MainPID present in
  its service cgroup and a new systemd invocation ID. Save the request and
  the live-process receipts separately. Keep the original state and
  interrupted evidence.
- Within five minutes of the managed start request, fetch the last outage
  block directly from the returning member and match its header hash and
  ordered transaction digests to the saved survivor receipt. Compare every
  outage block across all three endpoints and verify each result against
  that block's saved receipt. For the final post-rejoin checkpoint, require
  that all three orderers serve matching Fabric header hashes and exact
  ordered transaction bytes. [Raft recovery fixture](https://github.com/vignatov/fabric-pq/blob/785b8e2f8659208edf917d55ad961d87411de96d/cmd/pq-launcher/pq45_acceptance_linux_test.go#L285)

## Review and handoff

Have a second operator replay the fresh deployment from this runbook with
fresh state and test credentials. Save their readiness, genesis and package
receipts and any manual intervention. Fresh deployment requires a clean
independent replay.

Keep fabric.jsonl, operations.jsonl, summary.json, unit journal exports,
per-host candidate hashes, package retrievals, replay notes and the guard
receipt in restricted storage. Sanitize copies before linking them in the
draft PR. Report sample count, nearest-rank p50 and p95, maximum, errors,
retries and timeouts by batch. Measure first Gateway Submit to the later
peer VALID receipt. Also report confirmed process absence to first
dual-peer VALID, watchdog arming to verified live process, and managed
start request to verified catch-up. Apply the frozen deadlines for pass/fail and treat percentiles as serial
observations. Record the sanitized topology, transaction IDs, block IDs
and digests, and failed attempts alongside the six gate decisions.

Mark all six gates PASS, FAIL, or not run in the
[acceptance record](pq4.5-staging-evidence.md). Recommend staging go only
when all six pass. Keep PQ41-F01 open and record partner-pilot blockers
separately.
