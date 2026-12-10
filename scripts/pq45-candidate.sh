#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

out=$1
head=$2
repo=$(git rev-parse --show-toplevel)
cd "$repo"
test "$(git rev-parse HEAD)" = "$head"
git merge-base --is-ancestor 45f015576896bad05c11482bc35765bbcbc124c1 HEAD
test -z "$(git status --porcelain --untracked-files=all)"
. /etc/os-release
[[ "$ID/$VERSION_ID" == ubuntu/24.04 && -d /run/systemd/system ]]
export GOFIPS140=off GOTOOLCHAIN=local
[[ "$(go env GOVERSION GOOS GOARCH)" == $'go1.27.4\nlinux\namd64' ]]
vm=/var/lib/pq45-candidate
scratch=$(mktemp -d "$RUNNER_TEMP/pq45-scratch.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$out"/{bin,builder/bin}
for name in peer orderer pq-launcher osnadmin pq-rollout-supervisor; do
    go build -mod=vendor -trimpath -o "$out/bin/$name" "./cmd/$name"
done
go build -mod=vendor -trimpath -o "$out/bin/ccaas" ./integration/pq3
for phase in detect build release; do
    (cd ccaas_builder && go build -mod=readonly -trimpath -o "$out/builder/bin/$phase" "./cmd/$phase")
done
go test -mod=vendor -c -o "$scratch/launcher.test" ./cmd/pq-launcher
python3 scripts/pq45-collect.py build "$out"
sudo mkdir -m 0755 "$vm"
sudo useradd --system --user-group --shell /usr/sbin/nologin fabric-pq45
sudo cp -R -- "$out/bin" "$out/builder" "$out/ccaas.tar.gz" "$vm/"
sudo chmod -R go-w "$vm"
sudo python3 scripts/pq45-collect.py stage "$out/build.json" "$vm" > "$out/staging.json"

status=0
go tool test2json -t -p github.com/hyperledger/fabric/cmd/pq-launcher sudo env \
    GOFIPS140=off GOTOOLCHAIN=local "PATH=$PATH" PQ40B3_REQUIRED=1 "PQ45_VM_ROOT=$vm" \
    "PQ45_COMMIT=$head" "PQ45_TREE=$(git rev-parse 'HEAD^{tree}')" \
    "PQ40E_MANAGED_PEER=$vm/bin/peer" "PQ40E_MANAGED_ORDERER=$vm/bin/orderer" \
    "PQ45_LAUNCHER=$vm/bin/pq-launcher" "PQ45_SUPERVISOR=$vm/bin/pq-rollout-supervisor" \
    "PQ40B3_OSNADMIN=$vm/bin/osnadmin" "PQ40B3_CHAINCODE=$vm/bin/ccaas" \
    "PQ40B3_BUILDER=$vm/builder" "PQ45_CCAAS_PACKAGE=$vm/ccaas.tar.gz" \
    "$scratch/launcher.test" -test.v=test2json -test.count=1 -test.timeout=25m \
    -test.run '^TestPQ45CandidateLifecycle$' > "$scratch/lifecycle.jsonl" || status=$?

if (( status == 0 )); then
    PQ40E_MANAGED_PEER="$vm/bin/peer" PQ40E_MANAGED_ORDERER="$vm/bin/orderer" \
        go tool test2json -t -p github.com/hyperledger/fabric/cmd/pq-launcher \
        "$scratch/launcher.test" -test.v=test2json -test.count=1 -test.timeout=12m \
        -test.run '^Test(PQ40B2ManagedTwoOrganizationTransaction|PQ40B2BaselineListenerRejectsCapabilityChannels)$' \
        > "$scratch/controls.jsonl" || status=$?
fi
python3 scripts/pq45-collect.py lifecycle "$out" "$scratch" "$status"
