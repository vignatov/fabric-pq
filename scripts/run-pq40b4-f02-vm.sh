#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"
artifacts=${RUNNER_TEMP:-/tmp}/pq40b4-f02
mkdir -p "$artifacts/bin"
{
    git -C "$root" rev-parse HEAD
    git -C "$root" rev-parse 'HEAD^{tree}'
    go version
    uname -a
} > "$artifacts/provenance.log"
(
    cd "$root"
    export GOFIPS140=off GOTOOLCHAIN=local
    go build -mod=vendor -o "$artifacts/bin/orderer" ./cmd/orderer
    go build -mod=vendor -o "$artifacts/bin/pq-launcher" ./cmd/pq-launcher
    go build -mod=vendor -o "$artifacts/bin/osnadmin" ./cmd/osnadmin
    go build -mod=vendor -o "$artifacts/bin/pq-rollout-supervisor" ./cmd/pq-rollout-supervisor
    go test -mod=vendor -c -o "$artifacts/bin/f02-vm.test" ./cmd/pq-rollout-supervisor
)
sha256sum "$artifacts"/bin/* >> "$artifacts/provenance.log"
sudo env \
    PQ40B4_F02_DISPOSABLE_VM=1 \
    PQ40B4_F02_ORDERER="$artifacts/bin/orderer" \
    PQ40B4_F02_LAUNCHER="$artifacts/bin/pq-launcher" \
    PQ40B4_F02_OSNADMIN="$artifacts/bin/osnadmin" \
    PQ40B4_F02_SUPERVISOR="$artifacts/bin/pq-rollout-supervisor" \
    "$artifacts/bin/f02-vm.test" -test.v -test.timeout=20m 2>&1 | tee "$artifacts/process.log"
