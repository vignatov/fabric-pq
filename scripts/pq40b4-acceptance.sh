#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: bash scripts/pq40b4-acceptance.sh OUTPUT_DIRECTORY\n' >&2
    exit 2
fi

export GOFIPS140=off GOTOOLCHAIN=local
export PQ40B3_REQUIRED=1

OUT=$(realpath -m "$1")
cd "$(git rev-parse --show-toplevel)"
if [[ "$(go env GOVERSION GOOS)" != $'go1.27.4\nlinux' ]]; then
    printf 'B.4 requires Go 1.27.4 on Ubuntu 24.04\n' >&2
    exit 2
fi
. /etc/os-release
if [[ "$ID" != ubuntu || "$VERSION_ID" != 24.04 ]]; then
    printf 'B.4 requires Ubuntu 24.04\n' >&2
    exit 2
fi

baseline=c659bae6de5fd1c7bb9689f8d79d1143e6de1892
git merge-base --is-ancestor "$baseline" HEAD
if [[ -n "$(git status --porcelain)" ]]; then
    printf 'B.4 evidence requires a clean checkout\n' >&2
    exit 2
fi

mkdir -p "$OUT"
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT
{
    git log -1 --format='commit=%H%ntree=%T%nparents=%P'
    printf 'baseline=%s\nubuntu=%s\n' "$baseline" "$VERSION_ID"
    printf 'run=%s\nattempt=%s\njob=%s\n' "${GITHUB_RUN_ID:-local}" "${GITHUB_RUN_ATTEMPT:-local}" "${GITHUB_JOB:-local}"
    go version
    uname -smr
    go env -json GOOS GOARCH CGO_ENABLED GOFIPS140 GOTOOLCHAIN
    sha256sum go.mod go.sum vendor/modules.txt ccaas_builder/go.mod ccaas_builder/go.sum
} | tee "$OUT/provenance.log"

mkdir -p "$scratch/builder/bin"
go build -mod=vendor -o "$scratch/peer" ./cmd/peer
go build -mod=vendor -o "$scratch/orderer" ./cmd/orderer
go build -mod=vendor -o "$scratch/osnadmin" ./cmd/osnadmin
go build -mod=vendor -o "$scratch/ccaas" ./integration/pq3
for phase in detect build release; do
    (cd ccaas_builder && go build -trimpath -o "$scratch/builder/bin/$phase" "./cmd/$phase")
done
(cd "$scratch" && sha256sum peer orderer osnadmin ccaas builder/bin/*) | tee -a "$OUT/provenance.log"

run_status=0
PQ40E_MANAGED_PEER="$scratch/peer" PQ40E_MANAGED_ORDERER="$scratch/orderer" \
    PQ40B3_OSNADMIN="$scratch/osnadmin" PQ40B3_CHAINCODE="$scratch/ccaas" PQ40B3_BUILDER="$scratch/builder" \
    go test -mod=vendor -race -count=1 -v -timeout=12m \
        -run '^TestPQ40B4Managed(CCAASPublication|StaleQuorumRead)$' ./cmd/pq-launcher 2>&1 | cat > "$scratch/process.log" || run_status=$?
printf 'test_exit=%s\n' "$run_status" | tee -a "$OUT/provenance.log"
# Retain only provenance, explicitly logged public evidence and test verdicts.
# Assertion locations aid diagnosis without retaining raw fixture diagnostics.
awk '/^[[:space:]]*--- (PASS|FAIL|SKIP):|^=== RUN|^PASS$|^FAIL[[:space:]]|^ok[[:space:]]|^[[:space:]]+Error Trace:[[:space:]]*[^[:space:]]+_test\.go:[0-9]+|^[[:space:]]+[^[:space:]]+:[0-9]+: (B[34]-|managed .* peer committed VALID)/' \
    "$scratch/process.log" | tee "$OUT/process.log"

if (( run_status != 0 )); then
    exit "$run_status"
fi
if grep -Eq '^[[:space:]]*--- SKIP:' "$OUT/process.log" ||
    ! grep -q '^--- PASS: TestPQ40B4ManagedCCAASPublication ' "$OUT/process.log" ||
    ! grep -q '^--- PASS: TestPQ40B4ManagedStaleQuorumRead ' "$OUT/process.log"; then
    printf 'Required B.4 process test did not pass\n' >&2
    exit 1
fi
