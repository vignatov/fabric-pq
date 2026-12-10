#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"
artifacts=${RUNNER_TEMP:-/tmp}/pq40b4-f02
mkdir -p "$artifacts/bin"
checkout=$(git rev-parse HEAD)
tree=$(git rev-parse 'HEAD^{tree}')
coverage=regression-only
reviewed_tree=''
if [[ -n "${PQ44_REVIEWED_HEAD:-}" ]]; then
    if [[ "$checkout" == "$PQ44_REVIEWED_HEAD" ]]; then
        reviewed_tree=$tree
        coverage=reviewed-head
    else
        test "${PQ44_F02_REQUIRE_HEAD:-0}" = 0
        test "$(git rev-parse HEAD^2)" = "$PQ44_REVIEWED_HEAD"
        reviewed_tree=$(git rev-parse 'HEAD^2^{tree}')
        if [[ "$tree" == "$reviewed_tree" ]]; then
            coverage=matching-merge-tree
        fi
    fi
fi
{
    printf 'checkout_commit=%s\ncheckout_tree=%s\nreviewed_head=%s\nreviewed_tree=%s\ncoverage=%s\n' \
        "$checkout" "$tree" "${PQ44_REVIEWED_HEAD:-}" "$reviewed_tree" "$coverage"
    printf 'workflow=%s\njob=%s\nrun=%s\nattempt=%s\n' \
        "${GITHUB_WORKFLOW:-}" "${GITHUB_JOB:-}" "${GITHUB_RUN_ID:-}" "${GITHUB_RUN_ATTEMPT:-}"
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
raw=$(mktemp "${RUNNER_TEMP:-/tmp}/pq44-f02.XXXXXXXX")
trap 'rm -f -- "$raw"' EXIT
status=0
go tool test2json -t -p github.com/hyperledger/fabric/cmd/pq-rollout-supervisor sudo env \
    PQ40B4_F02_DISPOSABLE_VM=1 \
    PQ40B4_F02_ORDERER="$artifacts/bin/orderer" \
    PQ40B4_F02_LAUNCHER="$artifacts/bin/pq-launcher" \
    PQ40B4_F02_OSNADMIN="$artifacts/bin/osnadmin" \
    PQ40B4_F02_SUPERVISOR="$artifacts/bin/pq-rollout-supervisor" \
    "$artifacts/bin/f02-vm.test" -test.v=test2json -test.count=1 -test.timeout=20m \
    -test.run '^TestPQ40B4F02DisposableVM$' > "$raw" || status=$?
python3 scripts/pq44-transport-evidence.py vm "$artifacts" "$raw" "$status"
