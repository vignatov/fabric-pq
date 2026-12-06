#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [[ $EUID -ne 0 || $# -ne 1 ]]; then
    echo "usage: sudo $0 /absolute/path/to/pq-rollout-supervisor" >&2
    exit 2
fi

binary=$1
destination=/usr/local/libexec/fabric-pq
if [[ $binary != /* || ! -f $binary || ! -x $binary ]]; then
    echo "supervisor must be an absolute executable path" >&2
    exit 1
fi

command -v getfacl >/dev/null || { echo "getfacl is required" >&2; exit 1; }
id fabric-pq >/dev/null
getent group fabric-pq >/dev/null

check_root_owned_path() {
    local path=$1 resolved owner mode acl
    resolved=$(realpath -e -- "$path")
    [[ $resolved == "$path" ]] || { echo "symlink in trusted path: $path" >&2; return 1; }
    while :; do
        read -r owner mode < <(stat -c '%u %a' -- "$path")
        if [[ $owner != 0 ]] || (( (8#$mode & 0022) != 0 )); then
            echo "path is not root-owned and non-writable by others: $path" >&2
            return 1
        fi
        acl=$(getfacl -cp -- "$path") || return 1
        if grep -Eq '^(user|group):[^:]+:|^default:' <<< "$acl"; then
            echo "path has an extended or default ACL: $path" >&2
            return 1
        fi
        [[ $path == / ]] && break
        path=$(dirname -- "$path")
    done
}

check_root_owned_path "$binary"
check_root_owned_path /usr/local/libexec
if [[ -L $destination || -L $destination/pq-rollout-supervisor ]]; then
    echo "refusing a symlink at the supervisor installation destination" >&2
    exit 1
fi
install -d -o root -g root -m 0755 "$destination"
install -o root -g root -m 0755 -- "$binary" "$destination/pq-rollout-supervisor"
echo "Installed the root-only supervisor. Do not create an auto-started supervisor unit."
