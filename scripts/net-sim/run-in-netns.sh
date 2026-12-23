#!/usr/bin/env bash
# Run one command string inside a fresh Linux network namespace.
#
# Linux only. Requires root (or CAP_NET_ADMIN) and iproute2.
# The namespace is removed on exit; nothing outside it is changed.
#
# Usage: run-in-netns.sh '<command string>'
# Example:
#   CARGO_TARGET_DIR=/root/vs-target \
#     ./run-in-netns.sh 'cargo test --workspace --locked --offline'

set -euo pipefail

if [[ "$(uname -s)" != Linux ]]; then
    echo "error: Linux network namespaces are required" >&2
    exit 1
fi
if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root (or grant CAP_NET_ADMIN)" >&2
    exit 1
fi
if [[ $# -ne 1 ]]; then
    echo "usage: $0 '<command string>'" >&2
    exit 1
fi
command -v ip >/dev/null 2>&1 || {
    echo "error: iproute2 is required" >&2
    exit 1
}

namespace="vs-run-$$"
cleanup() {
    ip netns del "$namespace" 2>/dev/null || true
}
trap cleanup EXIT

ip netns add "$namespace"
ip netns exec "$namespace" ip link set lo up
# The host's root namespace may have an unusable loopback (observed on WSL2
# with VirtioProxy networking). A fresh namespace has a working one.
ip netns exec "$namespace" env \
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/root/vs-target}" \
    bash -lc "$1"
