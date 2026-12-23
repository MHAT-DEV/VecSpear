#!/usr/bin/env bash
# Live netlink adapter check: observe a veth interface and address change.
#
# Linux only, root/CAP_NET_ADMIN. Build the example first:
#   cargo build -p vecspear-transport --example netwatch_live
#
# Usage: ./netwatch-live.sh [path-to-netwatch_live]
#
# Creates and removes exactly one temporary namespace. It changes no host
# interface.

set -euo pipefail

BIN="${1:-${VS_NETWATCH_BIN:-/root/vs-target/debug/examples/netwatch_live}}"
[[ -x "$BIN" ]] || {
    echo "error: netwatch_live binary not found at $BIN" >&2
    exit 1
}
[[ "$(uname -s)" == Linux ]] || {
    echo "error: Linux network namespaces are required" >&2
    exit 1
}
[[ "${EUID}" -eq 0 ]] || {
    echo "error: run as root" >&2
    exit 1
}

namespace="vs-netwatch-$$"
output="$(mktemp)"
cleanup() {
    ip netns del "$namespace" 2>/dev/null || true
    rm -f "$output"
}
trap cleanup EXIT

ip netns add "$namespace"
ip netns exec "$namespace" ip link set lo up
ip netns exec "$namespace" "$BIN" >"$output" 2>&1 &
watcher=$!

sleep 2
ip netns exec "$namespace" ip link add vsa type veth peer name vsb
ip netns exec "$namespace" ip link set vsb up
ip netns exec "$namespace" ip link set vsa up
ip netns exec "$namespace" ip addr add 10.99.0.1/24 dev vsa
sleep 1
ip netns exec "$namespace" ip link set vsa down
sleep 1
ip netns exec "$namespace" ip link del vsa

wait "$watcher" || true
cat "$output"
