#!/usr/bin/env bash
# Probe the Linux network-lab capabilities needed by VecSpear simulations.
#
# Linux only. Requires root (or CAP_NET_ADMIN), iproute2, nftables and tc.
# It creates two temporary namespaces and removes only those on exit.
#
# Usage: ./wsl-probe.sh    (or any Linux host with the same tools)

set -u

failures=0
ok() { printf 'PASS  %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }

if [[ "$(uname -s)" != Linux ]]; then
    echo "error: Linux required" >&2
    exit 1
fi
if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root (or grant CAP_NET_ADMIN)" >&2
    exit 1
fi

echo "== environment"
uname -a
cat /etc/os-release 2>/dev/null | head -3
for tool in ip tc nft python3; do
    if command -v "$tool" >/dev/null 2>&1; then
        ok "tool $tool"
    else
        bad "tool $tool missing"
    fi
done

ns_a=vs-probe-a-$$
ns_b=vs-probe-b-$$
cleanup() {
    ip netns del "$ns_a" 2>/dev/null || true
    ip netns del "$ns_b" 2>/dev/null || true
    ip link del vs-probe-br 2>/dev/null || true
}
trap cleanup EXIT

if ! ip netns add "$ns_a" 2>/dev/null || ! ip netns add "$ns_b" 2>/dev/null; then
    bad "network namespaces"
    exit 1
fi
ok "network namespaces"
ip netns exec "$ns_a" ip link set lo up
ip netns exec "$ns_b" ip link set lo up

# Loopback inside a fresh namespace (the root namespace may be broken on WSL2).
if ip netns exec "$ns_a" python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
s.settimeout(2)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.sendto(b"x", s.getsockname())
assert s.recvfrom(8)[0] == b"x"
PY
then
    ok "UDP loopback in namespace"
else
    bad "UDP loopback in namespace"
fi

if ip link add vs-probe-a type veth peer name vs-probe-b 2>/dev/null; then
    ip link set vs-probe-a netns "$ns_a"
    ip link set vs-probe-b netns "$ns_b"
    ip -n "$ns_a" addr add 10.99.0.1/24 dev vs-probe-a
    ip -n "$ns_b" addr add 10.99.0.2/24 dev vs-probe-b
    ip -n "$ns_a" -6 addr add fd00:99::1/64 dev vs-probe-a nodad
    ip -n "$ns_b" -6 addr add fd00:99::2/64 dev vs-probe-b nodad
    ip -n "$ns_a" link set vs-probe-a up
    ip -n "$ns_b" link set vs-probe-b up
    if ip netns exec "$ns_b" ping -c 1 -W 2 10.99.0.1 >/dev/null 2>&1; then
        ok "veth IPv4"
    else
        bad "veth IPv4"
    fi
    if ip netns exec "$ns_b" ping -6 -c 1 -W 2 fd00:99::1 >/dev/null 2>&1; then
        ok "veth IPv6"
    else
        bad "veth IPv6"
    fi
    if ip netns exec "$ns_a" tc qdisc add dev vs-probe-a root \
        netem delay 10ms loss 2% reorder 10% 50% 2>/dev/null \
        && ip netns exec "$ns_a" tc qdisc show dev vs-probe-a | grep -q netem; then
        ok "tc netem delay/loss/reorder"
    else
        bad "tc netem delay/loss/reorder"
    fi
else
    bad "veth pair"
fi

if command -v nft >/dev/null 2>&1; then
    if ip netns exec "$ns_a" nft add table ip vsprobe 2>/dev/null \
        && ip netns exec "$ns_a" nft add chain ip vsprobe post \
            '{ type nat hook postrouting priority 100 ; }' 2>/dev/null \
        && ip netns exec "$ns_a" nft add rule ip vsprobe post \
            masquerade 2>/dev/null; then
        ok "nftables masquerade"
        ip netns exec "$ns_a" nft delete table ip vsprobe 2>/dev/null || true
    else
        bad "nftables masquerade"
    fi
else
    bad "nftables"
fi

if ip link add vs-probe-br type bridge 2>/dev/null; then
    ok "bridge"
    ip link del vs-probe-br
else
    bad "bridge"
fi

echo "== result"
if [[ "$failures" -eq 0 ]]; then
    echo "ALL CHECKS PASSED"
    exit 0
fi
echo "$failures CHECK(S) FAILED"
exit 1
