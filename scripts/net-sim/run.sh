#!/usr/bin/env bash
# Reproducible Linux network scenarios for VecSpear connectivity work.
#
# Linux only. Requires root (or CAP_NET_ADMIN), iproute2, nftables and tc.
# This script installs nothing and changes nothing outside the temporary
# network namespaces it creates and removes.
#
# Usage:
#   ./run.sh <scenario> [client-command] [server-command]
#
# With no commands it builds the topology, prints the address plan and tears it
# down. Commands run with `bash -c` inside their namespace and receive:
#   VS_SCENARIO, VS_SERVER_IP, VS_SERVER_IPV6, VS_CLIENT_IP, VS_CLIENT_IPV6
#
# The scenario manifest is scenarios.tsv. NAT modes are approximations built
# from nftables and conntrack, not carrier equipment.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCENARIOS_FILE="$SCRIPT_DIR/scenarios.tsv"

NS_CLIENT=vs-client
NS_SERVER=vs-server
NS_R1=vs-r1
NS_R2=vs-r2

usage() {
    cat <<'EOF'
Usage: ./run.sh <scenario> [client-command] [server-command]

Builds a temporary Linux network-namespace topology from scenarios.tsv and
runs the optional commands inside it. With no commands it validates the
topology and tears it down.

Environment for the commands:
  VS_SCENARIO  VS_SERVER_IP  VS_SERVER_IPV6  VS_CLIENT_IP  VS_CLIENT_IPV6

Requires root (or CAP_NET_ADMIN), iproute2, nftables and tc. It installs
nothing and removes every namespace on exit.
EOF
    exit "${1:-1}"
}

require_linux_tools() {
    [[ "$(uname -s)" == Linux ]] || {
        echo "error: this script requires Linux network namespaces" >&2
        exit 1
    }
    [[ "${EUID}" -eq 0 ]] || {
        echo "error: run as root (or grant CAP_NET_ADMIN)" >&2
        exit 1
    }
    local tool
    for tool in ip nft tc awk; do
        command -v "$tool" >/dev/null 2>&1 || {
            echo "error: missing $tool; install it yourself (this script never installs)" >&2
            exit 1
        }
    done
}

cleanup() {
    local namespace
    for namespace in "$NS_CLIENT" "$NS_SERVER" "$NS_R1" "$NS_R2"; do
        ip netns del "$namespace" 2>/dev/null || true
    done
}
trap cleanup EXIT

create_namespace() {
    ip netns add "$1"
    ip -n "$1" link set lo up
}

veth_pair() {
    local left=$1 right=$2 left_ns=$3 right_ns=$4
    ip link add "$left" type veth peer name "$right"
    ip link set "$left" netns "$left_ns"
    ip link set "$right" netns "$right_ns"
    ip -n "$left_ns" link set "$left" up
    ip -n "$right_ns" link set "$right" up
}

forwarding() {
    local namespace=$1
    ip netns exec "$namespace" sysctl -q -w net.ipv4.ip_forward=1
    ip netns exec "$namespace" sysctl -q -w net.ipv6.conf.all.forwarding=1
}

build_topology() {
    local nat=$1 family=$2

    create_namespace "$NS_CLIENT"
    create_namespace "$NS_SERVER"
    create_namespace "$NS_R1"

    # Segment A: client <-> router 1.
    veth_pair vs-ca vs-r1a "$NS_CLIENT" "$NS_R1"
    ip -n "$NS_CLIENT" addr add 10.10.0.2/24 dev vs-ca
    ip -n "$NS_CLIENT" addr add fd00:a::2/64 dev vs-ca nodad
    ip -n "$NS_R1" addr add 10.10.0.1/24 dev vs-r1a
    ip -n "$NS_R1" addr add fd00:a::1/64 dev vs-r1a nodad
    ip -n "$NS_CLIENT" route add default via 10.10.0.1
    ip -n "$NS_CLIENT" -6 route add default via fd00:a::1

    if [[ "$nat" == cgnat ]]; then
        create_namespace "$NS_R2"
        # Segment B: router 1 <-> router 2.
        veth_pair vs-r1b vs-r2a "$NS_R1" "$NS_R2"
        ip -n "$NS_R1" addr add 10.20.0.1/24 dev vs-r1b
        ip -n "$NS_R1" addr add fd00:b::1/64 dev vs-r1b nodad
        ip -n "$NS_R2" addr add 10.20.0.2/24 dev vs-r2a
        ip -n "$NS_R2" addr add fd00:b::2/64 dev vs-r2a nodad
        # Segment C: router 2 <-> server.
        veth_pair vs-r2c vs-sa "$NS_R2" "$NS_SERVER"
        ip -n "$NS_R2" addr add 10.30.0.1/24 dev vs-r2c
        ip -n "$NS_R2" addr add fd00:c::1/64 dev vs-r2c nodad
        ip -n "$NS_SERVER" addr add 10.30.0.2/24 dev vs-sa
        ip -n "$NS_SERVER" addr add fd00:c::2/64 dev vs-sa nodad
        ip -n "$NS_SERVER" route add default via 10.30.0.1
        ip -n "$NS_SERVER" -6 route add default via fd00:c::1
        ip -n "$NS_R2" route add default via 10.20.0.1
        ip -n "$NS_R2" -6 route add default via fd00:b::1
        ip -n "$NS_R1" route add 10.30.0.0/24 via 10.20.0.2
        ip -n "$NS_R1" -6 route add fd00:c::/64 via fd00:b::2
        ip -n "$NS_R2" route add 10.10.0.0/24 via 10.20.0.1
        ip -n "$NS_R2" -6 route add fd00:a::/64 via fd00:b::1
        SERVER_IP=10.30.0.2
        SERVER_IPV6=fd00:c::2
        forwarding "$NS_R2"
        # Double masquerade: A -> B on r1, B -> C on r2.
        ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vsnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.10.0.0/24 masquerade
    }
}
EOF
        ip netns exec "$NS_R2" nft -f - <<'EOF'
table ip vsnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.20.0.0/24 masquerade
    }
}
EOF
    else
        # Segment B: router 1 <-> server.
        veth_pair vs-r1b vs-sa "$NS_R1" "$NS_SERVER"
        ip -n "$NS_R1" addr add 10.20.0.1/24 dev vs-r1b
        ip -n "$NS_R1" addr add fd00:b::1/64 dev vs-r1b nodad
        ip -n "$NS_SERVER" addr add 10.20.0.2/24 dev vs-sa
        ip -n "$NS_SERVER" addr add fd00:b::2/64 dev vs-sa nodad
        ip -n "$NS_SERVER" route add default via 10.20.0.1
        ip -n "$NS_SERVER" -6 route add default via fd00:b::1
        SERVER_IP=10.20.0.2
        SERVER_IPV6=fd00:b::2

        case "$nat" in
            restricted)
                ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vsnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.10.0.0/24 masquerade
    }
}
EOF
                ;;
            symmetric)
                # fully-random port allocation approximates an
                # address-and-port-dependent mapping. Requires a recent nft.
                ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vsnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.10.0.0/24 masquerade fully-random
    }
}
EOF
                ;;
            filter)
                ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vsfilter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
        ip daddr 10.10.0.2 meta l4proto udp drop
    }
}
EOF
                ;;
            block)
                ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vsfilter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip daddr 10.10.0.2 meta l4proto udp drop
    }
}
EOF
                ;;
            none) ;;
            *)
                echo "error: unknown nat mode $nat" >&2
                exit 1
                ;;
        esac
    fi

    CLIENT_IPV6=fd00:a::2
    if [[ "$family" == ipv6 ]]; then
        CLIENT_IP=$CLIENT_IPV6
        SERVER_EXPORT=$SERVER_IPV6
    else
        CLIENT_IP=10.10.0.2
        SERVER_EXPORT=$SERVER_IP
    fi

    forwarding "$NS_R1"
}

apply_impairment() {
    local loss=$1 delay=$2 jitter=$3 reorder=$4
    if (( loss > 0 || delay > 0 || reorder > 0 )); then
        local reorder_args=()
        if (( reorder > 0 )); then
            reorder_args=(reorder "${reorder}%" 50%)
        fi
        if (( delay > 0 && jitter > 0 )); then
            ip netns exec "$NS_CLIENT" tc qdisc add dev vs-ca root \
                netem loss "${loss}%" delay "${delay}ms" "${jitter}ms" "${reorder_args[@]}"
        else
            ip netns exec "$NS_CLIENT" tc qdisc add dev vs-ca root \
                netem loss "${loss}%" delay "${delay}ms" "${reorder_args[@]}"
        fi
    fi
}

renumber() {
    local namespace=$1 device=$2 old=$3 new=$4
    # Add first so there is no window without a route on the subnet.
    ip -n "$namespace" addr add "${new}/24" dev "$device"
    ip -n "$namespace" addr del "${old}/24" dev "$device"
}

# Wait until the two-peers phase log contains the named AttemptPhase marker.
# The log is written live from ConnectivityMetrics attempt phases; each line is
# "<attempt>\t<phase>". Returns non-zero when the marker is not observed in time.
wait_for_phase() {
    local phase=$1 log=$2 timeout_s=${3:-8}
    [[ -n "$log" ]] || return 2
    local deadline=$((SECONDS + timeout_s))
    while (( SECONDS <= deadline )); do
        if [[ -f "$log" ]] && awk -F $'\t' -v p="$phase" '$NF == p { found=1 } END { exit found ? 0 : 1 }' "$log" 2>/dev/null; then
            return 0
        fi
        sleep 0.01
    done
    return 1
}

apply_action() {
    local action=$1 nat=$2
    local server_old=10.20.0.2
    local server_device=vs-sa
    if [[ "$nat" == cgnat ]]; then
        server_old=10.30.0.2
    fi
    case "$action" in
        none) ;;
        renumber_client)
            renumber "$NS_CLIENT" vs-ca 10.10.0.2 10.10.0.3
            ;;
        renumber_server)
            renumber "$NS_SERVER" "$server_device" "$server_old" "${server_old%.*}.3"
            ;;
        renumber_both)
            renumber "$NS_CLIENT" vs-ca 10.10.0.2 10.10.0.3
            renumber "$NS_SERVER" "$server_device" "$server_old" "${server_old%.*}.3"
            ;;
        filter_temporary)
            ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vstempfilter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip daddr 10.10.0.2 meta l4proto udp drop
    }
}
EOF
            sleep 1
            ip netns exec "$NS_R1" nft delete table ip vstempfilter
            ;;
        filter_temporary_long)
            ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vstempfilter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip daddr 10.10.0.2 meta l4proto udp drop
    }
}
EOF
            sleep 3
            ip netns exec "$NS_R1" nft delete table ip vstempfilter
            ;;
        filter_temporary_repeated)
            local round
            for round in 1 2; do
                ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vstempfilter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip daddr 10.10.0.2 meta l4proto udp drop
    }
}
EOF
                sleep 1
                ip netns exec "$NS_R1" nft delete table ip vstempfilter
                sleep 1
            done
            ;;
        udp_blackhole)
            ip netns exec "$NS_R1" nft -f - <<'EOF'
table ip vstempfilter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        meta l4proto udp drop
    }
}
EOF
            sleep 2
            ip netns exec "$NS_R1" nft delete table ip vstempfilter
            ;;
        impair_handshake)
            ip netns exec "$NS_CLIENT" tc qdisc replace dev vs-ca root \
                netem loss 15% delay 40ms 15ms
            sleep 2
            ip netns exec "$NS_CLIENT" tc qdisc del dev vs-ca root 2>/dev/null || true
            ;;
        interface_flap)
            ip -n "$NS_CLIENT" link set vs-ca down
            sleep 1
            ip -n "$NS_CLIENT" link set vs-ca up
            # A link bounce flushes routes in the client namespace.
            ip -n "$NS_CLIENT" route replace default via 10.10.0.1
            ip -n "$NS_CLIENT" -6 route replace default via fd00:a::1 2>/dev/null || true
            ;;
        simultaneous_multi_peer|pressure_recovery)
            echo "error: action $action requires the multi-peer runtime harness, not two-peers" >&2
            return 1
            ;;
        renumber_client_repeated)
            renumber "$NS_CLIENT" vs-ca 10.10.0.2 10.10.0.3
            sleep 1
            renumber "$NS_CLIENT" vs-ca 10.10.0.3 10.10.0.4
            ;;
        *)
            echo "error: unknown action $action" >&2
            return 1
            ;;
    esac
}

main() {
    [[ $# -ge 1 ]] || usage 1
    local scenario=$1
    shift
    case "$scenario" in
        -h|--help|help) usage 0 ;;
    esac
    require_linux_tools

    local row
    row="$(awk -F'\t' -v name="$scenario" '!/^#/ && $1==name { print; found=1 } END { exit found?0:1 }' "$SCENARIOS_FILE")" || {
        echo "error: unknown scenario $scenario (see scenarios.tsv)" >&2
        exit 1
    }
    IFS=$'\t' read -r name family nat loss delay jitter reorder action trigger_phase description <<<"$row"

    build_topology "$nat" "$family"
    apply_impairment "$loss" "$delay" "$jitter" "$reorder"

    echo "scenario: $name ($family, nat=$nat, loss=${loss}%, delay=${delay}ms, jitter=${jitter}ms, reorder=${reorder}%, action=$action, trigger=${trigger_phase:-none})"
    echo "  $description"
    echo "  client: $CLIENT_IP / $CLIENT_IPV6"
    echo "  server: $SERVER_EXPORT / $SERVER_IPV6"

    local client_command=${1:-}
    local server_command=${2:-}
    if [[ -z "$client_command" && -z "$server_command" ]]; then
        echo "  no commands given; topology is valid and will be removed"
        return
    fi

    local server_pid=
    if [[ -n "$server_command" ]]; then
        ip netns exec "$NS_SERVER" env \
            VS_SCENARIO="$name" VS_SERVER_IP="$SERVER_EXPORT" \
            VS_SERVER_IPV6="$SERVER_IPV6" VS_CLIENT_IP="$CLIENT_IP" \
            VS_CLIENT_IPV6="$CLIENT_IPV6" \
            bash -c "$server_command" &
        server_pid=$!
    fi
    local client_rc=0
    if [[ -n "$client_command" ]]; then
        if [[ "$action" != none ]]; then
            ip netns exec "$NS_CLIENT" env \
                VS_SCENARIO="$name" VS_SERVER_IP="$SERVER_EXPORT" \
                VS_SERVER_IPV6="$SERVER_IPV6" VS_CLIENT_IP="$CLIENT_IP" \
                VS_CLIENT_IPV6="$CLIENT_IPV6" \
                bash -c "$client_command" &
            local client_pid=$!
            local observed=0
            if [[ "${trigger_phase:-none}" != none ]]; then
                if [[ -n "${VS_PHASE_LOG:-}" ]] && wait_for_phase "$trigger_phase" "$VS_PHASE_LOG" "${VS_PHASE_TIMEOUT:-8}"; then
                    observed=1
                fi
                echo "PHASE_TRIGGER scenario=$name phase=$trigger_phase observed=$observed"
                if [[ "$observed" != 1 ]]; then
                    sleep 1
                fi
            else
                sleep 1
            fi
            apply_action "$action" "$nat" || echo "error: action $action failed" >&2
            wait "$client_pid" || client_rc=$?
        else
            ip netns exec "$NS_CLIENT" env \
                VS_SCENARIO="$name" VS_SERVER_IP="$SERVER_EXPORT" \
                VS_SERVER_IPV6="$SERVER_IPV6" VS_CLIENT_IP="$CLIENT_IP" \
                VS_CLIENT_IPV6="$CLIENT_IPV6" \
                bash -c "$client_command" || client_rc=$?
        fi
    fi
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    return "$client_rc"
}

main "$@"
