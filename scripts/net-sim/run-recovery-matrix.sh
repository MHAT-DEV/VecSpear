#!/usr/bin/env bash
# Run the two-peers recovery and phase-triggered scenario set and print one
# PASS/FAIL/SKIP record per scenario with the observed trigger phase and any
# failed attempt phase.
#
# Usage: ./run-recovery-matrix.sh [attempts] [attempt-delay-ms]
#
# Environment:
#   VS_TWO_PEERS_BIN   path to the built two-peers binary (see run-recovery.sh)
#   VS_PHASE_TIMEOUT   seconds to wait for a trigger phase (default 8)
#   VS_MATRIX_TIMEOUT  per-scenario bound in seconds (default 150)
#
# Linux only, root/CAP_NET_ADMIN. WSL2 needs the netns wrapper around this.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ATTEMPTS="${1:-3}"
DELAY_MS="${2:-700}"
BIN="${VS_TWO_PEERS_BIN:-/tmp/vs-target/debug/two-peers}"
MATRIX_TIMEOUT="${VS_MATRIX_TIMEOUT:-150}"

SCENARIOS=(
    recovery_renumber_client
    recovery_renumber_both
    recovery_temporary_filter
    recovery_filter_repeated
    recovery_lossy_path
    recovery_renumber_client_slow
    phase_renumber_punch
    phase_renumber_quic
    phase_blackhole_punch
    phase_filter_after_ack
    phase_loss_handshake
    phase_interface_flap
    phase_repeated_changes
    recovery_multi_peer
    recovery_under_pressure
)

for scenario in "${SCENARIOS[@]}"; do
    echo "=== $scenario ==="
    case "$scenario" in
        recovery_multi_peer)
            echo "RESULT scenario=$scenario status=SKIP observed_phase=n/a failed_phases=none reason=runtime-manager-stress-test"
            continue
            ;;
        recovery_under_pressure)
            echo "RESULT scenario=$scenario status=SKIP observed_phase=n/a failed_phases=none reason=runtime-manager-stress-test"
            continue
            ;;
    esac
    if [[ ! -x "$BIN" ]]; then
        echo "RESULT scenario=$scenario status=SKIP observed_phase=n/a failed_phases=none reason=missing-two-peers-binary"
        continue
    fi

    output="$(timeout "$MATRIX_TIMEOUT" env VS_TWO_PEERS_BIN="$BIN" \
        bash "$SCRIPT_DIR/run-recovery.sh" "$scenario" "$ATTEMPTS" "$DELAY_MS" 2>&1)"
    rc=$?

    summary="$(grep -E '^SUMMARY ' <<<"$output" | tail -n 1 || true)"
    trigger_line="$(grep -E '^PHASE_TRIGGER ' <<<"$output" | tail -n 1 || true)"
    observed="n/a"
    if [[ -n "$trigger_line" ]]; then
        observed="$(sed -n 's/.*observed=\([0-9][0-9]*\).*/\1/p' <<<"$trigger_line")"
        observed="${observed:-0}"
    fi
    failed_phases="$(grep -oE 'failed at phase [a-z-]+' <<<"$output" \
        | awk '{print $4}' | sort -u | paste -sd, - || true)"
    failed_phases="${failed_phases:-none}"

    status="FAIL"
    if [[ "$rc" -eq 0 ]] && grep -qE 'successes=[1-9]' <<<"$summary"; then
        status="PASS"
    fi
    if [[ -n "$trigger_line" && "$observed" != "1" ]]; then
        status="FAIL"
    fi

    echo "RESULT scenario=$scenario status=$status observed_phase=$observed failed_phases=$failed_phases summary=${summary:-none}"
    echo "$output" | grep -E '^SUMMARY |^PHASE_TRIGGER |attempt [0-9]+ failed at phase|^error:' || true
done
