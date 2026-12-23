#!/usr/bin/env bash
# Run the two-peers recovery scenario set and print one summary per scenario.
#
# Usage: ./run-recovery-matrix.sh [attempts] [attempt-delay-ms]
#
# Environment: VS_TWO_PEERS_BIN (see run-recovery.sh).
# Linux only, root/CAP_NET_ADMIN. WSL2 needs run-in-netns.sh around this.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ATTEMPTS="${1:-3}"
DELAY_MS="${2:-700}"
BIN="${VS_TWO_PEERS_BIN:-/tmp/vs-target/debug/two-peers}"

SCENARIOS=(
    recovery_renumber_client
    recovery_renumber_both
    recovery_temporary_filter
    recovery_filter_repeated
    recovery_lossy_path
)

for scenario in "${SCENARIOS[@]}"; do
    echo "=== $scenario ==="
    VS_TWO_PEERS_BIN="$BIN" bash "$SCRIPT_DIR/run-recovery.sh" \
        "$scenario" "$ATTEMPTS" "$DELAY_MS" 2>&1 \
        | grep -E 'SUMMARY|scenario:' || echo "scenario $scenario did not complete"
done
