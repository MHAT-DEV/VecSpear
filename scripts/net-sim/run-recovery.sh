#!/usr/bin/env bash
# Run one two-peers recovery scenario from the manifest.
#
# Linux only. The caller must already be in a namespace with working loopback
# (WSL2 needs run-in-netns.sh) and have root or CAP_NET_ADMIN.
#
# Usage: ./run-recovery.sh [scenario] [attempts] [attempt-delay-ms]
#
# Environment:
#   VS_TWO_PEERS_BIN  path to the built two-peers binary
#                     (default /tmp/vs-target/debug/two-peers)
#   VS_TICKET_DIR     shared directory for ticket exchange
#                     (default /tmp/vs-tickets)
#
# Every attempt rebinds, so both sides renumber unless a command pins --bind.
# The scenario action runs mid-run and renumbers or filters the path.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCENARIO="${1:-recovery_renumber_both}"
ATTEMPTS="${2:-3}"
DELAY_MS="${3:-700}"
BIN="${VS_TWO_PEERS_BIN:-/tmp/vs-target/debug/two-peers}"
TICKET_DIR="${VS_TICKET_DIR:-/tmp/vs-tickets}"

[[ -x "$BIN" ]] || {
    echo "error: two-peers binary not found at $BIN" >&2
    exit 1
}

rm -rf "$TICKET_DIR"
mkdir -p "$TICKET_DIR/phase"
PHASE_LOG="$TICKET_DIR/phase/dial.phase"
SERVER_PHASE_LOG="$TICKET_DIR/phase/listen.phase"
rm -f "$PHASE_LOG" "$SERVER_PHASE_LOG"
export VS_PHASE_LOG="$PHASE_LOG"
export VS_PHASE_TIMEOUT="${VS_PHASE_TIMEOUT:-8}"

COMMON=(--bind 0.0.0.0:0 --dir "$TICKET_DIR" --attempts "$ATTEMPTS" --recovery
    --attempt-delay-ms "$DELAY_MS" --messages 2 --punch-secs 3
    --connect-secs 5 --handshake-secs 5 --wait-secs 20)

CLIENT_CMD="$BIN --role dial ${COMMON[*]} --phase-log $PHASE_LOG"
SERVER_CMD="$BIN --role listen ${COMMON[*]} --phase-log $SERVER_PHASE_LOG"
if [[ -n "${VS_JSON_OUT:-}" ]]; then
    mkdir -p "$VS_JSON_OUT"
    CLIENT_CMD+=" --json-out $VS_JSON_OUT/dial.jsonl"
    SERVER_CMD+=" --json-out $VS_JSON_OUT/listen.jsonl"
fi

# The route address is resolved inside each network namespace, where run.sh
# exports VS_CLIENT_IP / VS_SERVER_IP. The probe picks the current source
# address, so it follows a mid-run renumber. Keep the dollar signs literal.
exec bash "$SCRIPT_DIR/run.sh" "$SCENARIO" \
    "$CLIENT_CMD --advertise-route \$VS_SERVER_IP" \
    "$SERVER_CMD --advertise-route \$VS_CLIENT_IP"
