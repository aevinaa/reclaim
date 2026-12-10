#!/usr/bin/env bash
# Start the PhoenixMesh backend locally on Linux or macOS.
#
# The same services, ports, demo seeds and settings as backend/scripts/start-local.ps1
# (the Windows launcher), without Docker:
#   coordinator 8200 · normal-iam 8201 · payment-api 8202 · ledger 8203 · peers 8211-8215
#
# Usage:
#   scripts/start-backend.sh            start with automatic recovery ON (the backend default)
#   scripts/start-backend.sh --manual   start with automatic recovery OFF (vote by hand)
#   scripts/start-backend.sh stop       stop everything this script started
#
# Needs Go 1.26.6 or newer (see backend/go.mod). Demo keys only; never use outside a local demo.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BACKEND="$ROOT/backend"
BIN="${PHOENIX_BIN:-$BACKEND/bin/phoenix}"
LOGS="$BACKEND/logs"
PIDS="$LOGS/pids"

stop() {
  if [ -f "$PIDS" ]; then
    while read -r pid; do kill "$pid" 2>/dev/null || true; done < "$PIDS"
    rm -f "$PIDS"
    echo "Stopped."
  else
    echo "Nothing to stop (no $PIDS)."
  fi
}

if [ "${1:-}" = "stop" ]; then stop; exit 0; fi
AUTO=true
if [ "${1:-}" = "--manual" ]; then AUTO=false; fi

mkdir -p "$LOGS" "$(dirname "$BIN")"
[ -f "$PIDS" ] && stop

if [ -z "${SKIP_BUILD:-}" ]; then
  echo "Building backend…"
  (cd "$BACKEND" && go build -trimpath -o "$BIN" ./cmd/phoenix)
fi

start() {
  local name=$1; shift
  env "$@" "$BIN" > "$LOGS/$name.out.log" 2> "$LOGS/$name.err.log" &
  echo $! >> "$PIDS"
  echo "$name started (PID $!)"
}

start normal-iam PHOENIX_MODE=normal-iam LISTEN_ADDR=127.0.0.1:8201
start ledger PHOENIX_MODE=ledger LISTEN_ADDR=127.0.0.1:8203 COORDINATOR_URL=http://127.0.0.1:8200 DATABASE_URL=
start coordinator PHOENIX_MODE=coordinator LISTEN_ADDR=127.0.0.1:8200 PHOENIX_QUORUM=3 \
  PHOENIX_AUTO_RECOVERY=$AUTO OLLAMA_URL="${OLLAMA_URL:-}" OLLAMA_MODEL="${OLLAMA_MODEL:-llama3.2:3b}" \
  IAM_URL=http://127.0.0.1:8201 PAYMENT_URL=http://127.0.0.1:8202 OPA_URL=embedded \
  PEER_1_URL=http://127.0.0.1:8211 PEER_2_URL=http://127.0.0.1:8212 PEER_3_URL=http://127.0.0.1:8213 \
  PEER_4_URL=http://127.0.0.1:8214 PEER_5_URL=http://127.0.0.1:8215
start payment PHOENIX_MODE=payment LISTEN_ADDR=127.0.0.1:8202 IAM_URL=http://127.0.0.1:8201 \
  COORDINATOR_URL=http://127.0.0.1:8200 LEDGER_URL=http://127.0.0.1:8203

# Demo peer seeds and libp2p IDs, copied from backend/scripts/start-local.ps1.
SEEDS=(zjPGJV_-bBTE1wymZYSDdnxRmQu5p2Rtgv4VzWImvYQ 017E1LFgoFXPaBlBvJi7uJ324Orp_kIXJpD6z1395Ms PJr_bVnAvcbZbLa9t2122YKa99gkGIIwLKaZ3CxQnEU mAoXdyB47y-RP9JCnhVRBg6z12Gb7mkH77bjZ7HeQh4 skhC3GlydSKgcC4B8s__8ITTms4ESpj0j8VpSsGlGa0)
MESH_IDS=(12D3KooWSvNFjhdSA4GVZRKActRN4ERSQmezYTbK3SsQ5sBLbfqd 12D3KooWEFvVvVhjCaz3MvyWxCcXwVXaCcAg4EF1VTueGVhjiEy9 12D3KooWGPuTXnvEfEihmxhAzLcL5gpYnSEEdRrzyjosdZArCfnF 12D3KooWRMeQZwEofP4cG9azefyKbDMMR7DbMTYp9f9C5neRCunG 12D3KooWRSsPDE753qQ9uLRLbDmwDes6N48kAita3kViYPYqaoMb)
DEFAULT_BOOTSTRAP=""
for i in 1 2 3 4 5; do
  DEFAULT_BOOTSTRAP+="${DEFAULT_BOOTSTRAP:+,}/ip4/127.0.0.1/tcp/831$i/p2p/${MESH_IDS[$((i-1))]}"
done
BOOTSTRAP="${MESH_BOOTSTRAP-$DEFAULT_BOOTSTRAP}"

for i in 1 2 3 4 5; do
  start "peer-$i" PHOENIX_MODE=peer LISTEN_ADDR=127.0.0.1:821$i COORDINATOR_URL=http://127.0.0.1:8200 PEER_ID=peer-$i \
    PEER_PRIVATE_SEED_B64="${SEEDS[$((i-1))]}" MESH_LISTEN_ADDR=/ip4/127.0.0.1/tcp/831$i MESH_BOOTSTRAP="$BOOTSTRAP" \
    MESH_MDNS_ENABLED=false MESH_ADVERTISE_ADDRS= PHOENIX_LAB=true
done

echo
echo "Automatic recovery: $AUTO"
echo "Coordinator: http://127.0.0.1:8200   payment-api: http://127.0.0.1:8202   logs: $LOGS"
echo "Stop with: scripts/start-backend.sh stop"
