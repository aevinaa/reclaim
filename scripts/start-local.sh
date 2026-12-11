#!/usr/bin/env bash
# RECLAIM local profile (Linux/macOS, no Docker). Builds the binaries and the console,
# initialises deploy/ on first run, and starts 10 processes plus the relay.
#   scripts/start-local.sh [--lab]
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
# First build after cloning: record go.sum entries for every module (needs network).
if ! grep -q "open-policy-agent/opa" backend/go.sum; then ( cd backend && go mod tidy ); fi
# RECLAIM_BUILD_TAGS=lab adds the lab-only Byzantine peer (never for real use).
( cd backend && go build -tags "${RECLAIM_BUILD_TAGS:-}" -trimpath -buildvcs=false -ldflags="-buildid=" -o ../bin/ ./cmd/phoenix ./cmd/reclaim )
if [ ! -f frontend/dist/index.html ]; then ( cd frontend && npm ci && npm run build ); fi
if [ ! -d deploy/secrets ]; then
  ./bin/reclaim init --dir deploy --policy backend/policy
  echo
  echo "Enrol operators before logging in, e.g.:"
  echo "  ./bin/reclaim sign init --id alice            (on alice's machine)"
  echo "  ./bin/reclaim ea enroll-operator --dir deploy --id alice --name Alice --roles RecoveryOperator --key <pubkey>"
  echo "  ./bin/reclaim ea capsule create --dir deploy --binary bin/phoenix --config deploy/public/payment-config.json"
fi
./bin/reclaim local up --dir deploy --bin bin/phoenix --policy backend/policy --console frontend/dist "$@"
