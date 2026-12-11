#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
./bin/reclaim local down --dir deploy
