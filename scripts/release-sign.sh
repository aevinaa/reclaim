#!/usr/bin/env bash
# Offline signing of SHA256SUMS with the release key (checklist F2).
# Run on the maintainer's offline machine, after comparing SHA256SUMS with CI's.
#   scripts/release-sign.sh dist/release/<version> ~/.reclaim-release/release_key
set -euo pipefail
DIR="${1:?release directory}"; KEY="${2:?ssh private key (ed25519) of the release key}"
ssh-keygen -Y sign -f "$KEY" -n reclaim-release "$DIR/SHA256SUMS"
echo "wrote $DIR/SHA256SUMS.sig — publish it with the binaries."
