#!/usr/bin/env bash
# Verify a downloaded RECLAIM release (Linux/macOS). Run in the download directory:
#   release-verify.sh <path-to-allowed_signers>
# allowed_signers comes from the repository (RELEASE_KEY.pub, see docs/RELEASE.md).
set -euo pipefail
SIGNERS="${1:?allowed_signers file}"
ssh-keygen -Y verify -f "$SIGNERS" -I release@reclaim -n reclaim-release -s SHA256SUMS.sig < SHA256SUMS
if command -v sha256sum >/dev/null; then sha256sum --ignore-missing -c SHA256SUMS; else shasum -a 256 --ignore-missing -c SHA256SUMS; fi
echo "OK: signature good and every downloaded file matches SHA256SUMS."
echo "Now compare the key fingerprint below with the one read out by the EA holder:"
ssh-keygen -lf "$SIGNERS" 2>/dev/null || awk '{print $2" "$3}' "$SIGNERS" | ssh-keygen -lf -
