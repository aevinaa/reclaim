#!/usr/bin/env bash
# secret-scan.sh — fail if tracked files contain private key material or committed seeds.
#
# Checks (tracked files only, via `git ls-files`):
#   1. PEM private key blocks (RSA/EC/OPENSSH/PRIVATE KEY)
#   2. Tracked files that look like key material by name (*.key, *.seed, *.pem, secrets/)
#   3. Inline Ed25519 seeds: PEER_PRIVATE_SEED_B64 / *_SEED_B64 assignments with a value,
#      and PowerShell / shell arrays of 43-character base64url values next to "seed"
#   4. The deterministic demo-seed label used by tools/keygen -demo and DeterministicKey
#      outside *_test.go files
#
# Exit status: 0 = clean, 1 = findings. Findings are printed as path:line: reason.
# Values are never printed, only their location.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

findings=0
report() { printf '%s: %s\n' "$1" "$2"; findings=$((findings + 1)); }

mapfile -t files < <(git ls-files -z | tr '\0' '\n' | grep -v -E '^scripts/secret-scan\.sh$')

for f in "${files[@]}"; do
  [ -f "$f" ] || continue
  case "$f" in
    *.key|*.seed|*.pem|secrets/*|*/secrets/*) report "$f" "tracked file looks like key material" ;;
  esac
  # Skip binary files.
  if ! grep -Iq . "$f" 2>/dev/null; then continue; fi

  while IFS=: read -r ln _; do
    report "$f:$ln" "PEM private key block"
  done < <(grep -n -E -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' "$f" 2>/dev/null)

  while IFS=: read -r ln _; do
    report "$f:$ln" "inline *_SEED_B64 value"
  done < <(grep -n -E '_SEED_B64["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"']?[A-Za-z0-9_-]{43}' "$f" 2>/dev/null)

  while IFS=: read -r ln _; do
    report "$f:$ln" "array of 43-char base64url values on a seed line"
  done < <(grep -n -i -E 'seed[s]?[[:space:]]*=[[:space:]]*[@(]+.*[A-Za-z0-9_-]{43}' "$f" 2>/dev/null)

  case "$f" in
    *_test.go|*.md) ;;  # tests may use fixtures; documentation may name the label it explains
    *)
      while IFS=: read -r ln _; do
        report "$f:$ln" "deterministic demo-key label outside tests"
      done < <(grep -n -E 'PHOENIXMESH-DEMO-(SEED|ONLY):' "$f" 2>/dev/null)
      ;;
  esac
done

if [ "$findings" -gt 0 ]; then
  printf '\nsecret-scan: %d finding(s)\n' "$findings"
  exit 1
fi
echo "secret-scan: clean (${#files[@]} tracked files checked)"
