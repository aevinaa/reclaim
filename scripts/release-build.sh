#!/usr/bin/env bash
# Reproducible release build (ARCHITECTURE_V2 §6.6, checklist F1–F4).
#   scripts/release-build.sh <version>      → dist/release/<version>/
# The same command on CI and on the maintainer's machine must give identical
# SHA256SUMS. Signing is done separately, offline: scripts/release-sign.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:?usage: release-build.sh <version, e.g. v2.0.0>}"
WANT_GO="go$(sed -n 's/^go //p' backend/go.mod)"
HAVE_GO="$(go env GOVERSION)"
[ "$HAVE_GO" = "$WANT_GO" ] || { echo "toolchain $HAVE_GO, go.mod requires $WANT_GO" >&2; exit 1; }
OUT="dist/release/$VERSION"
rm -rf "$OUT"; mkdir -p "$OUT"
export CGO_ENABLED=0 GOFLAGS=-mod=readonly SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""; [ "$os" = windows ] && ext=".exe"
  for cmd in reclaim phoenix; do
    ( cd backend && GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
        -ldflags="-s -w -buildid= -X main.Version=$VERSION" -o "../$OUT/${cmd}-${VERSION}-${os}-${arch}${ext}" "./cmd/$cmd" )
  done
done
# F4 / V3: no test-only or lab-only code in release binaries.
for f in "$OUT"/*; do
  for marker in RECLAIM-LAB-BYZANTINE-BUILD FailpointsCompiledIn FIXTURE-ONLY-DO-NOT-SHIP; do
    if grep -aq "$marker" "$f"; then echo "FAIL: $f contains $marker" >&2; exit 1; fi
  done
done
( cd "$OUT" && sha256sum -- * | LC_ALL=C sort -k2 > SHA256SUMS )
cat "$OUT/SHA256SUMS"
echo "release $VERSION built in $OUT (unsigned; sign offline with scripts/release-sign.sh)"
