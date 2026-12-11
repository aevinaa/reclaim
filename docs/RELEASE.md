# Releases: reproducible builds, offline signing, verification

ARCHITECTURE_V2 §6.6; acceptance checklist F1–F5. Operators run `reclaim sign` with their private keys, so the binary they run must be the one that was reviewed.

> **Status:** the pipeline is written (`scripts/release-*.sh`, `scripts/release-verify.ps1`, `.github/workflows/release.yml`) but **no release has been made and no release key exists yet**. F1–F5 are NOT EXECUTED (see the completion report).

## 1. One-time: the release key (maintainer, offline machine)

```bash
ssh-keygen -t ed25519 -C "reclaim release key" -f ~/.reclaim-release/release_key     # strong passphrase
ssh-keygen -lf ~/.reclaim-release/release_key.pub                                     # note the SHA256 fingerprint
```

Commit two files to the repository root:

- `RELEASE_KEY.pub` — the public key.
- `allowed_signers` — one line: `release@reclaim namespaces="reclaim-release" ssh-ed25519 AAAA…` (the key from `RELEASE_KEY.pub`).

Then:

1. Put the fingerprint in the README ("Release key fingerprint").
2. Record it in the EA trust config, so every enrolled operator has it from the EA as well as from the repository:
   ```
   reclaim ea set-release-key --dir deploy --fingerprint SHA256:…
   ```
3. Read the fingerprint out to each operator at enrolment (phone or in person). This first-contact check is what RR11 rests on.

The release key and the EA key should be held by different people where possible (RR11). Neither ever touches CI.

## 2. Building a release

The build is reproducible: `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-ldflags "-s -w -buildid="`, the exact Go version from `go.mod` (the script refuses any other), modules verified against `sum.golang.org`.

1. Tag the reviewed commit `v2.x.y` and push the tag. `.github/workflows/release.yml` builds Linux, macOS and Windows binaries **twice** and fails if the two `SHA256SUMS` differ, checks that no binary contains lab-only or test-only code (markers `RECLAIM-LAB-BYZANTINE-BUILD`, `FailpointsCompiledIn`, `FIXTURE-ONLY-DO-NOT-SHIP`), and creates a **draft** release.
2. On the maintainer's machine, from the same tag:
   ```bash
   git checkout v2.x.y && scripts/release-build.sh v2.x.y
   diff dist/release/v2.x.y/SHA256SUMS <SHA256SUMS downloaded from the CI run>
   ```
   They must be identical (F1). If not, stop: either the toolchain or the source differs.
3. Sign offline:
   ```bash
   scripts/release-sign.sh dist/release/v2.x.y ~/.reclaim-release/release_key
   ```
4. Attach `SHA256SUMS.sig` to the draft release and publish it.

**Docker images** for production use should pin the base images by digest. Replace the `FROM` lines in the `Dockerfile` with the digests printed by:
```
docker buildx imagetools inspect golang:1.26.6-bookworm
docker buildx imagetools inspect node:22-bookworm-slim
docker buildx imagetools inspect gcr.io/distroless/static-debian12:nonroot
```
(The branch uses tags, not digests — a listed limitation.)

## 3. Verifying a release (every operator)

Download the binaries you need, `SHA256SUMS`, `SHA256SUMS.sig`, and take `allowed_signers` from the repository (or better, from the EA holder).

**Linux / macOS**
```bash
bash release-verify.sh allowed_signers
```
which runs:
```bash
ssh-keygen -Y verify -f allowed_signers -I release@reclaim -n reclaim-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS        # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
```

**Windows (PowerShell; the OpenSSH client is part of Windows 10/11)**
```powershell
powershell -ExecutionPolicy Bypass -File release-verify.ps1 -Signers allowed_signers
```

Both print the key fingerprint at the end: **compare it with the one read out to you.** A good signature from a key you have not confirmed proves nothing.
