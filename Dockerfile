# RECLAIM v2 — one image for every service (PHOENIX_MODE selects the service).
# Build context: repository root.   docker compose build
#
# Toolchain: Go 1.26.6 (same as go.mod). For releases, pin the base images by digest
# (docker buildx imagetools inspect golang:1.26.6-bookworm) — see docs/RELEASE.md.

FROM golang:1.26.6-bookworm AS build
# Empty for normal images. `lab` adds the lab-only Byzantine peer behaviour
# (docker compose build --build-arg RECLAIM_BUILD_TAGS=lab); never used for releases.
ARG RECLAIM_BUILD_TAGS=""
WORKDIR /src/backend
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
# go mod tidy records go.sum entries for any module added since the last tidy (e.g. OPA).
RUN go mod tidy && CGO_ENABLED=0 go build -tags "${RECLAIM_BUILD_TAGS}" -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/bin/ ./cmd/phoenix ./cmd/reclaim
RUN mkdir -p /out/deploy /out/state

FROM node:22-bookworm-slim AS console
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/bin/phoenix /out/bin/reclaim /usr/local/bin/
COPY --from=build /src/backend/policy /app/policy
COPY --from=console /src/frontend/dist /app/console
# Empty, nonroot-owned mount points: new named volumes inherit this ownership.
COPY --from=build --chown=65532:65532 /out/deploy /deploy
COPY --from=build --chown=65532:65532 /out/state /state
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/phoenix"]
