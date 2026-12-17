# syntax=docker/dockerfile:1.7
#
# Reproducible multi-stage build for the Go header-transformation proxy.
# See proxy-project-v3.md §13 / §13.1.
#
# Base images are pinned by digest (manifest-list digests, so they resolve on
# both linux/amd64 and linux/arm64). Refresh with:
#   docker buildx imagetools inspect <ref> --format '{{.Manifest.Digest}}'

# golang:1.25-alpine -> Go 1.25.14, which satisfies the `toolchain go1.25.10`
# line in go.mod. That matters because GOTOOLCHAIN=local (set below) forbids
# downloading a different toolchain, so the image must already be new enough.
ARG GO_IMAGE=golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59
# distroless static-debian12:nonroot ships ca-certificates, /etc/passwd with
# uid/gid 65532 ("nonroot"), tzdata -- and no shell, no package manager, no curl.
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# ---------------------------------------------------------------- builder ---
FROM ${GO_IMAGE} AS builder

# CGO off  -> a truly static binary, which is what distroless/static needs.
# GOTOOLCHAIN=local -> never silently download a different toolchain (§13.1).
# GOFLAGS=-mod=readonly -> the build fails instead of rewriting go.mod (§13.1).
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly

WORKDIR /src

# Dependency layer, cached independently of the source. Deliberately NOT a
# BuildKit cache mount: the modules must land in this layer so that a source-only
# change reuses it instead of re-downloading. go.sum is committed, so this is
# checksum-verified.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

# Source layer. Only these two trees exist in the build context (.dockerignore).
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH

# -trimpath      : strip absolute build paths -> path-independent binary
# -buildvcs=false: no VCS stamping -> commit/dirty state does not change the hash
# -ldflags -s -w : drop symbol table and DWARF
# Together these make two builds of the same commit byte-identical (`make reproducible`).
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH}" \
    go build \
      -trimpath \
      -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/proxy \
      ./cmd/proxy

# ---------------------------------------------------------------- runtime ---
FROM ${RUNTIME_IMAGE}

COPY --from=builder /out/proxy /proxy

# 65532:65532 == "nonroot" in the distroless image. Restated numerically here and
# in docker-compose.yml so the uid is obvious to anyone auditing the deployment.
USER 65532:65532

# Documentation only -- compose publishes nothing for this service.
#   8080 = proxy listener (reached only from Caddy on the internal bridge)
#   8081 = health listener (never routed through Caddy, never published) (§10.2)
EXPOSE 8080 8081

# The container has no shell and the root filesystem is read-only, so the health
# probe is the binary itself talking to its own health listener (§10.2, §13).
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/proxy", "-healthcheck"]

ENTRYPOINT ["/proxy"]
CMD ["-config", "/etc/proxy/config.yaml"]
