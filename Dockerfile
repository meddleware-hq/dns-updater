# ── Build stage ───────────────────────────────────────────────────────────────
# Base pinned by digest for reproducible builds; the tag is kept for readability (same builder as platform-probe).
# The builder runs on the BUILD host's architecture and cross-compiles (pure Go, CGO off).
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS builder

ARG VERSION=dev
# Set by BuildKit/podman from --platform; a plain builder that leaves them empty fails the guard below.
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# Stdlib-only module: there is no go.sum.
COPY go.mod ./

# The binary is built with the toolchain go.mod names, which is the one CI's govulncheck checks.
RUN grep -q "^toolchain $(go env GOVERSION)$" go.mod || { echo "builder $(go env GOVERSION) != go.mod toolchain"; exit 1; }

COPY . .

# Fully static binary: no libc, no CGO, so it runs in scratch.
RUN : "${TARGETOS:?build with BuildKit or podman (sets TARGETOS)}" "${TARGETARCH:?build with BuildKit or podman (sets TARGETARCH)}" \
    && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/dns-updater ./cmd/dns-updater

# The compiled binary must be the target architecture (an image of one architecture holding another's binary fails only on a node).
RUN [ "$(go version -m /out/dns-updater | sed -n 's/^[[:space:]]*build[[:space:]]*GOARCH=//p')" = "${TARGETARCH}" ] \
    || { echo "/out/dns-updater is not built for ${TARGETARCH}"; exit 1; }

# ── Runtime stage ─────────────────────────────────────────────────────────────
# scratch: the binary and the CA bundle (it speaks HTTPS to Cloudflare), nothing else.
FROM scratch

ARG VERSION=dev
ARG VENDOR="Meddleware"
ARG DESCRIPTION="Keeps one DNS-only A record at the public IPv4 address of the network it runs on (a Cloudflare API client, run on a schedule)."
ARG SOURCE_URL="https://github.com/meddleware-org/dns-updater"
ARG DOCUMENTATION_URL="https://github.com/meddleware-org/dns-updater#readme"
ARG IMAGE_URL="https://quay.io/meddleware-org/dns-updater"

LABEL org.opencontainers.image.title="dns-updater" \
      org.opencontainers.image.description="${DESCRIPTION}" \
      org.opencontainers.image.url="${IMAGE_URL}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.documentation="${DOCUMENTATION_URL}" \
      org.opencontainers.image.vendor="${VENDOR}" \
      org.opencontainers.image.licenses="0BSD" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=builder /out/dns-updater /dns-updater
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Non-root nobody: the program writes nothing and needs no privilege. There is no HEALTHCHECK: it runs once and exits (a Job, not a server).
USER 65534:65534

ENTRYPOINT ["/dns-updater"]
