# Build only from a reviewed checkout. GO_IMAGE must be independently resolved
# to a Go 1.27.3 Linux builder image digest; there is no mutable tag default.
ARG GO_IMAGE=golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG GO_IMAGE
ARG REVISION
# Each architecture needs its own runtime qualification; cross-compilation alone
# does not establish HTTP/2 or browser correctness under CPU emulation.
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2
WORKDIR /src
RUN printf '%s\n' "$GO_IMAGE" | grep -Eq '^.+@sha256:[0-9a-f]{64}$' \
 && printf '%s\n' "$REVISION" | grep -Eq '^[0-9a-f]{40}$' \
 && case "$TARGETARCH" in amd64|arm64) ;; *) exit 1 ;; esac \
 && test "$(go env GOVERSION)" = go1.27.3
COPY go.mod go.sum ./
RUN grep -Eq '^go 1\.27\.3$' go.mod && go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
RUN go build -p 2 -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -o /out/control-plane ./cmd/control-plane \
 && go build -p 2 -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -o /out/shapebox ./cmd/shapebox \
 && go build -p 2 -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -o /out/dev-compose-init ./cmd/dev-compose-init \
 && case "$TARGETARCH" in amd64) elf_machine=3e00 ;; arm64) elf_machine=b700 ;; *) exit 1 ;; esac \
 && for binary in /out/control-plane /out/shapebox /out/dev-compose-init; do \
      test "$(od -An -tx1 -N6 "$binary" | tr -d ' \n')" = 7f454c460201 \
      && test "$(od -An -tx1 -j18 -N2 "$binary" | tr -d ' \n')" = "$elf_machine" || exit 1; \
    done \
 && chmod 0555 /out/control-plane /out/shapebox /out/dev-compose-init \
 && test -s /etc/ssl/certs/ca-certificates.crt \
 && install -d -m 0755 /rootfs /rootfs/usr /rootfs/usr/local /rootfs/usr/local/bin /rootfs/etc /rootfs/etc/ssl /rootfs/etc/ssl/certs \
 && install -m 0555 /out/control-plane /out/shapebox /out/dev-compose-init /rootfs/usr/local/bin/ \
 && install -m 0444 /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt

FROM scratch
ARG REVISION
LABEL org.opencontainers.image.title="Agents Cloud control plane" \
      org.opencontainers.image.description="Unprivileged control plane, operator CLI and explicit development initializer; no node helper or KVM runtime" \
      org.opencontainers.image.source="https://github.com/ccycv/agents-cloud" \
      org.opencontainers.image.revision="${REVISION}"
# Preserve explicitly constructed directory and file modes independently. Applying
# COPY --chmod to a nested file can also leave non-traversable parent directories.
# Go can use this CA bundle, or the protected DSN's explicit sslrootcert.
COPY --from=build /rootfs/ /
USER 61003:61003
WORKDIR /
EXPOSE 8443
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/control-plane"]
CMD ["--config", "/run/agents-cloud/config.json"]
# Runtime configuration is mounted read-only; all secret files must be owned by
# UID61003 and mode0600. The Compose layer supplies read_only/cap_drop/no-new-privileges.
# OCI revision is operator-supplied provenance, NOT a release signature or trust key.
