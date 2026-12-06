# Multi-stage build: static Go binaries, then a small non-root runtime.
# Override GO_IMAGE / RUNTIME_IMAGE / GOPROXY for mirrors (e.g. CN networks).
ARG GO_IMAGE=golang:1.26-alpine
ARG RUNTIME_IMAGE=alpine:3.22

FROM ${GO_IMAGE} AS build
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X github.com/ByteHammerLabs/selvage-tunnel/internal/server.Version=${VERSION} -X github.com/ByteHammerLabs/selvage-tunnel/pkg/client.Version=${VERSION}" \
      -o /out/selvage-tunnel-server ./cmd/selvage-tunnel-server \
 && CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X github.com/ByteHammerLabs/selvage-tunnel/internal/server.Version=${VERSION} -X github.com/ByteHammerLabs/selvage-tunnel/pkg/client.Version=${VERSION}" \
      -o /out/selvage-tunnel ./cmd/selvage-tunnel

FROM ${RUNTIME_IMAGE}
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S selvage-tunnel \
 && adduser -S -G selvage-tunnel -h /var/lib/selvage-tunnel selvage-tunnel \
 && mkdir -p /var/lib/selvage-tunnel /app/website \
 && chown -R selvage-tunnel:selvage-tunnel /var/lib/selvage-tunnel
COPY --from=build /out/selvage-tunnel-server /usr/local/bin/selvage-tunnel-server
COPY --from=build /out/selvage-tunnel /usr/local/bin/selvage-tunnel
COPY deploy/website /app/website
USER selvage-tunnel
WORKDIR /var/lib/selvage-tunnel
ENV WEBSITE_DIR=/app/website
EXPOSE 8080 8443 9090
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=6 \
  CMD wget -q -O- http://127.0.0.1:8080/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/selvage-tunnel-server"]
