# syntax=docker/dockerfile:1.7

# Stage 1: Reproducible static Go 1.26 build for zero-shell Distroless network probing
FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/netprobe ./cmd/netprobe

# Stage 2: Minimal Distroless non-root runtime (UID 65532:65532, no /bin/sh or curl)
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/netprobe /app/netprobe

USER 65532:65532

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=3s --start-period=3s --retries=3 \
  CMD ["/app/netprobe", "-healthcheck", "-healthcheck-port=8090"]

ENTRYPOINT ["/app/netprobe"]
CMD ["-daemon", "-listen=127.0.0.1:8090"]
