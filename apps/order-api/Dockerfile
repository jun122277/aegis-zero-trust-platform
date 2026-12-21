# syntax=docker/dockerfile:1.7

# Stage 1: Reproducible static Go 1.26 build (patched net/http stdlib, CGO disabled, symbols stripped)
FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/order-api ./cmd/order-api

# Stage 2: Minimal Distroless non-root runtime (no /bin/sh, curl, or package manager; mitigates T1059)
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/order-api /app/order-api

USER 65532:65532

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/app/order-api", "-healthcheck", "-healthcheck-port=8080"]

ENTRYPOINT ["/app/order-api"]
