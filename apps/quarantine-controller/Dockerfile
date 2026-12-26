# syntax=docker/dockerfile:1.7

# Stage 1: Reproducible static Go 1.26 build (0 external dependencies, CGO disabled, symbols stripped)
FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/quarantine-controller ./cmd/quarantine-controller

# Stage 2: Minimal Distroless non-root runtime (UID 65532:65532, no /bin/sh, curl, or package manager)
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/quarantine-controller /app/quarantine-controller

USER 65532:65532

EXPOSE 8095

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/app/quarantine-controller", "-healthcheck", "-healthcheck-port=8095"]

ENTRYPOINT ["/app/quarantine-controller"]
