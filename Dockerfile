# syntax=docker/dockerfile:1.7

# ---------- Build stage ----------
FROM golang:1.24-alpine AS builder

WORKDIR /src

# Install build deps (git for private modules if needed; ca-certificates for TLS)
RUN apk add --no-cache git ca-certificates

# Cache dependencies separately from source for faster rebuilds
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

# Build a fully static binary. -trimpath removes local paths from the binary.
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
      -o /out/api ./cmd/api

# ---------- Runtime stage ----------
FROM alpine:3.20 AS runtime

RUN apk add --no-cache ca-certificates wget tzdata && \
    addgroup -S app && adduser -S -G app -u 10001 app

WORKDIR /app

COPY --from=builder /out/api /app/api

USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/api"]