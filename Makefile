# Go Auth Starter Template Makefile

.PHONY: help \
        run build build-linux test race lint fmt tidy \
        docker-up docker-down docker-logs \
        docker-build docker-build-tag docker-run \
        prod-up prod-down \
        migrate-up migrate-down migrate-create \
        rename release-check

SHELL := /bin/bash

APP_NAME ?= go-auth-template
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
IMAGE    ?= $(APP_NAME):$(VERSION)

DB_URL      ?= postgres://goauth:goauth@localhost:5432/go_auth?sslmode=disable
TEST_DB_URL ?= postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable

help:
	@echo "Targets:"
	@echo "  run             Run the API locally (go run)"
	@echo "  build           Build for the host platform"
	@echo "  build-linux     Build a static linux/amd64 binary"
	@echo "  test            Run unit + integration + e2e tests (requires TEST_DSN or default TEST_DB_URL)"
	@echo "  race            Run full suite with -race"
	@echo "  lint            golangci-lint"
	@echo "  fmt             gofmt + goimports"
	@echo "  tidy            go mod tidy"
	@echo "  docker-up       Start dev stack (db + migrate + api)"
	@echo "  docker-down     Stop dev stack"
	@echo "  docker-logs     Tail dev stack logs"
	@echo "  docker-build    Build the image with VERSION metadata"
	@echo "  docker-build-tag  Build + tag the image as \$$IMAGE"
	@echo "  prod-up         Start prod stack (docker-compose.prod.yml)"
	@echo "  prod-down       Stop prod stack"
	@echo "  migrate-up      Apply migrations to local dev DB"
	@echo "  migrate-down    Revert one migration on local dev DB"
	@echo "  migrate-create  Create a new migration: make migrate-create NAME=create_something"
	@echo "  release-check   Run all checks that must pass before tagging"

# ---------- Local dev ----------

run:
	go run ./cmd/api

build:
	go build -trimpath -ldflags "-s -w \
		-X main.version=$(VERSION) \
		-X main.commit=$(COMMIT) \
		-X main.buildDate=$(BUILD_DATE)" \
		-o bin/api ./cmd/api

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
		-ldflags "-s -w \
		-X main.version=$(VERSION) \
		-X main.commit=$(COMMIT) \
		-X main.buildDate=$(BUILD_DATE)" \
		-o bin/api-linux-amd64 ./cmd/api

# ---------- Tests ----------

test:
	go test ./internal/... -count=1
	TEST_DSN="$(TEST_DB_URL)" go test ./tests/integration/... -count=1
	TEST_DSN="$(TEST_DB_URL)" go test ./tests/e2e/... -count=1

race:
	TEST_DSN="$(TEST_DB_URL)" go test -race ./... -count=1

# ---------- Quality ----------

lint:
	golangci-lint run ./...

fmt:
	gofmt -s -w .
	goimports -w .

tidy:
	go mod tidy

# ---------- Docker (dev) ----------

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f --tail=200

# ---------- Docker (image) ----------

docker-build:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(APP_NAME):$(VERSION) .

docker-build-tag: docker-build
	docker tag $(APP_NAME):$(VERSION) $(IMAGE)

# ---------- Docker (prod) ----------

prod-up:
	docker compose -f docker-compose.prod.yml up -d

prod-down:
	docker compose -f docker-compose.prod.yml down

# ---------- Migrations (local dev DB) ----------

migrate-up:
	migrate -path migrations -database "$(DB_URL)" up

migrate-down:
	migrate -path migrations -database "$(DB_URL)" down 1

migrate-create:
	@test -n "$(NAME)" || (echo "NAME is required: make migrate-create NAME=create_foo" && exit 1)
	migrate create -ext sql -dir migrations -seq $(NAME)

# ---------- Pre-release ----------

release-check:
	@echo "== format ==" && test -z "$$(gofmt -l .)" && echo "ok"
	@echo "== vet ==" && go vet ./... && echo "ok"
	@echo "== build ==" && go build ./... && echo "ok"
	@echo "== tests ==" && TEST_DSN="$(TEST_DB_URL)" go test ./... -count=1 && echo "ok"
	@echo "== govulncheck ==" && go install golang.org/x/vuln/cmd/govulncheck@latest >/dev/null 2>&1 && govulncheck ./... && echo "ok"