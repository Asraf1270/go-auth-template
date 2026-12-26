.PHONY: help run build test lint fmt tidy docker-up docker-down migrate-up migrate-down

help:
	@echo "Targets: run build test lint fmt tidy docker-up docker-down migrate-up migrate-down"

run:
	go run ./cmd/api

build:
	go build -o bin/api ./cmd/api

test:
	go test ./... -count=1

race:
	go test -race ./... -count=1

lint:
	golangci-lint run ./...

fmt:
	gofmt -s -w .
	goimports -w .

tidy:
	go mod tidy

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

migrate-up:
	migrate -path migrations -database "postgres://goauth:goauth@localhost:5432/go_auth?sslmode=disable" up

migrate-down:
	migrate -path migrations -database "postgres://goauth:goauth@localhost:5432/go_auth?sslmode=disable" down 1
