# Installation

## Prerequisites

- Go 1.24+
- PostgreSQL 16+
- Docker + Docker Compose
- `sqlc`, `golangci-lint`, `goimports`, `migrate`, `govulncheck` (see `Makefile` / Phase 0)

## Local setup

1. Clone the repo.
2. `cp .env.example .env` and adjust values.
3. Create the Postgres role and database:
   ```sql
   CREATE ROLE goauth LOGIN PASSWORD 'goauth';
   CREATE DATABASE go_auth OWNER goauth;
   ```
4. Run the following command to initialize the database:
   ```bash
   make migrate
   ```
5. Run the following command to install the required dependencies:
   ```bash
   go mod tidy
   ```
6. Run the following command to start the application:
   ```bash
   make run
   ```

Visit http://localhost:8080/health.