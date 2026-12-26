# Contributing

Thanks for considering a contribution!

## Setup

1. Install Go 1.24+, PostgreSQL 16+, Docker, `migrate`, `golangci-lint`, `govulncheck`.
2. Clone the repo and `cp .env.example .env`.
3. Create the DB:
   ```sql
   CREATE ROLE goauth LOGIN PASSWORD 'goauth';
   CREATE DATABASE go_auth OWNER goauth;
   CREATE DATABASE go_auth_test OWNER goauth;
make migrate-up for the dev DB; migrate the test DB too (see docs/development/Testing.md).

make run.

Workflow
Fork the repo (or create a branch from main if you have write access).

Create a branch: git checkout -b feat/short-description.

Make changes.

Run:

bash
go fmt ./...
go vet ./...
TEST_DSN="postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable" \
  go test ./... -count=1
govulncheck ./...
Commit using Conventional Commits:

feat: ... new feature

fix: ... bug fix

docs: ... documentation

test: ... tests

refactor: ... code restructuring

chore: ... tooling / build / deps

Open a pull request using the PR template.

What not to do
Do not modify internal/auth/service.go or internal/security/* without a clear security reason and accompanying tests.

Do not commit .env, .env.prod, or any real secrets.

Do not add new dependencies without a good reason — the template prefers small, well-defined interfaces over heavy libraries.

Do not write docs "later" — update docs/ and openapi.yaml in the same PR as the code.

Reviewing PRs
A PR is ready when:

CI is green (format, vet, tests, race, govulncheck, Docker build)

The PR template checklist is filled in

Any behavior change is documented in docs/ and openapi.yaml

Any breaking change is noted in CHANGELOG.md