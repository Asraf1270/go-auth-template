# Contributing

## Setup

1. Install Go, PostgreSQL, Docker (see `docs/development/Installation.md`).
2. Clone the repo and copy `.env.example` to `.env`.
3. Run `make migrate-up` and `make run`.

## Workflow

1. Create a feature branch from `main`.
2. Make changes with tests.
3. Run `make lint test`.
4. Open a pull request with a clear description.

## Commit style

Use conventional commits: `feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`.
