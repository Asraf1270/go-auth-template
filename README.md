# Go Auth Starter Template

A reusable, secure, and maintainable authentication foundation for Go projects.

Built to be **used as a GitHub Template Repository** — clone it, rename it, and
start a new project with authentication, sessions, profile management, and basic
authorization already in place.

---

## Table of Contents

- [Features](#features)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Quick start](#quick-start)
- [Environment variables](#environment-variables)
- [API overview](#api-overview)
- [Testing](#testing)
- [Documentation](#documentation)
- [Using this template](#using-this-template)
- [Customization](#customization)
- [Security](#security)
- [Roadmap](#roadmap)
- [License](#license)

---

## Features

### Authentication
- User registration (`POST /api/v1/auth/register`)
- Login with email + password (`POST /api/v1/auth/login`)
- Current user info (`GET /api/v1/auth/me`)
- Access tokens: HS256 JWTs, short-lived (default 15 min)
- Refresh tokens: opaque, cryptographically random, stored hashed, rotated on use

### Account security
- Argon2id password hashing with per-user salts
- Automatic rehash when hashing parameters are upgraded
- Login attempt tracking and progressive temporary throttling
- Account status (`active` / `suspended` / `disabled`)
- Change password (revokes all sessions)
- Audit log for security-relevant events

### Session management
- Multi-device, multi-session per user
- Refresh token rotation with token-family reuse detection
- List active sessions (`GET /api/v1/auth/sessions`)
- Revoke one session (`DELETE /api/v1/auth/sessions/{id}`)
- Logout current session (`POST /api/v1/auth/logout`)
- Logout all sessions (`POST /api/v1/auth/logout-all`)

### Profile management
- Profiles stored separately from authentication identity
- Partial updates (`PATCH /api/v1/profile`)
- Free-form `extra` JSONB column for project-specific fields
- Ownership enforced via JWT claims (no cross-user access)

### Authorization
- Default `user` role assigned at registration
- `RequireRole` / `RequireAuthenticated` middleware
- Ownership helper for resource checks
- Configurable via `AUTHORIZATION_ENABLED`

### Hardening
- Rate limiting (per-IP + per-path) on auth endpoints
- Security response headers (CSP, X-Frame-Options, Referrer-Policy, HSTS over TLS)
- Global request body size limit (1 MiB)
- CORS allowlist from environment
- Generic error responses; internal errors logged server-side
- Optional cookie/CSRF module for browser clients (documented, not enabled by default)

### Optional modules (disabled by default)
- Email verification
- Phone OTP verification
- Personal identity verification
- Advanced RBAC (roles, permissions)
- Social login
- Two-factor authentication

---

## Tech stack

| Component | Technology |
|---|---|
| Language | Go 1.24+ |
| Architecture | Modular monolith |
| API style | REST (chi router) |
| Database | PostgreSQL 16+ |
| Database driver | pgx/v5 (via `database/sql`) |
| Password hashing | Argon2id (`golang.org/x/crypto/argon2`) |
| Access tokens | JWT (`github.com/golang-jwt/jwt/v5`) |
| Refresh tokens | 32 random bytes, SHA-256 hashed in DB |
| Validation | `github.com/go-playground/validator/v10` |
| Config | Environment variables (`.env` in dev) |
| Migrations | `golang-migrate` |
| API docs | OpenAPI 3 + Markdown |
| Testing | Go testing + httptest + real Postgres |
| Containerization | Docker (multi-stage) |
| CI/CD | GitHub Actions |

---

## Project structure

```text
go-auth-template/
├── cmd/
│   └── api/
│       └── main.go                # application entrypoint + wiring
│
├── internal/
│   ├── auth/                      # registration, login, refresh, logout, change-password
│   │   ├── dto.go
│   │   ├── errors.go
│   │   ├── handler.go
│   │   ├── model.go
│   │   ├── repository.go
│   │   └── service.go
│   │
│   ├── authorization/             # roles, principal, ownership helpers
│   │   ├── model.go
│   │   ├── repository.go
│   │   └── repository_test.go
│   │
│   ├── config/                    # env-driven configuration + validation
│   │   ├── config.go
│   │   └── config_test.go
│   │
│   ├── database/                  # pgx connection pool
│   │   └── database.go
│   │
│   ├── middleware/                # HTTP middlewares
│   │   ├── authentication.go      # JWT authentication
│   │   ├── authorization.go       # principal + role checks
│   │   ├── body_limit.go          # request size cap
│   │   ├── cors.go                # allowlist CORS
│   │   ├── rate_limit.go          # in-memory rate limiter
│   │   ├── recovery.go            # panic recovery
│   │   └── security_headers.go    # security headers
│   │
│   ├── profile/                   # user profiles (separate from auth identity)
│   │   ├── dto.go
│   │   ├── errors.go
│   │   ├── handler.go
│   │   ├── repository.go
│   │   └── service.go
│   │
│   ├── response/                  # standard JSON envelope
│   │   └── response.go
│   │
│   ├── security/                  # crypto, JWT, throttling, audit
│   │   ├── audit.go
│   │   ├── jwt.go
│   │   ├── jwt_test.go
│   │   ├── login_attempt.go
│   │   ├── password.go
│   │   ├── password_test.go
│   │   ├── refresh.go
│   │   ├── refresh_test.go
│   │   └── throttle.go
│   │
│   ├── server/                    # router + health + graceful server
│   │   ├── health.go
│   │   ├── router.go
│   │   └── server.go
│   │
│   └── session/                   # auth_sessions repository
│       ├── model.go
│       └── repository.go
│
├── modules/                       # optional modules (not imported by core)
│   └── verification/              # email / OTP / identity (Phase 14)
│
├── migrations/                    # golang-migrate SQL migrations
│   ├── 000001_create_users_table.{up,down}.sql
│   ├── 000002_create_profiles_table.{up,down}.sql
│   ├── 000003_create_auth_sessions_table.{up,down}.sql
│   ├── 000004_create_roles_table.{up,down}.sql
│   ├── 000005_create_user_roles_table.{up,down}.sql
│   ├── 000006_create_login_attempts_table.{up,down}.sql
│   ├── 000007_create_audit_logs_table.{up,down}.sql
│   ├── 000008_seed_default_role.{up,down}.sql
│   └── 000009_add_user_status_and_password_changed_at.{up,down}.sql
│
├── tests/
│   ├── integration/               # service-layer tests against real Postgres
│   └── e2e/                       # HTTP flows against httptest.Server
│
├── docs/
│   ├── README.md
│   ├── architecture/
│   │   ├── SystemArchitecture.md
│   │   ├── AuthenticationFlow.md
│   │   └── ModuleArchitecture.md
│   ├── api/
│   │   ├── Registration.md
│   │   ├── Authentication.md
│   │   ├── AccountSecurity.md
│   │   ├── SessionManagement.md
│   │   ├── ProfileManagement.md
│   │   ├── Authorization.md
│   │   ├── ErrorResponses.md
│   │   └── HealthCheck.md
│   ├── database/
│   │   ├── DatabaseSchema.md
│   │   └── MigrationGuide.md
│   ├── security/
│   │   ├── SecurityPolicy.md
│   │   └── TokenManagement.md
│   └── development/
│       ├── Installation.md
│       ├── Configuration.md
│       ├── Customization.md
│       ├── Testing.md
│       └── Deployment.md
│
├── scripts/
│   └── rename.sh                  # rename module path for a new project
│
├── .github/
│   └── workflows/
│       └── ci.yml
│
├── .dockerignore
├── .env.example
├── .gitignore
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── Dockerfile
├── docker-compose.yml
├── go.mod
├── go.sum
├── LICENSE
├── Makefile
├── openapi.yaml
├── README.md
└── SECURITY.md
```

---

## Quick start

### 1. Prerequisites

- Go 1.24+
- PostgreSQL 16+
- Docker + Docker Compose (optional, for the container path)
- `migrate` CLI (golang-migrate)

Install the migration tool if missing:

```bash
go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest
```

### 2. Clone and configure

```bash
git clone https://github.com/<you>/go-auth-template.git
cd go-auth-template

cp .env.example .env
```

Edit `.env` — at minimum set `DB_PASSWORD` and a strong `JWT_SECRET`:

```bash
openssl rand -base64 48   # paste into JWT_SECRET
```

### 3. Create the database

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE goauth LOGIN PASSWORD 'goauth';
CREATE DATABASE go_auth OWNER goauth;
SQL
```

### 4. Install dependencies and migrate

```bash
go mod tidy
make migrate-up
```

### 5. Run

```bash
make run
```

In another terminal:

```bash
curl http://localhost:8080/health
```

Expected:

```json
{"success":true,"message":"OK"}
```

### Docker path

```bash
make docker-up
curl http://localhost:8080/health
make docker-down
```

---

## Environment variables

All configuration is via environment variables. See `.env.example` for the full
list with example values.

### Application

| Variable | Default | Notes |
|---|---|---|
| `APP_NAME` | `GoAuth` | Display name |
| `APP_ENV` | `development` | `development` / `staging` / `production` |
| `APP_PORT` | `8080` | HTTP port |
| `APP_DEBUG` | `false` | Enable debug logging |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:5173` | Comma-separated allowlist |

### Database

| Variable | Default | Notes |
|---|---|---|
| `DB_HOST` | `localhost` | |
| `DB_PORT` | `5432` | |
| `DB_USER` | `postgres` | |
| `DB_PASSWORD` | *(empty)* | Required in production |
| `DB_NAME` | `go_auth` | |
| `DB_SSLMODE` | `disable` | Use `require` in production |

### Authentication

| Variable | Default | Notes |
|---|---|---|
| `AUTH_DEFAULT_ROLE` | `user` | Role assigned at registration |
| `AUTHORIZATION_ENABLED` | `true` | When `false`, roles come from the JWT only |

### Tokens

| Variable | Default | Notes |
|---|---|---|
| `ACCESS_TOKEN_TTL` | `15m` | Access token lifetime |
| `REFRESH_TOKEN_TTL` | `720h` | Refresh token lifetime (30 days) |
| `JWT_SECRET` | *(dev default)* | **Required**, ≥ 32 chars in production |
| `JWT_ISSUER` | `go-auth-template` | |
| `JWT_AUDIENCE` | `go-auth-template-clients` | |

### Security

| Variable | Default | Notes |
|---|---|---|
| `PASSWORD_MIN_LENGTH` | `8` | Minimum password length |
| `LOGIN_MAX_ATTEMPTS` | `5` | Failed attempts before throttling |
| `LOGIN_LOCKOUT_DURATION` | `15m` | Base cooldown duration |

### Optional modules

| Variable | Default | Notes |
|---|---|---|
| `VERIFICATION_ENABLED` | `false` | Email/OTP/identity verification |
| `MAIL_ENABLED` | `false` | SMTP mailer |
| `SMTP_HOST` | *(empty)* | |
| `SMTP_PORT` | *(empty)* | |
| `SMTP_USERNAME` | *(empty)* | |
| `SMTP_PASSWORD` | *(empty)* | |
| `SMTP_FROM` | *(empty)* | |

Configuration is validated at startup; missing or invalid values fail fast.

---

## API overview

All API endpoints are versioned under `/api/v1/`.

### Authentication

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | — | Create a new user + profile + default role |
| `POST` | `/api/v1/auth/login` | — | Authenticate and receive tokens |
| `POST` | `/api/v1/auth/refresh` | — | Rotate refresh token, issue new access token |
| `POST` | `/api/v1/auth/logout` | — | Revoke the current session |
| `POST` | `/api/v1/auth/logout-all` | Bearer | Revoke all sessions |
| `GET`  | `/api/v1/auth/me` | Bearer | Current user + profile |

### Account security

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/change-password` | Bearer | Change password (revokes all sessions) |

### Session management

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET`    | `/api/v1/auth/sessions` | Bearer | List active sessions |
| `DELETE` | `/api/v1/auth/sessions/{id}` | Bearer | Revoke one session |

### Profile management

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET`   | `/api/v1/profile` | Bearer | Get current profile |
| `PATCH` | `/api/v1/profile` | Bearer | Partial update |

### System

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | — | Liveness |
| `GET` | `/ready` | — | Readiness |

### Standard response envelope

Success:

```json
{
  "success": true,
  "message": "Operation completed successfully.",
  "data": {}
}
```

Error:

```json
{
  "success": false,
  "message": "Validation failed.",
  "errors": [
    { "field": "email", "message": "Invalid email address." }
  ]
}
```

### Status codes

| Code | Meaning |
|---|---|
| `200` | Success |
| `201` | Created |
| `400` | Malformed JSON or unknown field |
| `401` | Unauthorized (invalid credentials, missing/invalid/expired token) |
| `403` | Forbidden (inactive account, insufficient permissions) |
| `404` | Not found |
| `409` | Conflict (duplicate email) |
| `422` | Validation failure |
| `429` | Rate limited (`Retry-After` header set) |
| `500` | Internal server error (generic message; real error logged) |

Full API reference: [`openapi.yaml`](openapi.yaml) · per-endpoint Markdown under [`docs/api/`](docs/api/).

---

## Testing

```bash
# Unit tests
go test ./internal/... -count=1

# Integration tests (requires go_auth_test database)
TEST_DSN="postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable" \
  go test ./tests/integration/... -count=1

# E2E tests
TEST_DSN="postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable" \
  go test ./tests/e2e/... -count=1

# Race detector (full suite)
TEST_DSN="postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable" \
  go test -race ./... -count=1

# Aggregate coverage
TEST_DSN="postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable" \
  go test ./... -count=1 \
  -coverpkg=./internal/...,./cmd/api/... \
  -coverprofile=coverage-all.out
go tool cover -func=coverage-all.out | tail -1

# Vulnerability scan
govulncheck ./...
```

Set up the test database once:

```bash
sudo -u postgres createdb -O goauth go_auth_test
migrate -path migrations \
  -database "postgres://goauth:goauth@localhost:5432/go_auth_test?sslmode=disable" up
```

See [`docs/development/Testing.md`](docs/development/Testing.md) for the full
test strategy and what each tier covers.

---

## Documentation

Everything is in the repository — no external wiki.

### API
- [OpenAPI 3 specification](openapi.yaml)
- [Registration](docs/api/Registration.md)
- [Authentication](docs/api/Authentication.md)
- [Account Security](docs/api/AccountSecurity.md)
- [Session Management](docs/api/SessionManagement.md)
- [Profile Management](docs/api/ProfileManagement.md)
- [Authorization](docs/api/Authorization.md)
- [Error Responses](docs/api/ErrorResponses.md)
- [Health Check](docs/api/HealthCheck.md)

### Architecture
- [System Architecture](docs/architecture/SystemArchitecture.md)
- [Authentication Flow](docs/architecture/AuthenticationFlow.md)
- [Module Architecture](docs/architecture/ModuleArchitecture.md)

### Database
- [Database Schema](docs/database/DatabaseSchema.md)
- [Migration Guide](docs/database/MigrationGuide.md)

### Security
- [Security Policy](docs/security/SecurityPolicy.md)
- [Token Management](docs/security/TokenManagement.md)

### Development
- [Installation](docs/development/Installation.md)
- [Configuration](docs/development/Configuration.md)
- [Customization](docs/development/Customization.md)
- [Testing](docs/development/Testing.md)
- [Deployment](docs/development/Deployment.md)

---

## Using this template

### As a GitHub Template Repository

1. On the GitHub repo page, click **Use this template** → **Create a new repository**.
2. Clone the new repository.
3. Rename the Go module:

   ```bash
   ./scripts/rename.sh your-new-project
   ```

   (If `scripts/rename.sh` is not present yet, replace
   `github.com/Asraf1270/go-auth-template` with your module path in `go.mod`,
   `internal/`, `cmd/`, `tests/`, and `docs/`.)

4. Update `.env`:

   ```bash
   cp .env.example .env
   ```

   Set `APP_NAME`, `DB_*`, `JWT_SECRET`, `JWT_ISSUER`, `JWT_AUDIENCE`,
   `CORS_ORIGINS`.

5. Create the database and run migrations:

   ```bash
   make migrate-up
   ```

6. Start the server:

   ```bash
   make run
   ```

7. Integrate your frontend with the API. See [`docs/api/`](docs/api/) and
   [`openapi.yaml`](openapi.yaml).

### Manual copy (without GitHub template)

```bash
git clone https://github.com/Asraf1270/go-auth-template.git my-project
cd my-project
rm -rf .git
git init
git add .
git commit -m "chore: initial commit from template"
```

Then follow the rename + config steps above.

---

## Customization

### What to customize (and what to leave alone)

**Customize:**
- Application name and env vars
- Go module path (via `scripts/rename.sh`)
- Database connection
- Default role name (`AUTH_DEFAULT_ROLE`), if needed
- Profile fields (via `extra` JSONB, or explicit columns)
- Optional verification / RBAC / social login / 2FA modules
- Email / external provider credentials

**Leave alone** (core auth/security):
- `internal/auth/service.go` — registration, login, refresh, logout, change-password
- `internal/security/*` — Argon2id, JWT, refresh tokens, throttling, audit
- `internal/session/*` — session rotation and reuse detection
- `internal/middleware/authentication.go` — access-token validation

If you need different behavior in the core, add an option instead of forking it.

### Profile customization

Projects have different user fields — OpenShelf needs `student_id`, Badhan
needs `blood_group`, and so on. Two paths:

1. **Use the `extra` JSONB column (no code changes).**

   ```http
   PATCH /api/v1/profile
   Content-Type: application/json
   Authorization: Bearer <access>

   {
     "extra": {
       "student_id": "2024001",
       "department": "Applied Mathematics"
     }
   }
   ```

2. **Add explicit columns** for fields you query or strongly validate. See
   [`docs/api/ProfileManagement.md`](docs/api/ProfileManagement.md) →
   *Customization guide*.

Rule: `extra` is for ad-hoc fields. Anything you filter or index on should be
an explicit column.

### Adding your own endpoints

1. Create a package under `internal/<name>/` (or `modules/<name>/` if optional).
2. Implement models, repository, service, handler.
3. Wire in `cmd/api/main.go`.
4. Register routes in `internal/server/router.go` with the appropriate
   middleware chain (`Authenticate`, `WithPrincipal`, `RequireRole`).
5. Document in `docs/api/` and `openapi.yaml`.
6. Add tests under `internal/<name>/` and `tests/integration/`.

See [`docs/architecture/ModuleArchitecture.md`](docs/architecture/ModuleArchitecture.md)
for the full guide.

---

## Security

Security is a first-class concern in this template, not an add-on.

- **Passwords**: Argon2id with per-user random salts. Never stored or logged in
  plaintext. Automatically rehashed on login if parameters are upgraded.
- **Access tokens**: HS256 JWTs, short-lived (default 15 min), validated for
  signature, alg, issuer, audience, and expiry.
- **Refresh tokens**: 32 random bytes, stored as SHA-256 hash, rotated on every
  refresh. Reuse of a rotated token revokes the entire token family.
- **Login protection**: identifier-based progressive throttling + IP-based rate
  limiting. Unknown emails are not recorded in the throttle table.
- **Account status**: `suspended` and `disabled` accounts cannot log in or
  refresh; suspension/disable revokes all sessions.
- **Password change**: verifies the current password, revokes all sessions,
  forces re-authentication.
- **Session management**: users can only see and revoke their own sessions.
  Ownership is derived from JWT claims, never from request parameters.
- **Error hygiene**: no internal details (DB errors, stack traces, secrets) are
  ever returned to clients. Real errors are logged server-side.
- **Secret hygiene**: `.env` is gitignored; only `.env.example` with dummy
  values is committed. CI greps for obvious secrets.
- **Headers**: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`, `Content-Security-Policy`. `Strict-Transport-Security`
  is set only over TLS.
- **Request limits**: 1 MiB global body cap, per-handler caps where appropriate.
- **CORS**: allowlist from `CORS_ORIGINS`; never `*` with credentials.

See [`docs/security/SecurityPolicy.md`](docs/security/SecurityPolicy.md) and
[`docs/security/TokenManagement.md`](docs/security/TokenManagement.md) for the
full policy.

### Reporting a vulnerability

Please **do not** open a public issue. See [`SECURITY.md`](SECURITY.md).

---

## Roadmap

### Delivered (Phases 1–11)

- [x] Project foundation (config, DB, HTTP server, middleware, Docker, CI)
- [x] Database foundation (7 core tables, indexes, seed, reversible migrations)
- [x] Registration (Argon2id, atomic user + profile + role)
- [x] Login (JWT access, refresh tokens, `/me`, auth middleware)
- [x] Account security (throttling, status, change-password, audit)
- [x] Session management (list, revoke, logout-all, reuse detection)
- [x] Basic authorization (roles, `RequireRole`, ownership)
- [x] Profile management (`GET`/`PATCH`, `extra` JSONB)
- [x] Security hardening (rate limit, headers, body cap, CORS config)
- [x] Testing (unit, integration, e2e, security, coverage, govulncheck)
- [x] API documentation (Markdown + OpenAPI 3)

### Upcoming (Phases 12–13)

- [ ] Docker and CI/CD completion (production image, release workflow)
- [ ] Template preparation (`rename.sh`, template repo settings, v1.0.0)

### Future optional modules (Phase 14)

- [ ] Email verification
- [ ] Phone OTP verification
- [ ] Personal identity verification
- [ ] Advanced RBAC (roles, permissions)
- [ ] Social login (Google, GitHub)
- [ ] Two-factor authentication

---

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Please also read
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

MIT — see [`LICENSE`](LICENSE).