# System Architecture

## Overview

Go Auth Starter Template is a **modular monolith**:

- One process, one binary (`cmd/api/main.go`).
- Modules communicate through explicit Go interfaces and service calls.
- Optional modules live under `modules/` and must not introduce mandatory
  dependencies into the core.

## Module map
cmd/api
└── wires everything together

internal/
├── config — env-driven configuration
├── database — pgx connection pool
├── response — standard JSON envelope helpers
├── server — chi router, health, graceful shutdown
├── middleware — authentication, authorization, recovery, CORS,
│ rate limit, body limit, security headers
├── security — Argon2id, JWT, refresh tokens, throttling, audit
├── session — auth_sessions repository (rotation, reuse detection)
├── auth — registration, login, refresh, logout, change-password
├── profile — GET/PATCH profile with extra JSONB
└── authorization — roles, principal, RequireRole, ownership helper

modules/
└── verification/ — optional email/OTP/identity verification (Phase 14)

text

## Request flow (authenticated endpoint)
Client
│ Authorization: Bearer <access>
▼
chi router
│
├─ RequestID / RealIP / Logger (chi built-ins)
├─ Recovery (panic → 500 envelope)
├─ SecurityHeaders (CSP, HSTS, etc.)
├─ BodyLimit (1 MiB cap)
├─ CORS (allowlist from CORS_ORIGINS)
├─ RateLimit (per-IP per-path, auth endpoints)
├─ Authenticate (JWT parse → claims in ctx)
├─ WithPrincipal (load roles → principal in ctx)
▼
Handler
│
├─ ClaimsFromContext / PrincipalFromContext
├─ Service method (business rules)
│ ├─ Repository (SQL)
│ ├─ Security (hashing, JWT, tokens, audit)
│ └─ Session repo
▼
response.JSON(200, envelope)

text

## Module boundaries

| Module | May import | Must not import |
|---|---|---|
| `internal/auth` | security, session, response | profile, authorization |
| `internal/security` | (stdlib + argon2, jwt) | auth, session, profile |
| `internal/session` | (stdlib + pgx) | auth, security |
| `internal/profile` | middleware, response | auth, security, session |
| `internal/authorization` | middleware, response | auth, security, session |
| `internal/middleware` | security (types only), authorization | auth, profile |
| `modules/*` | internal auth/security (read-only) | must add own deps via flags |

## Configuration-driven behavior

- `AUTHORIZATION_ENABLED` — when false, roles come from the JWT only
- `VERIFICATION_ENABLED` — enables optional verification module
- `RBAC_ENABLED` — enables optional advanced RBAC
- `MAIL_ENABLED` — enables optional mailer

## Deployment

- Single container image (`Dockerfile`)
- `docker-compose.yml` for local dev (Postgres + API)
- Migrations run separately (`migrate`), not on app start