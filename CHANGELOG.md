# Changelog

All notable changes to Go Auth Starter Template are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Nothing yet.

## [1.0.0] - 2026-12-27

First stable release of the template.

### Added

#### Authentication
- User registration (`POST /api/v1/auth/register`) with atomic user + profile + default role creation
- Login (`POST /api/v1/auth/login`) with JWT access tokens (HS256, default 15 min) and opaque refresh tokens
- Refresh (`POST /api/v1/auth/refresh`) with token rotation and reuse detection (family revocation)
- Logout (`POST /api/v1/auth/logout`) and logout-all (`POST /api/v1/auth/logout-all`)
- Current user (`GET /api/v1/auth/me`)

#### Account Security
- Argon2id password hashing with per-user salts and rehash-on-parameter-change
- Login attempt tracking (`login_attempts`) with progressive throttling
- Account status (`active` / `suspended` / `disabled`)
- Change password (`POST /api/v1/auth/change-password`) revoking all sessions
- Audit logging (`audit_logs`) for security-relevant events

#### Session Management
- Multi-device, multi-session support
- List active sessions (`GET /api/v1/auth/sessions`) with `current` marker
- Revoke one session (`DELETE /api/v1/auth/sessions/{id}`) with ownership enforcement
- Token family reuse detection

#### Profile Management
- `GET /api/v1/profile`
- `PATCH /api/v1/profile` with partial updates
- Free-form `extra` JSONB column for project-specific fields
- Ownership enforced via JWT claims

#### Authorization
- Default `user` role assigned at registration
- Principal model + `WithPrincipal` middleware
- `RequireRole`, `RequireAuthenticated`, `CheckOwnership` helpers
- Configurable via `AUTHORIZATION_ENABLED`

#### Hardening
- Per-IP + per-path rate limiting (in-memory store; swap for Redis for multi-instance)
- Security response headers (CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, HSTS over TLS)
- Global 1 MiB body limit
- CORS allowlist via `CORS_ORIGINS`
- Generic error responses; internal errors logged server-side
- Secret hygiene: `.env` gitignored, CI greps for secrets

#### Infrastructure
- PostgreSQL 16 schema with 7 core tables and 9 reversible migrations
- Multi-stage Dockerfile (non-root user, healthcheck, version metadata)
- `docker-compose.yml` (dev) and `docker-compose.prod.yml` (prod) with migration-on-deploy
- `Makefile` with dev/build/test/docker/migrate/release targets
- GitHub Actions CI (format, vet, unit, integration, e2e, race, coverage, govulncheck, Docker build)
- GitHub Actions release workflow (semver tag → binary + GHCR image + GitHub release)

#### Documentation
- OpenAPI 3 specification (`openapi.yaml`)
- Per-endpoint API docs under `docs/api/`
- Architecture docs under `docs/architecture/`
- Security docs under `docs/security/`
- Database docs under `docs/database/`
- Development docs under `docs/development/`

### Known Limitations
- Rate limiting is in-memory only (multi-instance needs Redis)
- Access tokens remain valid until expiry after a session is revoked (short TTL minimizes this)
- Cookie/CSRF browser flow is documented but not enabled by default

### Optional modules not included in v1.0.0
- Email verification
- Phone OTP verification
- Personal identity verification
- Advanced RBAC
- Social login
- Two-factor authentication

These are planned for a future release (Phase 14).