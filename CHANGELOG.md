# Changelog

All notable changes to Go Auth Starter Template are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Nothing yet.

## [1.2.0] - 2026-12-27

### Added

#### Advanced RBAC (`modules/rbac`)
- Optional permission system layered on top of the default role model (`RBAC_ENABLED=true`)
- `permissions` and `role_permissions` tables (migration 000011), seeded with `manage_rbac`
- Effective permissions computed as the union of a user's roles' permissions
- `RequirePermission` middleware for endpoint-level guards
- Endpoints:
  - `GET /api/v1/rbac/permissions`
  - `POST /api/v1/rbac/permissions` (requires `manage_rbac`)
  - `GET /api/v1/rbac/roles/{role}/permissions`
  - `POST /api/v1/rbac/roles/{role}/permissions` (requires `manage_rbac`)
  - `DELETE /api/v1/rbac/roles/{role}/permissions/{permission}` (requires `manage_rbac`)
  - `GET /api/v1/rbac/me/permissions`
- Permissions are read from the database per request, so grants take effect without re-login
- Integration tests covering permission CRUD, grant/revoke, and effective-permission checks
- Documentation: `docs/api/RBAC.md`, updated `openapi.yaml`

#### TOTP 2FA (`modules/totp`)
- Optional TOTP (RFC 6238) two-factor authentication (`TOTP_ENABLED=true`)
- `user_totp` and `user_totp_backup_codes` tables (migration 000012)
- TOTP secret stored encrypted at rest (AES-GCM) using `TOTP_ENCRYPTION_KEY`
- Backup codes (SHA-256 hashed, single-use, configurable count)
- Replay protection using the matched code's time step (RFC 6238 ±1 step skew)
- Login integration: `totp_code` field on `POST /api/v1/auth/login` when TOTP is enabled for the user
- `auth.TOTPChecker` interface keeps `internal/auth` decoupled from `modules/totp` (no import cycle)
- Endpoints:
  - `POST /api/v1/totp/enroll`
  - `POST /api/v1/totp/verify-enrollment`
  - `POST /api/v1/totp/disable` (password + code required)
  - `POST /api/v1/totp/backup-codes/regenerate` (password required)
  - `GET /api/v1/totp/status`
- Integration tests covering enrollment, login code verification, replay rejection, and backup code consumption
- Documentation: `docs/api/TOTP.md`, updated `openapi.yaml`

### Changed
- `internal/config/config.go`: added `RBACConfig` and `TOTPConfig` with validation
- `internal/server/router.go`: RBAC and TOTP routes gated on their respective feature flags
- `cmd/api/main.go`: wired RBAC and TOTP modules (both optional, no-op when disabled)
- `.env.example`: added `RBAC_ENABLED`, `TOTP_ENABLED`, `TOTP_ISSUER`, `TOTP_ENCRYPTION_KEY`, `TOTP_BACKUP_CODE_COUNT`

### Fixed
- Docker CI job fails on every PR (buildx/build-push step misconfigured) — see `.github/workflows/ci.yml`

## [1.1.0] - 2026-12-27

### Added

#### Verification module (`modules/verification`)
- Optional verification module (`VERIFICATION_ENABLED=true`)
- Generic `VerificationProvider` interface supporting multiple channels
- Email link verification (`VERIFICATION_PROVIDER=email`)
- Phone OTP verification (`VERIFICATION_PROVIDER=otp`)
- `user_verifications`, `verification_tokens`, `otp_requests` tables (migration 000010)
- Credentials stored as SHA-256 hashes, single-use, with expiry
- Endpoints:
  - `POST /api/v1/verification/email/send`
  - `POST /api/v1/verification/email/verify`
  - `POST /api/v1/verification/otp/send`
  - `POST /api/v1/verification/otp/verify`
  - `GET /api/v1/verification/status`
- Mailer interface with `NoopMailer` (default) and `SMTPMailer`
- Integration tests covering email + OTP flows and token reuse rejection
- Documentation: `docs/api/Verification.md`, `docs/database/VerificationSchema.md`

### Changed
- `internal/config/config.go`: added `VerificationConfig`
- `.env.example`: added `VERIFICATION_*` variables

## [1.0.0] - 2026-12-27

First stable release of the template.

### Added

#### Authentication
- User registration (`POST /api/v1/auth/register`) with atomic user + profile + default role creation
- Login (`POST /api/v1/auth/login`) with JWT access tokens (HS256, default 15 min) and opaque refresh tokens
- Refresh (`POST /api/v1/auth/refresh`) with token rotation and reuse detection
- Logout (`POST /api/v1/auth/logout`) and logout-all (`POST /api/v1/auth/logout-all`)
- Current user (`GET /api/v1/auth/me`)

#### Account Security
- Argon2id password hashing with per-user salts and rehash-on-parameter-change
- Login attempt tracking with progressive throttling
- Account status (`active` / `suspended` / `disabled`)
- Change password (`POST /api/v1/auth/change-password`) revoking all sessions
- Audit logging

#### Session Management
- Multi-device, multi-session support
- List active sessions (`GET /api/v1/auth/sessions`) with `current` marker
- Revoke one session (`DELETE /api/v1/auth/sessions/{id}`) with ownership enforcement
- Token family reuse detection

#### Profile Management
- `GET /api/v1/profile`
- `PATCH /api/v1/profile` with partial updates
- Free-form `extra` JSONB column
- Ownership enforced via JWT claims

#### Authorization
- Default `user` role assigned at registration
- Principal model + `WithPrincipal` middleware
- `RequireRole`, `RequireAuthenticated`, `CheckOwnership` helpers

#### Hardening
- Per-IP + per-path rate limiting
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
- GitHub Actions CI (format, vet, unit, integration, e2e, race, coverage, govulncheck)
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
- Access tokens remain valid until expiry after a session is revoked
- Cookie/CSRF browser flow is documented but not enabled by default