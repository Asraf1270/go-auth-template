# Customization

After cloning the template, you need to customize a small set of things. The
core auth, session, and security implementation should remain unchanged.

1. Rename the Go module

./scripts/rename.sh your-new-name
(If scripts/rename.sh doesn't exist yet, see Phase 13. Meanwhile, manually
search github.com/Asraf1270/go-auth-template and replace with your new path.)

2. Update .env
Copy .env.example to .env and set:

APP_NAME — your application name

DB_* — your database connection

JWT_SECRET — at least 32 random characters in production

JWT_ISSUER, JWT_AUDIENCE — set to your app's identifiers

AUTH_DEFAULT_ROLE — usually stays user

3. Customize profile fields
Two options:

Quick: store project-specific fields in the extra JSONB column via
PATCH /api/v1/profile. No code changes needed.

Strong: add explicit columns for fields you query or validate. See
docs/api/ProfileManagement.md §"Customization guide".

4. Add your endpoints
New features should live in their own package under internal/ (or
modules/ for optional capabilities). Wire dependencies in cmd/api/main.go
and register routes in internal/server/router.go.

Do not modify internal/auth or internal/security unless you're fixing a
security issue in the core — those modules should remain stable across projects.

5. Optional modules
These are disabled by default and live under modules/:

Email verification

Phone OTP

Personal identity verification

Advanced RBAC

Social login

Two-factor authentication

Enable them one by one as projects need them (see Phase 14).

6. Do not change
internal/auth/service.go — core registration/login/refresh/logout logic

internal/security/* — password hashing, JWT, refresh tokens

internal/session/* — session rotation and reuse detection

internal/middleware/authentication.go — access-token validation