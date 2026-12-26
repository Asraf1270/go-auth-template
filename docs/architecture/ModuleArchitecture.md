# Module Architecture

## Design principles

1. **Thin core** — authentication, security, session, basic authorization,
   profile are mandatory. Everything else is optional.
2. **Explicit dependencies** — modules receive what they need via constructor
   arguments. No global state, no init-time singletons.
3. **Interface boundaries** — optional modules (verification, RBAC, social
   login, 2FA) implement interfaces so the core doesn't depend on them.
4. **No cycles** — import graph flows downward:
   - `cmd/api` → everything
   - `internal/server` → handlers + middleware + config
   - handlers → services → repositories → security / database
   - security → (stdlib + argon2 + jwt)

## Module responsibilities

### `internal/auth`
Registration, login, refresh, logout, change-password, current user.
Owns: user, profile, role assignment, session creation on login.

### `internal/security`
Argon2id password hashing, JWT issue/verify, refresh token generation/hash,
login attempt tracking, throttler, audit logger.
Does NOT know about users or sessions directly — callers pass data.

### `internal/session`
CRUD on `auth_sessions`. Rotation is a single transaction (revoke old + insert
new). No knowledge of passwords or JWTs.

### `internal/profile`
GET/PATCH on `profiles`. Enforces ownership by deriving `user_id` from JWT
claims (never from the request).

### `internal/authorization`
Role lookup, role assignment, principal model.
`WithPrincipal` middleware merges DB roles with the JWT's role claim so
single-role and multi-role deployments both work.

### `internal/middleware`
Cross-cutting HTTP concerns: recovery, CORS, security headers, body limit,
rate limit, authentication, authorization.

### `modules/verification` (optional)
Implement a `VerificationProvider` interface. The interface and per-provider
implementations live here; the core never imports this package.

## How to add a new module

1. Create a package under `internal/<name>/` (or `modules/<name>/` if optional).
2. Define models, repository (SQL), service (business logic), handler (HTTP).
3. Wire in `cmd/api/main.go`:
   - Construct repository, service, handler.
   - Add handler to `server.Deps`.
4. Register routes in `internal/server/router.go` with the appropriate
   middleware chain.
5. Document in `docs/api/` and `openapi.yaml`.
6. Add unit + integration tests under `internal/<name>/` and
   `tests/integration/`.

## How to add an optional module

Same as above, but:

- Put it under `modules/<name>/`.
- Gate configuration on a flag (e.g., `VERIFICATION_ENABLED`).
- Only register routes when the flag is true.
- Do not import it from `internal/`.