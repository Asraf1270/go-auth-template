# Security Policy

## Password policy

- Minimum length: `PASSWORD_MIN_LENGTH` (default 8).
- Maximum length: 128 characters.
- Stored as Argon2id hash with per-user random salt.
- Rehash automatically on login if `DefaultArgon2Params` has been upgraded.
- Never logged; never returned in any response.
- Changing the password revokes all active sessions.

## Access tokens

- HS256 signed JWTs.
- Lifetime: `ACCESS_TOKEN_TTL` (default 15 min).
- Validated for signature, alg, issuer, audience, and expiry.
- Never stored server-side.

## Refresh tokens

- 256-bit random opaque tokens.
- Stored hashed (SHA-256) in `auth_sessions.refresh_token_hash`.
- Rotated on every successful refresh.
- Presenting a previously rotated token revokes the token family and triggers
  `token_reuse_detected` audit event.
- Bound to session id, device, and IP.

## Login throttling

- Failed attempts written to `login_attempts` with identifier, IP, timestamp.
- Policy: after `LOGIN_MAX_ATTEMPTS` failures within the tracking window,
  block further attempts with `429` + `Retry-After`.
- Successful login clears failures for that identifier.
- Cooldown is progressive: 1×, 2×, 3×, 4× `LOGIN_LOCKOUT_DURATION`.

## Account status

- `active`, `suspended`, `disabled`.
- Suspended/disabled accounts cannot log in or refresh.
- Suspension/disable revokes all sessions.

## Audit logging

- All security-relevant events written to `audit_logs` with `user_id`
  (nullable), `event_type`, `ip_address`, `user_agent`, `metadata`.
- Events: register, login_success, login_failed, login_throttled, logout,
  password_changed, account_suspend, account_disable, account_activate,
  token_reuse_detected, session_revoked.

## Secrets

- `JWT_SECRET` must be ≥ 32 characters in production.
- Never commit `.env`; only `.env.example` with dummy values.
- Database password, SMTP credentials are never logged or returned.


## Hardening (Phase 9)

### Rate limiting

- In-memory `MemoryStore` by default (single-instance).
- Per-IP + per-path limits:
  - `POST /auth/register`: 5/min
  - `POST /auth/login`: 10/min
  - `POST /auth/refresh`: 30/min
- Standard headers: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, `Retry-After` (on 429).
- Swap `MemoryStore` for a Redis-backed `RateLimitStore` in multi-instance deployments.
- This is a **second layer**; the identifier-based throttle from Phase 5 still applies.

### Security headers

Every response includes:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` — **only over TLS** |

### Request size limits

- Global 1 MiB body cap via `http.MaxBytesReader` (middleware).
- Per-handler caps remain in place (auth handlers use 1 MiB; profile uses 1 MiB).
- Oversized requests return `413` with JSON envelope.

### CORS

- Allowlist from `CORS_ORIGINS` env var (comma-separated).
- Default dev origins: `http://localhost:3000`, `http://localhost:5173`.
- `Access-Control-Allow-Credentials: true` (for future cookie flows).
- **Never** use `*` with credentials.

### Error hygiene

- Handlers log internal errors with `log.Printf` and respond with generic
  messages (`"Internal server error."`).
- No `err.Error()` is interpolated into any response body.
- Auth middleware returns generic `401` messages (does not reveal whether a
  token was missing, malformed, expired, or invalid).

### Secret hygiene

- `.env` is gitignored; only `.env.example` with dummy values is tracked.
- CI runs a crude grep for secret-looking values in tracked `.env*` files.
- `JWT_SECRET` must be ≥ 32 chars in production (validated at startup).

### Cookie / CSRF

**Default: bearer tokens in `Authorization` headers.** This is CSRF-immune
because browsers do not attach custom headers cross-site.

If a project needs cookie-based browser sessions, implement a separate
`modules/browser_session/` package that:

- Sets `HttpOnly`, `Secure`, `SameSite=Lax|Strict` cookies.
- Issues a readable `csrf_token` cookie and requires `X-CSRF-Token` header
  on state-changing requests (double-submit pattern).
- Configures CORS with `Access-Control-Allow-Credentials: true` and an
  explicit origin allowlist.

Do not mix cookie auth and bearer auth on the same endpoints without a
clear precedence rule.