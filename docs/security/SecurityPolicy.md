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