# Authentication Flow

## Registration
POST /api/v1/auth/register
│
├─ validate request shape (validator)
├─ normalize email (lowercase + trim)
├─ reject weak password (< PASSWORD_MIN_LENGTH)
├─ check duplicate email (fast path)
├─ hash password with Argon2id
├─ resolve default role id ("user")
├─ BEGIN TX
│ ├─ INSERT users
│ ├─ INSERT profiles
│ └─ INSERT user_roles
├─ COMMIT
├─ audit_logs: register
└─ 201 Created

text

## Login
POST /api/v1/auth/login
│
├─ validate request shape
├─ normalize email
├─ throttle check (login_attempts)
│ └─ 429 TooManyAttemptsError if blocked
├─ look up user
│ └─ nil → record attempt + audit + 401 (same message as wrong password)
├─ check status == active
│ └─ not active → record attempt + audit + 403
├─ verify password (Argon2id)
│ └─ fail → record attempt + audit + 401
├─ on success: record success + clear failure counter
├─ needs rehash? → update hash transparently
├─ resolve primary role
├─ create refresh token (32B random, base64url)
├─ store SHA-256 hash in auth_sessions (new token_family_id)
├─ sign JWT access token (HS256, embeds uid/email/role/sid)
├─ audit_logs: login_success
└─ 200 { access, refresh, expiries, session_id }

text

## Refresh (token rotation)
POST /api/v1/auth/refresh
│
├─ validate request
├─ hash presented refresh token → look up session
│ └─ not found → 401
├─ expired? → 401
├─ load user + check status == active → else 403
├─ revoked? → REUSE DETECTED
│ ├─ revoke entire token_family_id
│ ├─ audit_logs: token_reuse_detected
│ └─ 401 "Refresh token reuse detected"
├─ generate new refresh token
├─ rotate: revoke old session + insert new session in same family (TX)
├─ touch last_used_at
├─ sign new access token with new sid
└─ 200 { new access, new refresh, ... }

text

## Logout (single session)
POST /api/v1/auth/logout
│
├─ validate request
├─ hash refresh token → look up session
│ └─ nil → 200 (idempotent)
├─ mark session revoked
├─ audit_logs: logout
└─ 200

text

## Logout all
POST /api/v1/auth/logout-all (Bearer)
│
├─ Authenticate → claims (uid)
├─ WithPrincipal → principal
├─ revoke all active sessions for user
├─ audit_logs: logout (scope=all)
└─ 200

text

## Change password
POST /api/v1/auth/change-password (Bearer)
│
├─ Authenticate + WithPrincipal
├─ validate current_password, new_password
├─ verify current password
├─ reject if new == current
├─ reject if new too short
├─ hash new password
├─ update users.password_hash + password_changed_at
├─ revoke all sessions for user
├─ audit_logs: password_changed
└─ 200 "Password changed. Please sign in again."

text

## Access token lifecycle

- Lifetime: `ACCESS_TOKEN_TTL` (default 15 min)
- Validated for: signature (HS256 only), issuer, audience, expiry, nbf
- Claims: `uid`, `email`, `role`, `sid`, `sub`, `iss`, `aud`, `iat`, `nbf`, `exp`

**Note:** revoking a session does not invalidate an already-issued access
token until it expires. To enforce revocation immediately, the Authenticate
middleware would need to check the session row on every request — an optional
hardening not enabled by default.

## Refresh token lifecycle

- Cryptographically random 32 bytes, base64url (43 chars)
- Stored as SHA-256 hex in `auth_sessions.refresh_token_hash`
- Lifetime: `REFRESH_TOKEN_TTL` (default 720h / 30 days)
- Rotated on every successful refresh
- Tied to a `token_family_id` (UUID); reuse of any rotated token in a family
  revokes all sessions in that family