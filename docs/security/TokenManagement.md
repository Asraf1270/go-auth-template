# Token Management

## Access token

- Format: JWT, HS256
- Lifetime: `ACCESS_TOKEN_TTL` (default 15 min)
- Claims: `uid`, `email`, `role`, `sid`, `sub`, `iss`, `aud`, `iat`, `nbf`, `exp`
- Send: `Authorization: Bearer <token>`
- Validated: signature (HS256 only), issuer, audience, expiry
- Not stored server-side
- On expiry → call `POST /api/v1/auth/refresh`

## Refresh token

- Format: 32 random bytes, base64url (43 chars)
- Storage: SHA-256 hex in `auth_sessions.refresh_token_hash`
- Lifetime: `REFRESH_TOKEN_TTL` (default 720h / 30 days)
- Send in JSON body of `/auth/refresh` and `/auth/logout`
- Rotated on every successful refresh
- Reuse of a rotated token revokes the whole `token_family_id`

## Session lifecycle
login → new session (new family)
refresh → revoke old + insert new (same family)
logout → revoke one session
logout-all → revoke all sessions of user
change-pw → revoke all sessions of user
suspend/dis → revoke all sessions of user

text

## Client guidance

### Android / mobile

- Store the refresh token in `EncryptedSharedPreferences` or the Keychain.
- Keep the access token in memory only; refresh on 401.
- Never log tokens.

### Browser SPA

- Prefer access token in memory + refresh token in an `HttpOnly` cookie
  (see `docs/security/SecurityPolicy.md` → Cookie / CSRF).
- Do not put tokens in `localStorage` if you can avoid it.

### Server-to-server

- Use a dedicated service account (if you add one) or a long-lived refresh token
  stored in a secret manager.

## Inspecting a token (dev only)

```bash
echo "<access_token>" | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool