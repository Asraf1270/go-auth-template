# Configuration

All configuration is via environment variables. See `.env.example` for the full list.

## Mandatory in production

- `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`
- `APP_ENV=production`
- `APP_DEBUG=false`
- `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL`
- `PASSWORD_MIN_LENGTH` (>= 8)

## Notes

- `AUTH_DEFAULT_ROLE` defaults to `user`.
- `AUTHORIZATION_ENABLED` defaults to `true`.
- `VERIFICATION_ENABLED` defaults to `false` (optional modules).
- Config is validated at startup; missing/invalid values fail fast.



## Optional

- `CORS_ORIGINS` — comma-separated allowed origins (default `http://localhost:3000,http://localhost:5173`)