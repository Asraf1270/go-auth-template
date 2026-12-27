# TOTP 2FA

Optional module. Enable with `TOTP_ENABLED=true` and a `TOTP_ENCRYPTION_KEY`.

TOTP (RFC 6238) is compatible with Google Authenticator, Authy, Microsoft
Authenticator, 1Password, and similar apps [citation:9].

## Configuration

```env
TOTP_ENABLED=true
TOTP_ISSUER=GoAuth
TOTP_ENCRYPTION_KEY=<base64 32-byte key>
TOTP_BACKUP_CODE_COUNT=10
```

Generate a key:

bash
openssl rand -base64 32
The TOTP secret is stored encrypted (AES-GCM) because validation requires
the original secret — you cannot hash it like a password .

Enrollment flow
POST /api/v1/totp/enroll (Bearer) → returns secret, qr_code_url, backup_codes.

User scans the QR code (or enters the secret manually) in their authenticator app.

POST /api/v1/totp/verify-enrollment (Bearer) with {"code":"123456"}.

TOTP is now enabled.

Show the backup codes once — they are not retrievable later.

Login flow
When TOTP is enabled for a user, POST /api/v1/auth/login requires a totp_code:

json
{
  "email": "user@example.com",
  "password": "StrongPassword123",
  "totp_code": "123456"
}
Without totp_code → 401 "TOTP code required."

Invalid code → 401 "Invalid TOTP code."

Reused code (same 30-second step) → 401 "TOTP code already used."

Backup code → accepted once, then consumed

Users without TOTP enabled see no change to login.

Endpoints
Enroll
POST /api/v1/totp/enroll — Bearer

Response 200:

json
{
  "success": true,
  "message": "TOTP enrollment started...",
  "data": {
    "secret": "JBSWY3DPEHPK3PXP",
    "qr_code_url": "otpauth://totp/GoAuth:user@example.com?secret=...&issuer=GoAuth",
    "backup_codes": ["ABCDE12345", "..."]
  }
}
Verify enrollment
POST /api/v1/totp/verify-enrollment — Bearer

Request: {"code": "123456"}

Disable
POST /api/v1/totp/disable — Bearer

Request: {"password": "...", "code": "123456"}

Requires both the current password and a valid TOTP (or backup) code.

Regenerate backup codes
POST /api/v1/totp/backup-codes/regenerate — Bearer

Request: {"password": "..."}

Status
GET /api/v1/totp/status — Bearer

Response 200:

json
{"success": true, "data": {"enabled": true, "backup_codes_remaining": 9}}
Security notes
TOTP secret is encrypted at rest (AES-GCM).

Replay protection: a code from an already-accepted time step is rejected.

Backup codes are SHA-256 hashed and single-use.

Disabling TOTP requires password + code (prevents an attacker with a stolen
session from disabling 2FA).

Codes are validated with a ±1 step skew window (RFC 6238 recommends at most
1 step) .

Backup codes are high-entropy random strings, so a fast hash is sufficient
(unlike passwords, which need Argon2id).