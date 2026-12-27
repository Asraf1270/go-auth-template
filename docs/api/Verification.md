# Verification

Verification is **optional** and disabled by default. Enable it in `.env`:

```env
VERIFICATION_ENABLED=true
VERIFICATION_PROVIDER=email   # or: otp
When disabled, none of the endpoints below are registered.

Channels
Channel	Provider	Purpose
email	email	Confirm the user owns their email
phone	otp	Confirm the user owns their phone number
identity / organization	future	Reserved channels
Flow (email)
Call POST /api/v1/verification/email/send (Bearer). A link with a one-time token is emailed to the caller's address.

The user follows the link to your frontend, which extracts the token.

Call POST /api/v1/verification/email/verify with {"token": "..."} (no auth required).

GET /api/v1/verification/status (Bearer) returns {"email": true, ...}.

Tokens expire (VERIFICATION_EMAIL_TTL, default 24h) and are single-use.

Flow (phone OTP)
Call POST /api/v1/verification/otp/send (Bearer). A numeric code is sent via SMS.

Call POST /api/v1/verification/otp/verify (Bearer) with {"code": "123456"}.

GET /api/v1/verification/status returns {"phone": true, ...}.

Codes expire (VERIFICATION_OTP_TTL, default 5 min), are single-use, and have an attempt cap (VERIFICATION_OTP_MAX_ATTEMPTS, default 5).

Endpoints
Send (email or OTP)
Method: POST

URL: /api/v1/verification/email/send or /api/v1/verification/otp/send

Auth: Bearer access token

Request body: none

Response 200:

json
{
  "success": true,
  "message": "Verification sent.",
  "data": {
    "sent_to": "b***@example.com",
    "expires_at": "2026-12-27T15:00:00Z",
    "method": "email_token"
  }
}
sent_to is masked. method is email_token or sms_otp.

Verify (email)
Method: POST

URL: /api/v1/verification/email/verify

Auth: none

Request body: {"token": "<raw token from link>"}

Verify (OTP)
Method: POST

URL: /api/v1/verification/otp/verify

Auth: Bearer access token

Request body: {"code": "123456"}

Response 200 (both):

json
{ "success": true, "message": "Verification complete." }
Errors:

Status	Meaning
400	Malformed request body
401	Invalid/expired token or OTP
409	Token already used (email)
422	Missing destination (no email or phone on profile)
429	OTP attempts exhausted
Status
Method: GET

URL: /api/v1/verification/status

Auth: Bearer access token

Response 200:

json
{
  "success": true,
  "message": "OK.",
  "data": {
    "email": true,
    "phone": false,
    "identity": false,
    "organization": false,
    "method": "email_token"
  }
}
Security notes
Tokens and OTPs are stored as SHA-256 hashes, never plaintext.

Email tokens are 32 random bytes (base64url). OTPs are VERIFICATION_OTP_CODE_LENGTH random digits.

All credentials are single-use. Reusing an email token returns 409; reusing an OTP returns 401.

Credentials expire (VERIFICATION_EMAIL_TTL / VERIFICATION_OTP_TTL).

OTPs have an attempt cap; wrong attempts increment attempts and eventually return 429.

Verification is independent of account activation. A newly registered user is active but unverified; you decide which features require verified=true.

Verification status must not be inferred from account status. Query user_verifications (or GET /verification/status).