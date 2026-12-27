# Verification Schema

These tables are used only when `VERIFICATION_ENABLED=true`. They are added by
migration `000010_add_verification_tables`.

## `user_verifications`

One row per user per channel.

| Column | Type | Notes |
|---|---|---|
| user_id | BIGINT FK → users(id) ON DELETE CASCADE | |
| channel | TEXT | `email` / `phone` / `identity` / `organization` |
| subject | TEXT | The verified value (email address, phone number, org id) |
| method | TEXT | `email_token` / `sms_otp` / `manual` |
| verified_at | TIMESTAMPTZ | NULL means not yet verified |
| created_at | TIMESTAMPTZ | |
| updated_at | TIMESTAMPTZ | |

PK: `(user_id, channel)`. Index: `verified_at`.

## `verification_tokens`

For email / identity link-based verification.

| Column | Type | Notes |
|---|---|---|
| id | BIGSERIAL PK | |
| user_id | BIGINT FK → users(id) ON DELETE CASCADE | |
| purpose | TEXT | e.g. `email_verify` |
| token_hash | TEXT UNIQUE | SHA-256 hex of the raw token |
| expires_at | TIMESTAMPTZ | |
| used_at | TIMESTAMPTZ | NULL if unused |
| created_at | TIMESTAMPTZ | |

Indexes: `(user_id, purpose)`, `expires_at`.

## `otp_requests`

For phone OTP verification.

| Column | Type | Notes |
|---|---|---|
| id | BIGSERIAL PK | |
| user_id | BIGINT FK → users(id) ON DELETE CASCADE | |
| phone | TEXT | Destination phone number |
| purpose | TEXT | `phone_verify` |
| otp_hash | TEXT | SHA-256 hex of the code |
| attempts | INT NOT NULL DEFAULT 0 | Incremented on wrong code |
| max_attempts | INT NOT NULL DEFAULT 5 | Cap |
| expires_at | TIMESTAMPTZ | |
| used_at | TIMESTAMPTZ | NULL if unused |
| created_at | TIMESTAMPTZ | |

Indexes: `(user_id, purpose)`, `expires_at`.

## Rules

- Store only hashes; never store raw tokens or codes.
- Every credential expires.
- Every credential is single-use (`used_at` is set on success).
- OTPs have an attempt cap enforced in the repository transaction.