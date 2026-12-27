-- Generic verification state: one row per user per channel.
CREATE TABLE IF NOT EXISTS user_verifications (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK (channel IN ('email', 'phone', 'identity', 'organization')),
    subject TEXT NOT NULL,               -- the verified value (email address, phone, org id, etc.)
    method TEXT NOT NULL,                -- 'email_token' | 'sms_otp' | 'manual' etc.
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, channel)
);

CREATE INDEX IF NOT EXISTS idx_user_verifications_verified_at ON user_verifications(verified_at);

-- Email / identity verification tokens (hashed, single-use, expiring).
CREATE TABLE IF NOT EXISTS verification_tokens (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,               -- 'email_verify' | 'identity_verify' etc.
    token_hash TEXT NOT NULL UNIQUE,     -- SHA-256 hex of the raw token
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verification_tokens_user_purpose
    ON verification_tokens(user_id, purpose);
CREATE INDEX IF NOT EXISTS idx_verification_tokens_expires_at
    ON verification_tokens(expires_at);

-- Phone OTP requests (hashed, single-use, expiring, attempt-limited).
CREATE TABLE IF NOT EXISTS otp_requests (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    phone TEXT NOT NULL,
    purpose TEXT NOT NULL,               -- 'phone_verify'
    otp_hash TEXT NOT NULL,              -- SHA-256 hex of the code
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_otp_requests_user_purpose
    ON otp_requests(user_id, purpose);
CREATE INDEX IF NOT EXISTS idx_otp_requests_expires_at
    ON otp_requests(expires_at);