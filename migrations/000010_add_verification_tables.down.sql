DROP INDEX IF EXISTS idx_otp_requests_expires_at;
DROP INDEX IF EXISTS idx_otp_requests_user_purpose;
DROP TABLE IF EXISTS otp_requests;

DROP INDEX IF EXISTS idx_verification_tokens_expires_at;
DROP INDEX IF EXISTS idx_verification_tokens_user_purpose;
DROP TABLE IF EXISTS verification_tokens;

DROP INDEX IF EXISTS idx_user_verifications_verified_at;
DROP TABLE IF EXISTS user_verifications;