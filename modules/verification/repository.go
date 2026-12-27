package verification

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Repository owns all SQL for the verification module.
type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// --- user_verifications ---

// UpsertVerified marks a user verified on the given channel with subject+method.
func (r *Repository) UpsertVerified(
	ctx context.Context,
	userID int64,
	channel Channel,
	subject, method string,
) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO user_verifications (user_id, channel, subject, method, verified_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (user_id, channel)
		DO UPDATE SET subject = EXCLUDED.subject,
		              method = EXCLUDED.method,
		              verified_at = EXCLUDED.verified_at,
		              updated_at = NOW()
	`, userID, string(channel), subject, method)
	if err != nil {
		return fmt.Errorf("upsert verified: %w", err)
	}
	return nil
}

// IsVerified reports whether a user is verified on a channel.
func (r *Repository) IsVerified(ctx context.Context, userID int64, channel Channel) (bool, error) {
	var verifiedAt sql.NullTime
	err := r.db.QueryRowContext(ctx, `
		SELECT verified_at FROM user_verifications
		WHERE user_id = $1 AND channel = $2
	`, userID, string(channel)).Scan(&verifiedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("is verified: %w", err)
	}
	return verifiedAt.Valid, nil
}

// AllStatuses returns map[channel]bool for a user (verified true/false).
func (r *Repository) AllStatuses(ctx context.Context, userID int64) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT channel, verified_at IS NOT NULL
		FROM user_verifications
		WHERE user_id = $1
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("all statuses: %w", err)
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var ch string
		var verified bool
		if err := rows.Scan(&ch, &verified); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		out[ch] = verified
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}
	return out, nil
}

// --- verification_tokens ---

// CreateToken stores a hashed token for a user/purpose.
func (r *Repository) CreateToken(
	ctx context.Context,
	userID int64,
	purpose, tokenHash string,
	expiresAt time.Time,
) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO verification_tokens (user_id, purpose, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
	`, userID, purpose, tokenHash, expiresAt)
	if err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	return nil
}

// ConsumeToken atomically marks a token as used if it is unused and unexpired.
// Returns the user id on success, ErrInvalidToken if not found/expired,
// ErrTokenAlreadyUsed if already consumed.
func (r *Repository) ConsumeToken(ctx context.Context, purpose, tokenHash string) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		id        int64
		userID    int64
		expiresAt time.Time
		usedAt    sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, user_id, expires_at, used_at
		FROM verification_tokens
		WHERE purpose = $1 AND token_hash = $2
		FOR UPDATE
	`, purpose, tokenHash).Scan(&id, &userID, &expiresAt, &usedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrInvalidToken
		}
		return 0, fmt.Errorf("lookup token: %w", err)
	}
	if usedAt.Valid {
		return 0, ErrTokenAlreadyUsed
	}
	if time.Now().After(expiresAt) {
		return 0, ErrInvalidToken
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE verification_tokens SET used_at = NOW() WHERE id = $1
	`, id); err != nil {
		return 0, fmt.Errorf("mark used: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return userID, nil
}

// --- otp_requests ---

// CreateOTP stores a hashed OTP for a user/phone/purpose.
func (r *Repository) CreateOTP(
	ctx context.Context,
	userID int64,
	phone, purpose, otpHash string,
	maxAttempts int,
	expiresAt time.Time,
) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO otp_requests (user_id, phone, purpose, otp_hash, max_attempts, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, userID, phone, purpose, otpHash, maxAttempts, expiresAt)
	if err != nil {
		return fmt.Errorf("create otp: %w", err)
	}
	return nil
}

// ConsumeOTP validates an OTP against the most recent unused, unexpired request
// for the user/purpose. Returns the phone (subject) on success.
func (r *Repository) ConsumeOTP(
	ctx context.Context,
	userID int64,
	purpose, otpHash string,
) (string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		id          int64
		phone       string
		storedHash  string
		attempts    int
		maxAttempts int
		expiresAt   time.Time
		usedAt      sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, phone, otp_hash, attempts, max_attempts, expires_at, used_at
		FROM otp_requests
		WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE
	`, userID, purpose).Scan(&id, &phone, &storedHash, &attempts, &maxAttempts, &expiresAt, &usedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrInvalidOTP
		}
		return "", fmt.Errorf("lookup otp: %w", err)
	}

	if time.Now().After(expiresAt) {
		return "", ErrOTPExpired
	}
	if attempts >= maxAttempts {
		return "", ErrOTPAttemptsExceeded
	}

	if storedHash != otpHash {
		// Increment attempts; if it now equals max, mark as failed by leaving it unused
		// but further attempts will hit the "attempts >= max" check.
		_, _ = tx.ExecContext(ctx, `UPDATE otp_requests SET attempts = attempts + 1 WHERE id = $1`, id)
		// Commit so the attempt count persists.
		_ = tx.Commit()
		return "", ErrInvalidOTP
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE otp_requests SET used_at = NOW() WHERE id = $1
	`, id); err != nil {
		return "", fmt.Errorf("mark used: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit: %w", err)
	}
	return phone, nil
}
