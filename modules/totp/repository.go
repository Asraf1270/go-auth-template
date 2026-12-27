package totp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// --- user_totp ---

func (r *Repository) Get(ctx context.Context, userID int64) (*UserTOTP, error) {
	var u UserTOTP
	err := r.db.QueryRowContext(ctx, `
		SELECT user_id, secret_encrypted, enabled, last_accepted_step
		FROM user_totp WHERE user_id = $1
	`, userID).Scan(&u.UserID, &u.SecretEncrypted, &u.Enabled, &u.LastAcceptedStep)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get totp: %w", err)
	}
	return &u, nil
}

// Create stores a new (disabled) TOTP enrollment for a user.
func (r *Repository) Create(ctx context.Context, userID int64, secretEncrypted []byte) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO user_totp (user_id, secret_encrypted, enabled)
		VALUES ($1, $2, FALSE)
		ON CONFLICT (user_id) DO UPDATE
		SET secret_encrypted = EXCLUDED.secret_encrypted,
		    enabled = FALSE,
		    last_accepted_step = 0,
		    updated_at = NOW()
	`, userID, secretEncrypted)
	if err != nil {
		return fmt.Errorf("create totp: %w", err)
	}
	return nil
}

// Enable marks TOTP as enabled.
func (r *Repository) Enable(ctx context.Context, userID int64) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE user_totp SET enabled = TRUE, updated_at = NOW()
		WHERE user_id = $1
	`, userID)
	if err != nil {
		return fmt.Errorf("enable totp: %w", err)
	}
	return nil
}

// Disable removes the TOTP enrollment entirely.
func (r *Repository) Disable(ctx context.Context, userID int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = $1`, userID)
	if err != nil {
		return fmt.Errorf("disable totp: %w", err)
	}
	return nil
}

// UpdateLastStep advances the replay-protection step.
func (r *Repository) UpdateLastStep(ctx context.Context, userID int64, step int64) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE user_totp SET last_accepted_step = $2, updated_at = NOW()
		WHERE user_id = $1
	`, userID, step)
	if err != nil {
		return fmt.Errorf("update step: %w", err)
	}
	return nil
}

// --- backup codes ---

func (r *Repository) CreateBackupCodes(ctx context.Context, userID int64, hashes []string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Delete any existing codes first
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_totp_backup_codes WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("delete old codes: %w", err)
	}

	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_totp_backup_codes (user_id, code_hash)
			VALUES ($1, $2)
		`, userID, h); err != nil {
			return fmt.Errorf("insert code: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// ConsumeBackupCode marks a matching unused code as used and returns true.
// Returns false if no matching unused code exists.
func (r *Repository) ConsumeBackupCode(ctx context.Context, userID int64, hash string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE user_totp_backup_codes
		SET used_at = NOW()
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
	`, userID, hash)
	if err != nil {
		return false, fmt.Errorf("consume backup code: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (r *Repository) CountUnusedBackupCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_totp_backup_codes
		WHERE user_id = $1 AND used_at IS NULL
	`, userID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count backup codes: %w", err)
	}
	return n, nil
}

// --- internal model ---

type UserTOTP struct {
	UserID           int64
	SecretEncrypted  []byte
	Enabled          bool
	LastAcceptedStep int64
	UpdatedAt        time.Time
}
