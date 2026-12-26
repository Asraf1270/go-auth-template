package security

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// LoginAttemptRepo persists and queries login attempts.
type LoginAttemptRepo struct {
	db *sql.DB
}

func NewLoginAttemptRepo(db *sql.DB) *LoginAttemptRepo {
	return &LoginAttemptRepo{db: db}
}

// Record inserts an attempt row. success=false for failed attempts.
func (r *LoginAttemptRepo) Record(
	ctx context.Context,
	identifier string,
	ipAddress *string,
	success bool,
) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO login_attempts (identifier, ip_address, success)
		VALUES ($1, $2, $3)
	`, identifier, ipAddress, success)
	if err != nil {
		return fmt.Errorf("record login attempt: %w", err)
	}
	return nil
}

// CountRecentFailures returns the number of failed attempts for an identifier
// within the given window that occurred after the last successful login.
func (r *LoginAttemptRepo) CountRecentFailures(
	ctx context.Context,
	identifier string,
	window time.Duration,
) (int, error) {
	var count int
	since := time.Now().Add(-window)
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM login_attempts
		WHERE identifier = $1
		  AND success = FALSE
		  AND attempted_at >= $2
		  AND attempted_at > COALESCE(
		        (SELECT MAX(attempted_at) FROM login_attempts
		         WHERE identifier = $1 AND success = TRUE),
		        'epoch'::timestamptz
		      )
	`, identifier, since).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count failed attempts: %w", err)
	}
	return count, nil
}

// ClearFailuresFor deletes failed attempts for an identifier (used on success
// to reset the counter, or on password change).
func (r *LoginAttemptRepo) ClearFailuresFor(ctx context.Context, identifier string) error {
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM login_attempts
		WHERE identifier = $1 AND success = FALSE
	`, identifier)
	if err != nil {
		return fmt.Errorf("clear failed attempts: %w", err)
	}
	return nil
}
