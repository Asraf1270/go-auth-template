package session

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

// Create inserts a new session row.
func (r *Repository) Create(
	ctx context.Context,
	userID int64,
	refreshTokenHash, tokenFamilyID string,
	deviceName, ipAddress, userAgent *string,
	expiresAt time.Time,
) (string, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO auth_sessions
			(user_id, refresh_token_hash, token_family_id, device_name, ip_address, user_agent, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id
	`, userID, refreshTokenHash, tokenFamilyID, deviceName, ipAddress, userAgent, expiresAt).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

// GetByRefreshTokenHash returns the session row matching the given hash,
// regardless of revocation or expiry. Callers must check those.
func (r *Repository) GetByRefreshTokenHash(ctx context.Context, hash string) (*Session, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, user_id, refresh_token_hash, token_family_id,
		       device_name, ip_address, user_agent,
		       expires_at, revoked_at, created_at, last_used_at
		FROM auth_sessions
		WHERE refresh_token_hash = $1
	`, hash)
	return scanSession(row)
}

// Revoke marks a single session as revoked.
func (r *Repository) Revoke(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE auth_sessions SET revoked_at = NOW()
		WHERE id = $1 AND revoked_at IS NULL
	`, id)
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// RevokeByFamily revokes every session in a token family. Used when
// refresh-token reuse is detected.
func (r *Repository) RevokeByFamily(ctx context.Context, familyID string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE auth_sessions SET revoked_at = NOW()
		WHERE token_family_id = $1 AND revoked_at IS NULL
	`, familyID)
	if err != nil {
		return fmt.Errorf("revoke family: %w", err)
	}
	return nil
}

// RevokeAllForUser revokes all of a user's active sessions.
func (r *Repository) RevokeAllForUser(ctx context.Context, userID int64) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE auth_sessions SET revoked_at = NOW()
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID)
	if err != nil {
		return fmt.Errorf("revoke all for user: %w", err)
	}
	return nil
}

// TouchLastUsed updates last_used_at.
func (r *Repository) TouchLastUsed(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE auth_sessions SET last_used_at = NOW() WHERE id = $1
	`, id)
	if err != nil {
		return fmt.Errorf("touch session: %w", err)
	}
	return nil
}

// ListActiveByUser returns non-revoked, non-expired sessions for a user.
func (r *Repository) ListActiveByUser(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, user_id, refresh_token_hash, token_family_id,
		       device_name, ip_address, user_agent,
		       expires_at, revoked_at, created_at, last_used_at
		FROM auth_sessions
		WHERE user_id = $1
		  AND revoked_at IS NULL
		  AND expires_at > NOW()
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()

	var out []Session
	for rows.Next() {
		var s Session
		var device, ip, ua sql.NullString
		var revoked sql.NullTime
		if err := rows.Scan(
			&s.ID, &s.UserID, &s.RefreshTokenHash, &s.TokenFamilyID,
			&device, &ip, &ua,
			&s.ExpiresAt, &revoked, &s.CreatedAt, &s.LastUsedAt,
		); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		if device.Valid {
			v := device.String
			s.DeviceName = &v
		}
		if ip.Valid {
			v := ip.String
			s.IPAddress = &v
		}
		if ua.Valid {
			v := ua.String
			s.UserAgent = &v
		}
		if revoked.Valid {
			t := revoked.Time
			s.RevokedAt = &t
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows err: %w", err)
	}
	return out, nil
}

// GetByID returns a session by id.
func (r *Repository) GetByID(ctx context.Context, id string) (*Session, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, user_id, refresh_token_hash, token_family_id,
		       device_name, ip_address, user_agent,
		       expires_at, revoked_at, created_at, last_used_at
		FROM auth_sessions
		WHERE id = $1
	`, id)
	return scanSession(row)
}

// Rotate atomically: revoke the current session and create a new one in the same
// family. Returns the new session id.
func (r *Repository) Rotate(
	ctx context.Context,
	oldSessionID string,
	userID int64,
	newRefreshHash, familyID string,
	deviceName, ipAddress, userAgent *string,
	expiresAt time.Time,
) (string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin rotate tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE auth_sessions SET revoked_at = NOW()
		WHERE id = $1 AND revoked_at IS NULL
	`, oldSessionID); err != nil {
		return "", fmt.Errorf("revoke old: %w", err)
	}

	var newID string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO auth_sessions
			(user_id, refresh_token_hash, token_family_id, device_name, ip_address, user_agent, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id
	`, userID, newRefreshHash, familyID, deviceName, ipAddress, userAgent, expiresAt).Scan(&newID)
	if err != nil {
		return "", fmt.Errorf("insert new session: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit rotate: %w", err)
	}
	return newID, nil
}

func scanSession(row *sql.Row) (*Session, error) {
	var s Session
	var device, ip, ua sql.NullString
	var revoked sql.NullTime
	err := row.Scan(
		&s.ID, &s.UserID, &s.RefreshTokenHash, &s.TokenFamilyID,
		&device, &ip, &ua,
		&s.ExpiresAt, &revoked, &s.CreatedAt, &s.LastUsedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("scan session: %w", err)
	}
	if device.Valid {
		v := device.String
		s.DeviceName = &v
	}
	if ip.Valid {
		v := ip.String
		s.IPAddress = &v
	}
	if ua.Valid {
		v := ua.String
		s.UserAgent = &v
	}
	if revoked.Valid {
		t := revoked.Time
		s.RevokedAt = &t
	}
	return &s, nil
}
