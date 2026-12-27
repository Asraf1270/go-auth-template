package profile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type Profile struct {
	UserID    int64
	FullName  string
	Phone     *string
	Extra     map[string]any
	UpdatedAt time.Time
}

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// GetByUserID loads a profile row. Returns ErrProfileNotFound if absent.
func (r *Repository) GetByUserID(ctx context.Context, userID int64) (*Profile, error) {
	var p Profile
	var phone sql.NullString
	var extraRaw []byte

	err := r.db.QueryRowContext(ctx, `
		SELECT user_id, full_name, phone, extra, updated_at
		FROM profiles WHERE user_id = $1
	`, userID).Scan(&p.UserID, &p.FullName, &phone, &extraRaw, &p.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrProfileNotFound
		}
		return nil, fmt.Errorf("get profile: %w", err)
	}
	if phone.Valid {
		s := phone.String
		p.Phone = &s
	}
	p.Extra = map[string]any{}
	if len(extraRaw) > 0 {
		_ = json.Unmarshal(extraRaw, &p.Extra)
	}
	return &p, nil
}

// Update performs a partial update. Only non-nil fields are written.
// Returns the updated profile.
func (r *Repository) Update(ctx context.Context, userID int64, req UpdateProfileRequest) (*Profile, error) {
	// Build the update dynamically. This is safe because column names are fixed.
	setClauses := []string{}
	args := []any{}
	argIdx := 1

	if req.FullName != nil {
		setClauses = append(setClauses, fmt.Sprintf("full_name = $%d", argIdx))
		args = append(args, *req.FullName)
		argIdx++
	}
	if req.Phone != nil {
		setClauses = append(setClauses, fmt.Sprintf("phone = $%d", argIdx))
		args = append(args, *req.Phone)
		argIdx++
	}
	if req.Extra != nil {
		extraBytes, err := json.Marshal(*req.Extra)
		if err != nil {
			return nil, fmt.Errorf("marshal extra: %w", err)
		}
		setClauses = append(setClauses, fmt.Sprintf("extra = $%d::jsonb", argIdx))
		args = append(args, string(extraBytes))
		argIdx++
	}

	// Always bump updated_at.
	setClauses = append(setClauses, "updated_at = NOW()")

	if len(setClauses) == 1 {
		// Only updated_at changed — still a valid no-op update; return current state.
		return r.GetByUserID(ctx, userID)
	}

	query := fmt.Sprintf(`UPDATE profiles SET %s WHERE user_id = $%d`,
		joinComma(setClauses), argIdx)
	args = append(args, userID)

	res, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("update profile: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrProfileNotFound
	}
	return r.GetByUserID(ctx, userID)
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

// PhoneFor returns the user's phone number (empty string if unset).
// Used by the OTP verification provider.
func (r *Repository) PhoneFor(ctx context.Context, userID int64) (string, error) {
	var phone sql.NullString
	err := r.db.QueryRowContext(ctx,
		`SELECT phone FROM profiles WHERE user_id = $1`, userID,
	).Scan(&phone)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", fmt.Errorf("phone for: %w", err)
	}
	if phone.Valid {
		return phone.String, nil
	}
	return "", nil
}
