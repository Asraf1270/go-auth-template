package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Repository encapsulates all SQL for the auth module.
type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// EmailExists reports whether a user with the given email exists.
func (r *Repository) EmailExists(ctx context.Context, email string) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, email,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("email exists: %w", err)
	}
	return exists, nil
}

// GetRoleIDByName returns the role id for a role name.
func (r *Repository) GetRoleIDByName(ctx context.Context, name string) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx,
		`SELECT id FROM roles WHERE name = $1`, name,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("get role %q: %w", name, err)
	}
	return id, nil
}

// CreateUserWithProfile atomically creates a user, its profile, and assigns a role.
// All inserts happen in one transaction. On duplicate email, returns ErrEmailAlreadyExists.
func (r *Repository) CreateUserWithProfile(
	ctx context.Context,
	email, passwordHash string,
	profile RegisterProfileRequest,
	roleID int64,
) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var userID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO users (email, password_hash, is_active)
		VALUES ($1, $2, TRUE)
		RETURNING id
	`, email, passwordHash).Scan(&userID)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, ErrEmailAlreadyExists
		}
		return 0, fmt.Errorf("insert user: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO profiles (user_id, full_name, phone, extra)
		VALUES ($1, $2, $3, '{}'::jsonb)
	`, userID, profile.FullName, profile.Phone)
	if err != nil {
		return 0, fmt.Errorf("insert profile: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		VALUES ($1, $2)
	`, userID, roleID)
	if err != nil {
		return 0, fmt.Errorf("insert user_role: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit tx: %w", err)
	}
	return userID, nil
}

// GetByID loads a user by id.
func (r *Repository) GetByID(ctx context.Context, id int64) (*User, error) {
	var u User
	err := r.db.QueryRowContext(ctx, `
		SELECT id, email, password_hash, is_active, status, password_changed_at, created_at, updated_at
		FROM users WHERE id = $1
	`, id).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.IsActive, &u.Status, &u.PasswordChangedAt, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get user by id: %w", err)
	}
	return &u, nil
}

// GetByEmail loads a user by email.
func (r *Repository) GetByEmail(ctx context.Context, email string) (*User, error) {
	var u User
	err := r.db.QueryRowContext(ctx, `
		SELECT id, email, password_hash, is_active, status, password_changed_at, created_at, updated_at
		FROM users WHERE email = $1
	`, email).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.IsActive, &u.Status, &u.PasswordChangedAt, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get user by email: %w", err)
	}
	return &u, nil
}

// GetProfileByUserID loads a profile row.
func (r *Repository) GetProfileByUserID(ctx context.Context, userID int64) (*Profile, error) {
	var p Profile
	var phone sql.NullString
	err := r.db.QueryRowContext(ctx, `
		SELECT user_id, full_name, phone, extra, updated_at
		FROM profiles WHERE user_id = $1
	`, userID).Scan(&p.UserID, &p.FullName, &phone, &p.Extra, &p.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get profile: %w", err)
	}
	if phone.Valid {
		s := phone.String
		p.Phone = &s
	}
	return &p, nil
}

// GetPrimaryRoleForUser returns the user's first assigned role name.
func (r *Repository) GetPrimaryRoleForUser(ctx context.Context, userID int64) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx, `
		SELECT ro.name
		FROM user_roles ur
		JOIN roles ro ON ro.id = ur.role_id
		WHERE ur.user_id = $1
		ORDER BY ur.assigned_at ASC
		LIMIT 1
	`, userID).Scan(&name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", fmt.Errorf("get primary role: %w", err)
	}
	return name, nil
}

// Ping verifies the DB is reachable (used by tests).
func (r *Repository) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return r.db.PingContext(ctx)
}

// UpdatePassword sets a new password hash and bumps password_changed_at.
func (r *Repository) UpdatePassword(ctx context.Context, userID int64, newHash string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE users
		SET password_hash = $2, password_changed_at = NOW(), updated_at = NOW()
		WHERE id = $1
	`, userID, newHash)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	return nil
}

// SetStatus updates the user's status column. Suspending or disabling must be
// accompanied by session revocation (done by the service).
func (r *Repository) SetStatus(ctx context.Context, userID int64, status string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE users
		SET status = $2, is_active = ($2 = 'active'), updated_at = NOW()
		WHERE id = $1
	`, userID, status)
	if err != nil {
		return fmt.Errorf("set status: %w", err)
	}
	return nil
}

// EmailFor returns the user's email address (for verification providers).
func (r *Repository) EmailFor(ctx context.Context, userID int64) (string, error) {
	var email string
	err := r.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", fmt.Errorf("email for: %w", err)
	}
	return email, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return false
}

// PhoneFor returns the user's phone number (empty string if unset).
func (r *Repository) PhoneFor(ctx context.Context, userID int64) (string, error) {
	var phone sql.NullString
	err := r.db.QueryRowContext(ctx, `SELECT phone FROM profiles WHERE user_id = $1`, userID).Scan(&phone)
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
