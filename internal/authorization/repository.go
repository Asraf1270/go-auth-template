package authorization

import (
	"context"
	"database/sql"
	"fmt"
)

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// RolesForUser returns every role name assigned to the user.
func (r *Repository) RolesForUser(ctx context.Context, userID int64) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT ro.name
		FROM user_roles ur
		JOIN roles ro ON ro.id = ur.role_id
		WHERE ur.user_id = $1
		ORDER BY ur.assigned_at ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("roles for user: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan role: %w", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows err: %w", err)
	}
	return out, nil
}

// AssignRole adds a role to a user (idempotent). Returns the role id.
func (r *Repository) AssignRole(ctx context.Context, userID int64, roleName string) (int64, error) {
	var roleID int64
	err := r.db.QueryRowContext(ctx, `
		SELECT id FROM roles WHERE name = $1
	`, roleName).Scan(&roleID)
	if err != nil {
		return 0, fmt.Errorf("find role %q: %w", roleName, err)
	}

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		VALUES ($1, $2)
		ON CONFLICT (user_id, role_id) DO NOTHING
	`, userID, roleID)
	if err != nil {
		return 0, fmt.Errorf("assign role: %w", err)
	}
	return roleID, nil
}

// RemoveRole removes a role from a user (idempotent).
func (r *Repository) RemoveRole(ctx context.Context, userID int64, roleName string) error {
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM user_roles
		WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = $2)
	`, userID, roleName)
	if err != nil {
		return fmt.Errorf("remove role: %w", err)
	}
	return nil
}
