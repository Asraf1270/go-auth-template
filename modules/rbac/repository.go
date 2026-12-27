package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// --- permissions ---

func (r *Repository) ListPermissions(ctx context.Context) ([]Permission, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, COALESCE(description, '')
		FROM permissions
		ORDER BY name
	`)
	if err != nil {
		return nil, fmt.Errorf("list permissions: %w", err)
	}
	defer rows.Close()

	var out []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Name, &p.Description); err != nil {
			return nil, fmt.Errorf("scan permission: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}
	return out, nil
}

func (r *Repository) CreatePermission(ctx context.Context, name, description string) (*Permission, error) {
	var p Permission
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO permissions (name, description)
		VALUES ($1, $2)
		RETURNING id, name, COALESCE(description, '')
	`, name, description).Scan(&p.ID, &p.Name, &p.Description)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrPermissionExists
		}
		return nil, fmt.Errorf("create permission: %w", err)
	}
	return &p, nil
}

func (r *Repository) PermissionExists(ctx context.Context, name string) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM permissions WHERE name = $1)
	`, name).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("permission exists: %w", err)
	}
	return exists, nil
}

// --- role_permissions ---

// ListRolePermissions returns permission names for a role.
func (r *Repository) ListRolePermissions(ctx context.Context, roleName string) ([]string, error) {
	roleID, err := r.roleIDByName(ctx, roleName)
	if err != nil {
		return nil, err
	}
	if roleID == 0 {
		return nil, ErrRoleNotFound
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT p.name
		FROM role_permissions rp
		JOIN permissions p ON p.id = rp.permission_id
		WHERE rp.role_id = $1
		ORDER BY p.name
	`, roleID)
	if err != nil {
		return nil, fmt.Errorf("list role permissions: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}
	return out, nil
}

// GrantPermissionsToRole adds permissions to a role. Unknown permissions cause
// ErrPermissionNotFound. Existing grants are skipped (idempotent).
func (r *Repository) GrantPermissionsToRole(ctx context.Context, roleName string, permissionNames []string) error {
	roleID, err := r.roleIDByName(ctx, roleName)
	if err != nil {
		return err
	}
	if roleID == 0 {
		return ErrRoleNotFound
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, name := range permissionNames {
		var permID int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM permissions WHERE name = $1`, name).Scan(&permID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrPermissionNotFound, name)
			}
			return fmt.Errorf("lookup permission: %w", err)
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO role_permissions (role_id, permission_id)
			VALUES ($1, $2)
			ON CONFLICT (role_id, permission_id) DO NOTHING
		`, roleID, permID)
		if err != nil {
			return fmt.Errorf("grant: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (r *Repository) RevokePermissionFromRole(ctx context.Context, roleName, permissionName string) error {
	roleID, err := r.roleIDByName(ctx, roleName)
	if err != nil {
		return err
	}
	if roleID == 0 {
		return ErrRoleNotFound
	}

	res, err := r.db.ExecContext(ctx, `
		DELETE FROM role_permissions
		WHERE role_id = $1
		  AND permission_id = (SELECT id FROM permissions WHERE name = $2)
	`, roleID, permissionName)
	if err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrPermissionNotFound
	}
	return nil
}

// EffectivePermissions returns the union of permissions of all roles the user
// holds. This is the query the middleware uses.
func (r *Repository) EffectivePermissions(ctx context.Context, userID int64) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT p.name
		FROM user_roles ur
		JOIN role_permissions rp ON rp.role_id = ur.role_id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE ur.user_id = $1
		ORDER BY p.name
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("effective permissions: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}
	return out, nil
}

// UserHasPermission reports whether the user's effective permissions include
// the given permission. Used by middleware and by RequirePermission checks.
func (r *Repository) UserHasPermission(ctx context.Context, userID int64, permission string) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM user_roles ur
			JOIN role_permissions rp ON rp.role_id = ur.role_id
			JOIN permissions p ON p.id = rp.permission_id
			WHERE ur.user_id = $1 AND p.name = $2
		)
	`, userID, permission).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("user has permission: %w", err)
	}
	return exists, nil
}

// --- helpers ---

func (r *Repository) roleIDByName(ctx context.Context, name string) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx, `SELECT id FROM roles WHERE name = $1`, name).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("role id: %w", err)
	}
	return id, nil
}

func isUniqueViolation(err error) bool {
	// Works with pgx stdlib driver; matches SQLSTATE 23505.
	type pgErr interface{ SQLState() string }
	if pe, ok := err.(pgErr); ok {
		return pe.SQLState() == "23505"
	}
	return false
}
