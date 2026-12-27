package integration

import (
	"context"
	"testing"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/modules/rbac"
)

func TestRBAC_PermissionCRUD(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	repo := rbac.NewRepository(db.DB)
	svc := rbac.NewService(repo)

	// Clean
	_, _ = db.ExecContext(ctx, `DELETE FROM permissions WHERE name = 'test_perm_1'`)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM permissions WHERE name = 'test_perm_1'`)
	})

	p, err := svc.CreatePermission(ctx, rbac.CreatePermissionRequest{
		Name:        "test_perm_1",
		Description: "For tests",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if p.Name != "test_perm_1" {
		t.Fatalf("name = %q", p.Name)
	}

	// Duplicate
	_, err = svc.CreatePermission(ctx, rbac.CreatePermissionRequest{Name: "test_perm_1"})
	if !IsErr(err, rbac.ErrPermissionExists) {
		t.Fatalf("expected ErrPermissionExists, got %v", err)
	}

	// List includes it
	list, err := svc.ListPermissions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for _, x := range list {
		if x.Name == "test_perm_1" {
			found = true
		}
	}
	if !found {
		t.Fatal("created permission not in list")
	}
}

func TestRBAC_GrantAndCheck(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	rbacRepo := rbac.NewRepository(db.DB)
	rbacSvc := rbac.NewService(rbacRepo)

	// Create a user
	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "RBAC User"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Create a permission and a role, grant, assign, check.
	_, _ = db.ExecContext(ctx, `DELETE FROM permissions WHERE name = 'test_perm_rbac'`)
	_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE name = 'test_role_rbac'`)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM permissions WHERE name = 'test_perm_rbac'`)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE name = 'test_role_rbac'`)
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = $1`, reg.ID)
	})

	if _, err := rbacSvc.CreatePermission(ctx, rbac.CreatePermissionRequest{Name: "test_perm_rbac"}); err != nil {
		t.Fatalf("create perm: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO roles (name) VALUES ('test_role_rbac')`)
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := rbacSvc.GrantPermissionsToRole(ctx, "test_role_rbac", rbac.GrantPermissionRequest{
		Permissions: []string{"test_perm_rbac"},
	}); err != nil {
		t.Fatalf("grant: %v", err)
	}

	// Assign role to user
	_, err = db.ExecContext(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		SELECT $1, id FROM roles WHERE name = 'test_role_rbac'
		ON CONFLICT DO NOTHING
	`, reg.ID)
	if err != nil {
		t.Fatalf("assign: %v", err)
	}

	has, err := rbacSvc.UserHasPermission(ctx, reg.ID, "test_perm_rbac")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !has {
		t.Fatal("expected user to have permission")
	}

	// Revoke and re-check
	if err := rbacSvc.RevokePermissionFromRole(ctx, "test_role_rbac", "test_perm_rbac"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	has, err = rbacSvc.UserHasPermission(ctx, reg.ID, "test_perm_rbac")
	if err != nil {
		t.Fatalf("check 2: %v", err)
	}
	if has {
		t.Fatal("expected permission to be revoked")
	}
}
