package integration

import (
	"context"
	"testing"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/authorization"
)

func TestRolesForUser_IncludesDefault(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	authz := authorization.NewRepository(db.DB)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	// Register creates the default user role via auth service
	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Authz"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	roles, err := authz.RolesForUser(ctx, reg.ID)
	if err != nil {
		t.Fatalf("roles: %v", err)
	}
	if len(roles) != 1 || roles[0] != "user" {
		t.Fatalf("expected [user], got %v", roles)
	}
}

func TestAssignRole_Idempotent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	authz := authorization.NewRepository(db.DB)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Assign"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Assign the same role twice — should not error.
	if _, err := authz.AssignRole(ctx, reg.ID, "user"); err != nil {
		t.Fatalf("assign first: %v", err)
	}
	if _, err := authz.AssignRole(ctx, reg.ID, "user"); err != nil {
		t.Fatalf("assign second: %v", err)
	}

	roles, err := authz.RolesForUser(ctx, reg.ID)
	if err != nil {
		t.Fatalf("roles: %v", err)
	}
	if len(roles) != 1 {
		t.Fatalf("expected 1 role, got %d (%v)", len(roles), roles)
	}
}
