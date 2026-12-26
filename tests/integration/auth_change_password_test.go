package integration

import (
	"context"
	"testing"

	"github.com/Asraf1270/go-auth-template/internal/auth"
)

func TestChangePassword_WrongCurrentPassword(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "CP"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	err = svc.ChangePassword(ctx, reg.ID, auth.ChangePasswordRequest{
		CurrentPassword: "NotTheCurrentPassword",
		NewPassword:     "NewPassword456",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestChangePassword_WeakNewPassword(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "CP2"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	err = svc.ChangePassword(ctx, reg.ID, auth.ChangePasswordRequest{
		CurrentPassword: "StrongPassword123",
		NewPassword:     "short",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrWeakPassword) && !IsValidationError(err) {
		t.Fatalf("expected weak password / validation error, got %v", err)
	}
}

func TestChangePassword_SameAsCurrentRejected(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "CP3"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	err = svc.ChangePassword(ctx, reg.ID, auth.ChangePasswordRequest{
		CurrentPassword: "StrongPassword123",
		NewPassword:     "StrongPassword123",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrPasswordUnchanged) {
		t.Fatalf("expected ErrPasswordUnchanged, got %v", err)
	}
}
