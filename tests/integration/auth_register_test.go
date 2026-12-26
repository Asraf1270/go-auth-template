package integration

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/database"
	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/internal/session"
)

func newTestDB(t *testing.T) *database.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DSN")
	if dsn == "" {
		t.Skip("TEST_DSN not set; skipping integration test")
	}
	db, err := database.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func uniqueEmail(suffix string) string {
	return "test-" + strings.ToLower(suffix) + "@example.com"
}

func newTestService(t *testing.T, db *database.DB) *auth.Service {
	t.Helper()
	jwt := security.NewJWTManager(
		"test-secret-that-is-long-enough-1234",
		"test-iss",
		"test-aud",
		5*time.Minute,
	)
	authRepo := auth.NewRepository(db.DB)
	sessRepo := session.NewRepository(db.DB)
	attempts := security.NewLoginAttemptRepo(db.DB)
	throttler := security.NewThrottler(attempts, 5, 15*time.Minute, 24*time.Hour)
	audit := security.NewAuditLogger(db.DB)

	return auth.NewService(
		authRepo, sessRepo, jwt,
		throttler, attempts, audit,
		"user", 8, 5*time.Minute, 24*time.Hour,
	)
}

func TestRegister_Success(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)

	ctx := context.Background()
	email := uniqueEmail(t.Name())

	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	res, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Test User"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("Register error: %v", err)
	}
	if res.ID == 0 {
		t.Fatal("expected non-zero user id")
	}
	if res.Email != email {
		t.Fatalf("expected email %q, got %q", email, res.Email)
	}
	if res.Role != "user" {
		t.Fatalf("expected role 'user', got %q", res.Role)
	}

	var status string
	err = db.QueryRowContext(ctx, `SELECT status FROM users WHERE id = $1`, res.ID).Scan(&status)
	if err != nil {
		t.Fatalf("select status: %v", err)
	}
	if status != "active" {
		t.Fatalf("expected status active, got %q", status)
	}

	var roleName string
	err = db.QueryRowContext(ctx, `
		SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_id = $1
	`, res.ID).Scan(&roleName)
	if err != nil {
		t.Fatalf("select role: %v", err)
	}
	if roleName != "user" {
		t.Fatalf("expected role 'user' in DB, got %q", roleName)
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)

	ctx := context.Background()
	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	req := auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Dup User"},
	}
	if _, err := svc.Register(ctx, req, auth.ClientInfo{}); err != nil {
		t.Fatalf("first register failed: %v", err)
	}
	_, err := svc.Register(ctx, req, auth.ClientInfo{})
	if err == nil {
		t.Fatal("expected error on duplicate email")
	}
	if !IsErr(err, auth.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}
}

func IsErr(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		if u, ok := err.(unwrapper); ok {
			err = u.Unwrap()
		} else {
			break
		}
	}
	return false
}

func IsValidationError(err error) bool {
	var ve *auth.ValidationError
	return errors.As(err, &ve)
}
