package integration

import (
	"context"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/internal/session"
)

func newAuthService(t *testing.T, db interface{ DB() }) *auth.Service {
	t.Helper()
	return nil
}

func TestLogin_Success(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	jwt := security.NewJWTManager("test-secret-that-is-long-enough-1234", "test-iss", "test-aud", 5*time.Minute)
	authRepo := auth.NewRepository(db.DB)
	sessRepo := session.NewRepository(db.DB)
	svc := auth.NewService(authRepo, sessRepo, jwt, "user", 8, 5*time.Minute, 24*time.Hour)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	// Register
	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Login Test"},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Login
	res, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if res.AccessToken == "" || res.RefreshToken == "" {
		t.Fatal("expected tokens")
	}
	if res.TokenType != "Bearer" {
		t.Fatalf("token_type = %q", res.TokenType)
	}

	// Access token parses and has correct subject
	claims, err := jwt.Parse(res.AccessToken)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if claims.Email != email {
		t.Fatalf("claims email = %q, want %q", claims.Email, email)
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	jwt := security.NewJWTManager("test-secret-that-is-long-enough-1234", "test-iss", "test-aud", 5*time.Minute)
	authRepo := auth.NewRepository(db.DB)
	sessRepo := session.NewRepository(db.DB)
	svc := auth.NewService(authRepo, sessRepo, jwt, "user", 8, 5*time.Minute, 24*time.Hour)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Bad PW"},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	_, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "WrongPassword999",
	}, auth.ClientInfo{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsErr(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestRefresh_RotatesAndReuseDetects(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	jwt := security.NewJWTManager("test-secret-that-is-long-enough-1234", "test-iss", "test-aud", 5*time.Minute)
	authRepo := auth.NewRepository(db.DB)
	sessRepo := session.NewRepository(db.DB)
	svc := auth.NewService(authRepo, sessRepo, jwt, "user", 8, 5*time.Minute, 24*time.Hour)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Refresh"},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	loginRes, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// First refresh succeeds
	r1, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: loginRes.RefreshToken}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("refresh #1: %v", err)
	}
	if r1.RefreshToken == loginRes.RefreshToken {
		t.Fatal("refresh token should rotate")
	}

	// Reusing the original token → reuse detection
	_, err = svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: loginRes.RefreshToken}, auth.ClientInfo{})
	if err == nil {
		t.Fatal("expected reuse error")
	}
	if !IsErr(err, auth.ErrTokenReuse) {
		t.Fatalf("expected ErrTokenReuse, got %v", err)
	}

	// The rotated token is now also revoked (family revoked)
	_, err = svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: r1.RefreshToken}, auth.ClientInfo{})
	if err == nil {
		t.Fatal("expected error after family revocation")
	}
}
