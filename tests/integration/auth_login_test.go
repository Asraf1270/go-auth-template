package integration

import (
	"context"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/security"
)

func TestLogin_Success(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
		_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	})

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Login Test"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register: %v", err)
	}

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
}

func TestLogin_WrongPassword(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
		_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	})

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Bad PW"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register: %v", err)
	}

	_, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "WrongPassword999",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestRefresh_RotatesAndReuseDetects(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
		_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	})

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Refresh"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register: %v", err)
	}

	loginRes, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	r1, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: loginRes.RefreshToken}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("refresh #1: %v", err)
	}
	if r1.RefreshToken == loginRes.RefreshToken {
		t.Fatal("refresh token should rotate")
	}

	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: loginRes.RefreshToken}, auth.ClientInfo{}); !IsErr(err, auth.ErrTokenReuse) {
		t.Fatalf("expected ErrTokenReuse, got %v", err)
	}

	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: r1.RefreshToken}, auth.ClientInfo{}); err == nil {
		t.Fatal("expected error after family revocation")
	}
}

func TestLogin_ThrottleAfterFailures(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
		_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	})

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Throttle"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// 5 wrong passwords → 6th attempt should be throttled
	for i := 0; i < 5; i++ {
		_, err := svc.Login(ctx, auth.LoginRequest{
			Email:    email,
			Password: "WrongPassword999",
		}, auth.ClientInfo{})
		if err == nil {
			t.Fatalf("attempt %d: expected error", i+1)
		}
	}

	_, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	var tooMany *auth.TooManyAttemptsError
	if !asError(err, &tooMany) {
		t.Fatalf("expected TooManyAttemptsError, got %v", err)
	}
	if tooMany.RetryAfter <= 0 {
		t.Fatalf("expected positive RetryAfter, got %v", tooMany.RetryAfter)
	}
}

func TestChangePassword_RevokesSessions(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
		_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "PW Change"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	login1, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	_ = login1

	if err := svc.ChangePassword(ctx, reg.ID, auth.ChangePasswordRequest{
		CurrentPassword: "StrongPassword123",
		NewPassword:     "NewPassword456",
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("change password: %v", err)
	}

	// Old password fails
	_, err = svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected old password to fail, got %v", err)
	}

	// New password works
	if _, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "NewPassword456",
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("new password login: %v", err)
	}

	// Old refresh token is revoked
	if _, err := svc.Refresh(ctx, auth.RefreshRequest{
		RefreshToken: login1.RefreshToken,
	}, auth.ClientInfo{}); err == nil {
		t.Fatal("expected refresh to fail after password change")
	}
}

func TestSuspendedAccount_CannotLogin(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
		_, _ = db.ExecContext(ctx, `DELETE FROM login_attempts WHERE identifier = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Suspend"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	if err := svc.SuspendAccount(ctx, reg.ID, auth.ClientInfo{}); err != nil {
		t.Fatalf("suspend: %v", err)
	}

	_, err = svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrAccountInactive) {
		t.Fatalf("expected ErrAccountInactive, got %v", err)
	}
}

// asError is errors.As without importing errors in every test.
func asError[T error](err error, target *T) bool {
	for err != nil {
		if t, ok := err.(T); ok {
			*target = t
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// ensure imports used
var _ = time.Minute
var _ = security.GenerateRefreshToken
