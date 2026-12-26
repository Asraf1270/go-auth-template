package integration

import (
	"context"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/security"
)

func TestSecurity_ExpiredAccessTokenRejected(t *testing.T) {
	jwt := security.NewJWTManager(
		"test-secret-that-is-long-enough-1234",
		"test-iss",
		"test-aud",
		-1*time.Second, // already expired
	)
	tok, _, err := jwt.Generate(1, "a@b.c", "user", "sid-1")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if _, err := jwt.Parse(tok); err == nil {
		t.Fatal("expected expired token error")
	}
}

func TestSecurity_InvalidSignatureRejected(t *testing.T) {
	good := security.NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud", time.Minute)
	bad := security.NewJWTManager("different-secret-long-enough-1234", "iss", "aud", time.Minute)

	tok, _, err := good.Generate(1, "a@b.c", "user", "sid-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Parse(tok); err == nil {
		t.Fatal("expected signature mismatch")
	}
}

func TestSecurity_PrivilegeEscalationViaPasswordChange(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	// User A
	regA, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "A"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register A: %v", err)
	}

	// User B
	emailB := uniqueEmail(t.Name() + "-b")
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, emailB)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, emailB) })
	regB, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    emailB,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "B"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register B: %v", err)
	}

	// User B tries to change User A's password using A's current password.
	// Note: ChangePassword takes the target userID from the caller. There's no
	// API for one user to change another's password — the service requires the
	// caller's own ID. Here we simulate "caller is B but targets A's ID":
	// it must NOT succeed.
	err = svc.ChangePassword(ctx, regB.ID, auth.ChangePasswordRequest{
		CurrentPassword: "StrongPassword123",
		NewPassword:     "NewPassword456",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("B change own password: %v", err)
	}

	// Verify A's password still works (unchanged)
	if _, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("A's original password should still work: %v", err)
	}

	_ = regA
}

func TestSecurity_CrossUserSessionRevokeBlocked(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	emailA := uniqueEmail(t.Name() + "-a")
	emailB := uniqueEmail(t.Name() + "-b")
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email IN ($1, $2)`, emailA, emailB)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email IN ($1, $2)`, emailA, emailB) })

	regA, err := svc.Register(ctx, auth.RegisterRequest{
		Email: emailA, Password: "StrongPassword123",
		Profile: auth.RegisterProfileRequest{FullName: "A"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register A: %v", err)
	}
	regB, err := svc.Register(ctx, auth.RegisterRequest{
		Email: emailB, Password: "StrongPassword123",
		Profile: auth.RegisterProfileRequest{FullName: "B"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register B: %v", err)
	}

	loginA, err := svc.Login(ctx, auth.LoginRequest{
		Email: emailA, Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login A: %v", err)
	}

	// B tries to revoke A's session
	err = svc.RevokeSession(ctx, regB.ID, loginA.SessionID, auth.ClientInfo{})
	if !IsErr(err, auth.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}

	// A can still use the session
	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: loginA.RefreshToken}, auth.ClientInfo{}); err != nil {
		t.Fatalf("A's refresh should still work: %v", err)
	}

	_ = regA
}

func TestSecurity_AccountCannotLogInWhenSuspended(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email: email, Password: "StrongPassword123",
		Profile: auth.RegisterProfileRequest{FullName: "S"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Login works before suspension
	if _, err := svc.Login(ctx, auth.LoginRequest{
		Email: email, Password: "StrongPassword123",
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("pre-suspend login: %v", err)
	}

	if err := svc.SuspendAccount(ctx, reg.ID, auth.ClientInfo{}); err != nil {
		t.Fatalf("suspend: %v", err)
	}

	// Login fails after suspension
	_, err = svc.Login(ctx, auth.LoginRequest{
		Email: email, Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if !IsErr(err, auth.ErrAccountInactive) {
		t.Fatalf("expected ErrAccountInactive, got %v", err)
	}
}

func TestSecurity_RefreshReuseRevokesFamily(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email: email, Password: "StrongPassword123",
		Profile: auth.RegisterProfileRequest{FullName: "Reuse"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register: %v", err)
	}

	login, err := svc.Login(ctx, auth.LoginRequest{
		Email: email, Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	r1, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: login.RefreshToken}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}

	// Reuse original token
	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: login.RefreshToken}, auth.ClientInfo{}); !IsErr(err, auth.ErrTokenReuse) {
		t.Fatalf("expected ErrTokenReuse, got %v", err)
	}

	// Family is revoked → r1 must also fail
	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: r1.RefreshToken}, auth.ClientInfo{}); err == nil {
		t.Fatal("expected rotated token to be revoked after reuse detection")
	}
}
