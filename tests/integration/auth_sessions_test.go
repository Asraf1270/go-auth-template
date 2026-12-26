package integration

import (
	"context"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
)

func TestListSessions_MarksCurrent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Session List"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Two logins → two sessions
	l1, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login1: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	l2, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login2: %v", err)
	}

	list, err := svc.ListSessions(ctx, reg.ID, l2.SessionID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list.Sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(list.Sessions))
	}

	currentCount := 0
	for _, s := range list.Sessions {
		if s.Current {
			currentCount++
			if s.ID != l2.SessionID {
				t.Fatalf("current session should be %s, got %s", l2.SessionID, s.ID)
			}
		}
	}
	if currentCount != 1 {
		t.Fatalf("expected exactly 1 current session, got %d", currentCount)
	}

	_ = l1
}

func TestRevokeSession_OwnershipEnforced(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email1 := uniqueEmail(t.Name() + "-a")
	email2 := uniqueEmail(t.Name() + "-b")
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email IN ($1, $2)`, email1, email2)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email IN ($1, $2)`, email1, email2)
	})

	reg1, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email1,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "A"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register a: %v", err)
	}
	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email2,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "B"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register b: %v", err)
	}

	l1, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email1,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login a: %v", err)
	}

	// Wrong user tries to revoke user A's session
	err = svc.RevokeSession(ctx, reg1.ID+9999, l1.SessionID, auth.ClientInfo{})
	if !IsErr(err, auth.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound for wrong owner, got %v", err)
	}

	// Owner can revoke
	if err := svc.RevokeSession(ctx, reg1.ID, l1.SessionID, auth.ClientInfo{}); err != nil {
		t.Fatalf("owner revoke: %v", err)
	}
}

func TestLogoutAll_RevokesEverything(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "LogoutAll"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	l1, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login1: %v", err)
	}
	l2, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login2: %v", err)
	}

	if err := svc.LogoutAll(ctx, reg.ID, auth.ClientInfo{}); err != nil {
		t.Fatalf("logout all: %v", err)
	}

	// Both refresh tokens should now fail
	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: l1.RefreshToken}, auth.ClientInfo{}); err == nil {
		t.Fatal("expected l1 refresh to fail after logout-all")
	}
	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: l2.RefreshToken}, auth.ClientInfo{}); err == nil {
		t.Fatal("expected l2 refresh to fail after logout-all")
	}

	// Listing sessions should show none
	list, err := svc.ListSessions(ctx, reg.ID, "")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list.Sessions) != 0 {
		t.Fatalf("expected 0 active sessions after logout-all, got %d", len(list.Sessions))
	}
}

func TestRefresh_ExpiredTokenRejected(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	if _, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Exp"},
	}, auth.ClientInfo{}); err != nil {
		t.Fatalf("register: %v", err)
	}

	login, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// Force-expire the session row.
	_, err = db.ExecContext(ctx, `
		UPDATE auth_sessions SET expires_at = NOW() - INTERVAL '1 hour'
		WHERE id = $1
	`, login.SessionID)
	if err != nil {
		t.Fatalf("expire session: %v", err)
	}

	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: login.RefreshToken}, auth.ClientInfo{}); !IsErr(err, auth.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for expired session, got %v", err)
	}
}

func TestRefresh_InactiveUserRejected(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "RefInactive"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	login, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	if err := svc.SuspendAccount(ctx, reg.ID, auth.ClientInfo{}); err != nil {
		t.Fatalf("suspend: %v", err)
	}

	if _, err := svc.Refresh(ctx, auth.RefreshRequest{RefreshToken: login.RefreshToken}, auth.ClientInfo{}); !IsErr(err, auth.ErrAccountInactive) {
		t.Fatalf("expected ErrAccountInactive, got %v", err)
	}
}

func TestRevokeSession_AlreadyRevokedIsIdempotent(t *testing.T) {
	db := newTestDB(t)
	svc := newTestService(t, db)
	ctx := context.Background()

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Idem"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	login, err := svc.Login(ctx, auth.LoginRequest{
		Email:    email,
		Password: "StrongPassword123",
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	if err := svc.RevokeSession(ctx, reg.ID, login.SessionID, auth.ClientInfo{}); err != nil {
		t.Fatalf("revoke 1: %v", err)
	}
	if err := svc.RevokeSession(ctx, reg.ID, login.SessionID, auth.ClientInfo{}); err != nil {
		t.Fatalf("revoke 2 (idempotent): %v", err)
	}
}
