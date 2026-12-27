package integration

import (
	"context"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/mailer"
	"github.com/Asraf1270/go-auth-template/internal/profile"
	"github.com/Asraf1270/go-auth-template/modules/verification"
	veremail "github.com/Asraf1270/go-auth-template/modules/verification/email"
	verotp "github.com/Asraf1270/go-auth-template/modules/verification/otp"
)

// captureMailer records sent messages so tests can extract tokens.
type captureMailer struct {
	last mailer.Message
}

func (c *captureMailer) Send(_ context.Context, msg mailer.Message) error {
	c.last = msg
	return nil
}

func TestVerification_EmailFlow(t *testing.T) {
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
		Profile:  auth.RegisterProfileRequest{FullName: "Verify"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Build the email provider with a capture mailer so we can read the token.
	verRepo := verification.NewRepository(db.DB)
	authRepo := auth.NewRepository(db.DB)
	cm := &captureMailer{}
	prov := veremail.NewProvider(verRepo, cm, authRepo, time.Hour, "http://localhost/verify/email")
	verSvc := verification.NewService(verRepo, prov)

	// Send
	if _, err := verSvc.Send(ctx, reg.ID); err != nil {
		t.Fatalf("send: %v", err)
	}

	// Extract token from link
	tok := extractToken(t, cm.last.Body)
	if tok == "" {
		t.Fatal("no token in email body")
	}

	// Verify
	if err := verSvc.Verify(ctx, verification.VerifyInput{Token: tok}); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Status
	st, err := verSvc.Status(ctx, reg.ID)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !st.Email {
		t.Fatal("email should be verified")
	}

	// Reuse rejected
	if err := verSvc.Verify(ctx, verification.VerifyInput{Token: tok}); !IsErr(err, verification.ErrTokenAlreadyUsed) {
		t.Fatalf("expected ErrTokenAlreadyUsed, got %v", err)
	}
}

func TestVerification_OTPFlow(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	profSvc := profile.NewService(profile.NewRepository(db.DB))

	email := uniqueEmail(t.Name())
	phone := "+8801700000000"
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "OTP User", Phone: &phone},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Make sure profile has phone (Registration already does this; verify).
	if _, err := profSvc.Get(ctx, reg.ID); err != nil {
		t.Fatalf("profile: %v", err)
	}

	// Capture SMS codes
	var lastCode string
	sms := &captureSMS{onSend: func(phone, code string) { lastCode = code }}

	verRepo := verification.NewRepository(db.DB)
	profRepo := profile.NewRepository(db.DB)
	prov := verotp.NewProvider(verRepo, sms, profRepo, 5*time.Minute, 5, 6)
	verSvc := verification.NewService(verRepo, prov)

	if _, err := verSvc.Send(ctx, reg.ID); err != nil {
		t.Fatalf("send: %v", err)
	}
	if lastCode == "" {
		t.Fatal("no code captured")
	}

	if err := verSvc.Verify(ctx, verification.VerifyInput{UserID: reg.ID, Code: lastCode}); err != nil {
		t.Fatalf("verify: %v", err)
	}

	st, err := verSvc.Status(ctx, reg.ID)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !st.Phone {
		t.Fatal("phone should be verified")
	}

	// Reuse rejected
	if err := verSvc.Verify(ctx, verification.VerifyInput{UserID: reg.ID, Code: lastCode}); err == nil {
		t.Fatal("expected error for reused code")
	}
}

type captureSMS struct {
	onSend func(phone, code string)
}

func (c *captureSMS) SendOTP(_ context.Context, phone, code string) error {
	c.onSend(phone, code)
	return nil
}

func extractToken(t *testing.T, body string) string {
	t.Helper()
	// Look for "token=" in body
	const marker = "token="
	i := indexOf(body, marker)
	if i < 0 {
		return ""
	}
	rest := body[i+len(marker):]
	// Stop at whitespace
	for j := 0; j < len(rest); j++ {
		if rest[j] == ' ' || rest[j] == '\n' || rest[j] == '\r' || rest[j] == '&' {
			return rest[:j]
		}
	}
	return rest
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
