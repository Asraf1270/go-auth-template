package integration

import (
	"context"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/modules/totp"
)

const testTOTPKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // base64 of 32 bytes

func TestTOTP_EnrollVerifyLogin(t *testing.T) {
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
		Profile:  auth.RegisterProfileRequest{FullName: "TOTP User"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	repo := totp.NewRepository(db.DB)
	totpSvc := totp.NewService(repo, "TestIssuer", testTOTPKey, 10)

	// Enroll
	enroll, err := totpSvc.Enroll(ctx, reg.ID, email)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if enroll.Secret == "" || enroll.QRCodeURL == "" {
		t.Fatal("missing secret or QR URL")
	}
	if len(enroll.BackupCodes) != 10 {
		t.Fatalf("expected 10 backup codes, got %d", len(enroll.BackupCodes))
	}

	// Generate a valid code from the secret (using the same library)
	code, err := totp.GenerateCode(enroll.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}

	// Verify enrollment
	if err := totpSvc.VerifyEnrollment(ctx, reg.ID, totp.VerifyEnrollmentRequest{Code: code}); err != nil {
		t.Fatalf("verify enrollment: %v", err)
	}

	// Status
	st, err := totpSvc.Status(ctx, reg.ID)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !st.Enabled {
		t.Fatal("expected enabled")
	}

	// Login with TOTP code
	code2, _ := totp.GenerateCode(enroll.Secret, time.Now())
	if err := totpSvc.VerifyLoginCode(ctx, reg.ID, code2); err != nil {
		t.Fatalf("verify login code: %v", err)
	}

	// Reuse the same code → ErrCodeReused
	if err := totpSvc.VerifyLoginCode(ctx, reg.ID, code2); !IsErr(err, totp.ErrCodeReused) {
		t.Fatalf("expected ErrCodeReused, got %v", err)
	}
}

func TestTOTP_BackupCodeConsumed(t *testing.T) {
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
		Profile:  auth.RegisterProfileRequest{FullName: "Backup User"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	repo := totp.NewRepository(db.DB)
	totpSvc := totp.NewService(repo, "TestIssuer", testTOTPKey, 3)

	enroll, err := totpSvc.Enroll(ctx, reg.ID, email)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	code, _ := totp.GenerateCode(enroll.Secret, time.Now())
	if err := totpSvc.VerifyEnrollment(ctx, reg.ID, totp.VerifyEnrollmentRequest{Code: code}); err != nil {
		t.Fatalf("verify: %v", err)
	}

	backup := enroll.BackupCodes[0]
	if err := totpSvc.VerifyLoginCode(ctx, reg.ID, backup); err != nil {
		t.Fatalf("backup login: %v", err)
	}

	// Reuse the same backup code → fails
	if err := totpSvc.VerifyLoginCode(ctx, reg.ID, backup); err == nil {
		t.Fatal("expected error for reused backup code")
	}
}
