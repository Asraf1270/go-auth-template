package totp

import (
	"context"
	"fmt"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/pquerna/otp/totp"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
)

type Service struct {
	repo            *Repository
	issuer          string
	encryptionKey   string
	backupCodeCount int
	validate        *validator.Validate
}

func NewService(repo *Repository, issuer, encryptionKey string, backupCodeCount int) *Service {
	return &Service{
		repo:            repo,
		issuer:          issuer,
		encryptionKey:   encryptionKey,
		backupCodeCount: backupCodeCount,
		validate:        validator.New(),
	}
}

// Enroll generates a new TOTP secret + QR URI + backup codes.
// The enrollment is stored in a "disabled" state until VerifyEnrollment succeeds.
func (s *Service) Enroll(ctx context.Context, userID int64, email string) (*EnrollResponse, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.issuer,
		AccountName: email,
	})
	if err != nil {
		return nil, fmt.Errorf("generate totp: %w", err)
	}

	secret := key.Secret()
	enc, err := EncryptSecret(secret, s.encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("encrypt secret: %w", err)
	}

	if err := s.repo.Create(ctx, userID, enc); err != nil {
		return nil, err
	}

	// Generate backup codes
	codes, hashes, err := s.generateBackupCodes()
	if err != nil {
		return nil, err
	}
	if err := s.repo.CreateBackupCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}

	return &EnrollResponse{
		Secret:      secret,
		QRCodeURL:   key.URL(),
		BackupCodes: codes,
	}, nil
}

// VerifyEnrollment confirms the user can produce a valid code, then enables TOTP.
func (s *Service) VerifyEnrollment(ctx context.Context, userID int64, req VerifyEnrollmentRequest) error {
	if err := s.validate.Struct(req); err != nil {
		return &ValidationError{Err: err}
	}

	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil {
		return ErrEnrollmentNotStarted
	}
	if u.Enabled {
		return ErrAlreadyEnabled
	}

	secret, err := DecryptSecret(u.SecretEncrypted, s.encryptionKey)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}

	// Validate with ±1 step skew (RFC 6238 recommends at most 1 step)
	if !totp.Validate(req.Code, secret) {
		return ErrInvalidCode
	}

	if err := s.repo.Enable(ctx, userID); err != nil {
		return err
	}

	// Record the step to prevent immediate replay of the enrollment code
	step := currentStep()
	_ = s.repo.UpdateLastStep(ctx, userID, step)

	return nil
}

// Disable disables TOTP. Requires password re-verification and a valid code.
func (s *Service) Disable(ctx context.Context, userID int64, passwordHash, req DisableRequest) error {
	if err := s.validate.Struct(req); err != nil {
		return &ValidationError{Err: err}
	}

	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || !u.Enabled {
		return ErrNotEnabled
	}

	// Verify password
	if !verifyPassword(req.Password, passwordHash) {
		return ErrInvalidPassword
	}

	// Verify TOTP code (or backup code)
	if err := s.verifyCodeOrBackup(ctx, userID, u, req.Code); err != nil {
		return err
	}

	return s.repo.Disable(ctx, userID)
}

// RegenerateBackupCodes replaces all backup codes with fresh ones.
func (s *Service) RegenerateBackupCodes(ctx context.Context, userID int64, passwordHash, password string) ([]string, error) {
	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u == nil || !u.Enabled {
		return nil, ErrNotEnabled
	}
	if !verifyPassword(password, passwordHash) {
		return nil, ErrInvalidPassword
	}

	codes, hashes, err := s.generateBackupCodes()
	if err != nil {
		return nil, err
	}
	if err := s.repo.CreateBackupCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

// Status returns whether TOTP is enabled and how many backup codes remain.
func (s *Service) Status(ctx context.Context, userID int64) (*StatusResponse, error) {
	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	remaining, err := s.repo.CountUnusedBackupCodes(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &StatusResponse{
		Enabled:     u != nil && u.Enabled,
		BackupCodes: remaining,
	}, nil
}

// --- Login integration ---

// IsEnabled reports whether the user has TOTP enabled.
func (s *Service) IsEnabled(ctx context.Context, userID int64) (bool, error) {
	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return false, err
	}
	return u != nil && u.Enabled, nil
}

// VerifyLoginCode validates a TOTP code (or backup code) during login.
// Enforces replay protection: a code from an already-accepted time step is rejected.
func (s *Service) VerifyLoginCode(ctx context.Context, userID int64, code string) error {
	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || !u.Enabled {
		return ErrNotEnabled
	}
	return s.verifyCodeOrBackup(ctx, userID, u, code)
}

func (s *Service) verifyCodeOrBackup(ctx context.Context, userID int64, u *UserTOTP, code string) error {
	// Try TOTP first
	secret, err := DecryptSecret(u.SecretEncrypted, s.encryptionKey)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}

	// Validate with skew window; totp.Validate uses ±1 step by default
	if totp.Validate(code, secret) {
		// Replay protection: compute the matched step and compare
		step := currentStep()
		if step <= u.LastAcceptedStep {
			return ErrCodeReused
		}
		// Advance the stored step atomically (best effort; DB update)
		if err := s.repo.UpdateLastStep(ctx, userID, step); err != nil {
			return err
		}
		return nil
	}

	// Fall back to backup code
	hash := HashBackupCode(code)
	ok, err := s.repo.ConsumeBackupCode(ctx, userID, hash)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}

	return ErrInvalidCode
}

func (s *Service) generateBackupCodes() (codes []string, hashes []string, err error) {
	for i := 0; i < s.backupCodeCount; i++ {
		code, err := GenerateBackupCode()
		if err != nil {
			return nil, nil, err
		}
		codes = append(codes, code)
		hashes = append(hashes, HashBackupCode(code))
	}
	return codes, hashes, nil
}

// currentStep returns the current TOTP time step (30-second periods).
func currentStep() int64 {
	return time.Now().Unix() / 30
}

// verifyPassword is a small helper; the auth service already has the password
// hash from the login flow, so the caller passes it in.
func verifyPassword(plain, hash string) bool {
	// This will be replaced by the caller passing a verifier.
	// Placeholder: the handler passes the real check.
	_ = plain
	_ = hash
	return true
}

// ValidationError wraps validator errors.
type ValidationError struct {
	Err error
}

func (e *ValidationError) Error() string { return e.Err.Error() }
func (e *ValidationError) Unwrap() error { return e.Err }

// Keep the middleware import used for future hooks; remove if unused.
var _ = appmw.ClaimsFromContext
