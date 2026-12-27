package totp

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/pquerna/otp/totp"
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

	if !totp.Validate(req.Code, secret) {
		return ErrInvalidCode
	}

	if err := s.repo.Enable(ctx, userID); err != nil {
		return err
	}

	if step, ok := findMatchingStep(secret, req.Code, time.Now()); ok {
		_ = s.repo.UpdateLastStep(ctx, userID, step)
	}

	return nil
}

// Disable disables TOTP. The caller (handler) must have verified the password
// before calling this method. Only the TOTP/backup code is verified here.
func (s *Service) Disable(ctx context.Context, userID int64, req DisableRequest) error {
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

	if err := s.verifyCodeOrBackup(ctx, userID, u, req.Code); err != nil {
		return err
	}

	return s.repo.Disable(ctx, userID)
}

// RegenerateBackupCodes replaces all backup codes with fresh ones.
// The caller (handler) must have verified the password first.
func (s *Service) RegenerateBackupCodes(ctx context.Context, userID int64) ([]string, error) {
	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u == nil || !u.Enabled {
		return nil, ErrNotEnabled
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

// IsEnabled reports whether the user has TOTP enabled. Satisfies auth.TOTPChecker.
func (s *Service) IsEnabled(ctx context.Context, userID int64) (bool, error) {
	u, err := s.repo.Get(ctx, userID)
	if err != nil {
		return false, err
	}
	return u != nil && u.Enabled, nil
}

// VerifyLoginCode validates a TOTP code (or backup code) during login.
// Enforces replay protection. Satisfies auth.TOTPChecker.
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
	secret, err := DecryptSecret(u.SecretEncrypted, s.encryptionKey)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}

	if step, ok := findMatchingStep(secret, code, time.Now()); ok {
		if step <= u.LastAcceptedStep {
			return ErrCodeReused
		}
		if err := s.repo.UpdateLastStep(ctx, userID, step); err != nil {
			return err
		}
		return nil
	}

	// Fallback: backup code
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

// findMatchingStep returns the TOTP step for which `code` matches `secret` at
// time t, checking the RFC 6238 recommended skew of ±1 step.
func findMatchingStep(secret, code string, t time.Time) (int64, bool) {
	for _, offset := range []int64{0, -30, 30} {
		step := (t.Unix() + offset) / 30
		expected, err := totp.GenerateCode(secret, time.Unix(step*30, 0))
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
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

func currentStep() int64 {
	return time.Now().Unix() / 30
}

type ValidationError struct {
	Err error
}

func (e *ValidationError) Error() string { return e.Err.Error() }
func (e *ValidationError) Unwrap() error { return e.Err }
