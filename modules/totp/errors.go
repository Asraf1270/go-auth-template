package totp

import "errors"

var (
	ErrNotConfigured        = errors.New("totp: not configured")
	ErrAlreadyEnabled       = errors.New("totp: already enabled")
	ErrNotEnabled           = errors.New("totp: not enabled")
	ErrInvalidCode          = errors.New("totp: invalid code")
	ErrCodeReused           = errors.New("totp: code already used")
	ErrInvalidBackupCode    = errors.New("totp: invalid backup code")
	ErrBackupCodeUsed       = errors.New("totp: backup code already used")
	ErrInvalidPassword      = errors.New("totp: invalid password")
	ErrEnrollmentNotStarted = errors.New("totp: enrollment not started")
)
