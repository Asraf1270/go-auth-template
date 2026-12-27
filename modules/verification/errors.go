package verification

import "errors"

var (
	ErrNotConfigured       = errors.New("verification: not configured")
	ErrInvalidToken        = errors.New("verification: invalid or expired token")
	ErrTokenAlreadyUsed    = errors.New("verification: token already used")
	ErrInvalidOTP          = errors.New("verification: invalid OTP")
	ErrOTPExpired          = errors.New("verification: OTP expired")
	ErrOTPAttemptsExceeded = errors.New("verification: too many OTP attempts")
	ErrAlreadyVerified     = errors.New("verification: already verified")
	ErrMissingSubject      = errors.New("verification: missing subject (email/phone)")
	ErrUnsupportedChannel  = errors.New("verification: unsupported channel")
)
