package auth

import "errors"

var (
	ErrEmailAlreadyExists = errors.New("auth: email already registered")
	ErrInvalidEmail       = errors.New("auth: invalid email")
	ErrWeakPassword       = errors.New("auth: password does not meet requirements")
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	ErrAccountInactive    = errors.New("auth: account is not active")
	ErrInvalidToken       = errors.New("auth: invalid token")
	ErrTokenReuse         = errors.New("auth: refresh token reuse detected")
	ErrTooManyAttempts    = errors.New("auth: too many failed attempts")
	ErrPasswordUnchanged  = errors.New("auth: new password must differ from current")
	ErrUserNotFound       = errors.New("auth: user not found")
	ErrSessionNotFound    = errors.New("auth: session not found")
	ErrTOTPRequired       = errors.New("auth: TOTP code required")
	ErrInvalidTOTPCode    = errors.New("auth: invalid TOTP code")
	ErrTOTPCodeReused     = errors.New("auth: TOTP code already used")
)
