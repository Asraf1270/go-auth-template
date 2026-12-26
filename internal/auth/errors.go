package auth

import "errors"

var (
	ErrEmailAlreadyExists = errors.New("auth: email already registered")
	ErrInvalidEmail       = errors.New("auth: invalid email")
	ErrWeakPassword       = errors.New("auth: password does not meet requirements")
)
