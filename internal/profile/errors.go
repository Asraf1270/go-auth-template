package profile

import "errors"

var (
	ErrProfileNotFound = errors.New("profile: not found")
	ErrForbidden       = errors.New("profile: forbidden")
)
