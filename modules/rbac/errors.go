package rbac

import "errors"

var (
	ErrNotConfigured      = errors.New("rbac: not configured")
	ErrPermissionNotFound = errors.New("rbac: permission not found")
	ErrRoleNotFound       = errors.New("rbac: role not found")
	ErrPermissionExists   = errors.New("rbac: permission already exists")
	ErrAlreadyGranted     = errors.New("rbac: permission already granted to role")
	ErrForbidden          = errors.New("rbac: forbidden")
)
