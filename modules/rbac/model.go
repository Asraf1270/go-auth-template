package rbac

// Permission is a named capability.
type Permission struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// RolePermission is a mapping row (for listing).
type RolePermission struct {
	RoleName   string `json:"role"`
	Permission string `json:"permission"`
}

// CreatePermissionRequest is the payload for POST /rbac/permissions.
type CreatePermissionRequest struct {
	Name        string `json:"name" validate:"required,min=1,max=120"`
	Description string `json:"description,omitempty" validate:"max=500"`
}

// GrantPermissionRequest is the payload for POST /rbac/roles/{role}/permissions.
type GrantPermissionRequest struct {
	Permissions []string `json:"permissions" validate:"required,min=1,dive,min=1,max=120"`
}

// EffectivePermissionsResponse is returned by GET /rbac/me/permissions.
type EffectivePermissionsResponse struct {
	Permissions []string `json:"permissions"`
}
