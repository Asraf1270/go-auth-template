package profile

// ProfileResponse is returned by GET /api/v1/profile.
type ProfileResponse struct {
	UserID    int64          `json:"user_id"`
	FullName  string         `json:"full_name"`
	Phone     *string        `json:"phone,omitempty"`
	Extra     map[string]any `json:"extra"`
	UpdatedAt string         `json:"updated_at"`
}

// UpdateProfileRequest is the payload for PATCH /api/v1/profile.
// All fields are optional; only supplied fields are updated.
type UpdateProfileRequest struct {
	FullName *string         `json:"full_name,omitempty" validate:"omitempty,min=1,max=120"`
	Phone    *string         `json:"phone,omitempty" validate:"omitempty,max=32"`
	Extra    *map[string]any `json:"extra,omitempty"`
}
