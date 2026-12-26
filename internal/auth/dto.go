package auth

// RegisterRequest is the payload for POST /api/v1/auth/register.
type RegisterRequest struct {
	Email    string                 `json:"email" validate:"required,email,max=254"`
	Password string                 `json:"password" validate:"required,min=8,max=128"`
	Profile  RegisterProfileRequest `json:"profile" validate:"required"`
}

type RegisterProfileRequest struct {
	FullName string  `json:"full_name" validate:"required,min=1,max=120"`
	Phone    *string `json:"phone,omitempty" validate:"omitempty,max=32"`
}

// RegisterResponse is returned on successful registration.
type RegisterResponse struct {
	ID      int64   `json:"id"`
	Email   string  `json:"email"`
	Role    string  `json:"role"`
	Profile Profile `json:"profile"`
}
