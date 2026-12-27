package auth

import "time"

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

// LoginRequest is the payload for POST /api/v1/auth/login.
type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
	TOTPCode string `json:"totp_code,omitempty"`
}

// TokenResponse is returned on login and refresh.
type TokenResponse struct {
	TokenType       string    `json:"token_type"`
	AccessToken     string    `json:"access_token"`
	AccessTokenExp  time.Time `json:"access_token_expires_at"`
	RefreshToken    string    `json:"refresh_token"`
	RefreshTokenExp time.Time `json:"refresh_token_expires_at"`
	SessionID       string    `json:"session_id"`
}

// RefreshRequest is the payload for POST /api/v1/auth/refresh.
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

// LogoutRequest is the payload for POST /api/v1/auth/logout.
type LogoutRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

// ChangePasswordRequest is the payload for POST /api/v1/auth/change-password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,min=8,max=128"`
}

// SessionResponse is a single session returned by GET /auth/sessions.
type SessionResponse struct {
	ID         string    `json:"id"`
	DeviceName *string   `json:"device_name,omitempty"`
	IPAddress  *string   `json:"ip_address,omitempty"`
	UserAgent  *string   `json:"user_agent,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	Current    bool      `json:"current"`
}

// SessionsListResponse is the payload returned by GET /auth/sessions.
type SessionsListResponse struct {
	Sessions []SessionResponse `json:"sessions"`
}
