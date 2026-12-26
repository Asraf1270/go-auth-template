package session

import "time"

// Session represents a row in auth_sessions.
type Session struct {
	ID               string     `json:"id"`
	UserID           int64      `json:"-"`
	RefreshTokenHash string     `json:"-"`
	TokenFamilyID    string     `json:"-"`
	DeviceName       *string    `json:"device_name,omitempty"`
	IPAddress        *string    `json:"ip_address,omitempty"`
	UserAgent        *string    `json:"user_agent,omitempty"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	LastUsedAt       time.Time  `json:"last_used_at"`
}
