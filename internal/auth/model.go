package auth

import "time"

// User is the authentication identity row.
type User struct {
	ID                int64     `json:"id"`
	Email             string    `json:"email"`
	PasswordHash      string    `json:"-"`
	IsActive          bool      `json:"-"`
	Status            string    `json:"status"`
	PasswordChangedAt time.Time `json:"-"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Profile is the customizable user profile row.
type Profile struct {
	UserID    int64          `json:"-"`
	FullName  string         `json:"full_name"`
	Phone     *string        `json:"phone,omitempty"`
	Extra     map[string]any `json:"extra,omitempty"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// Role represents a named role assignment.
type Role struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// UserWithProfile is the aggregate returned by /me.
type UserWithProfile struct {
	ID      int64   `json:"id"`
	Email   string  `json:"email"`
	Role    string  `json:"role"`
	Profile Profile `json:"profile"`
}

// IsAuthenticatable reports whether the user's status permits login.
func (u *User) IsAuthenticatable() bool {
	return u.Status == "active"
}
