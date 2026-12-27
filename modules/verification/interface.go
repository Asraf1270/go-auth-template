package verification

import "context"

// Channel is the verification channel (email, phone, identity, organization).
type Channel string

const (
	ChannelEmail        Channel = "email"
	ChannelPhone        Channel = "phone"
	ChannelIdentity     Channel = "identity"
	ChannelOrganization Channel = "organization"
)

// VerifyInput is what a caller submits to complete verification.
// For email: token (from link).
// For phone OTP: code (from SMS).
type VerifyInput struct {
	UserID int64  `json:"-"`
	Token  string `json:"token,omitempty"`
	Code   string `json:"code,omitempty"`
}

// SendResult is returned from Send to give the caller metadata (e.g., expiry).
type SendResult struct {
	SentTo    string `json:"sent_to,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Method    string `json:"method"`
}

// VerificationProvider is the contract each channel implements.
//
// Implementations:
//   - email.Provider: sends a link with a one-time token
//   - otp.Provider:   sends an SMS with a numeric code
//
// The core authentication module never imports this package; the verification
// service composes the provider and the HTTP handler layer, and both are
// wired only when VERIFICATION_ENABLED=true.
type VerificationProvider interface {
	// Channel returns the channel this provider handles.
	Channel() Channel

	// Method returns a stable method name ("email_token", "sms_otp", ...).
	Method() string

	// Send issues a one-time credential for the given user and stores its hash.
	// Returns metadata about the send (destination, expiry).
	Send(ctx context.Context, userID int64) (*SendResult, error)

	// Verify checks the presented credential, marks the user verified, and
	// returns nil on success. On failure returns one of the sentinel errors.
	Verify(ctx context.Context, input VerifyInput) error
}
