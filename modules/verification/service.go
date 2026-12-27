package verification

import (
	"context"
)

// Service orchestrates the configured provider and exposes the status API.
type Service struct {
	repo     *Repository
	provider VerificationProvider
}

func NewService(repo *Repository, provider VerificationProvider) *Service {
	return &Service{repo: repo, provider: provider}
}

// Provider returns the active provider (nil if none configured).
func (s *Service) Provider() VerificationProvider { return s.provider }

// Send issues a credential for the given user.
func (s *Service) Send(ctx context.Context, userID int64) (*SendResult, error) {
	if s.provider == nil {
		return nil, ErrNotConfigured
	}
	return s.provider.Send(ctx, userID)
}

// Verify completes verification using the presented credential.
// For email the caller supplies Token; for OTP the caller supplies Code.
// userID may be 0 for email (token identifies the user); for OTP it must be
// set because the OTP row is per-user.
func (s *Service) Verify(ctx context.Context, input VerifyInput) error {
	if s.provider == nil {
		return ErrNotConfigured
	}
	return s.provider.Verify(ctx, input)
}

// Status returns verification state for the user across channels.
type Status struct {
	Email        bool   `json:"email"`
	Phone        bool   `json:"phone"`
	Identity     bool   `json:"identity"`
	Organization bool   `json:"organization"`
	Method       string `json:"method,omitempty"`
}

func (s *Service) Status(ctx context.Context, userID int64) (*Status, error) {
	m, err := s.repo.AllStatuses(ctx, userID)
	if err != nil {
		return nil, err
	}
	st := &Status{
		Email:        m[string(ChannelEmail)],
		Phone:        m[string(ChannelPhone)],
		Identity:     m[string(ChannelIdentity)],
		Organization: m[string(ChannelOrganization)],
	}
	if s.provider != nil {
		st.Method = s.provider.Method()
	}
	return st, nil
}

// IsVerified is a convenience used by other modules to gate features.
func (s *Service) IsVerified(ctx context.Context, userID int64, channel Channel) (bool, error) {
	return s.repo.IsVerified(ctx, userID, channel)
}
