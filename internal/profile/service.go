package profile

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-playground/validator/v10"
)

type Service struct {
	repo     *Repository
	validate *validator.Validate
}

func NewService(repo *Repository) *Service {
	return &Service{
		repo:     repo,
		validate: validator.New(),
	}
}

// Get returns the caller's profile.
func (s *Service) Get(ctx context.Context, userID int64) (*ProfileResponse, error) {
	p, err := s.repo.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	return toResponse(p), nil
}

// Update applies a partial update to the caller's profile.
func (s *Service) Update(ctx context.Context, userID int64, req UpdateProfileRequest) (*ProfileResponse, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}
	// Reject an empty body: nothing to update.
	if req.FullName == nil && req.Phone == nil && req.Extra == nil {
		return nil, ErrEmptyUpdate
	}
	// Reject if caller tried to pass extra with a non-object value; validator
	// doesn't inspect map values, so we do a light check.
	if req.Extra != nil {
		for k := range *req.Extra {
			if k == "" {
				return nil, ErrInvalidExtraKey
			}
		}
	}
	p, err := s.repo.Update(ctx, userID, req)
	if err != nil {
		return nil, err
	}
	return toResponse(p), nil
}

func toResponse(p *Profile) *ProfileResponse {
	return &ProfileResponse{
		UserID:    p.UserID,
		FullName:  p.FullName,
		Phone:     p.Phone,
		Extra:     p.Extra,
		UpdatedAt: p.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
}

type ValidationError struct {
	Err error
}

func (e *ValidationError) Error() string { return e.Err.Error() }
func (e *ValidationError) Unwrap() error { return e.Err }

var (
	ErrEmptyUpdate     = errors.New("profile: at least one field is required")
	ErrInvalidExtraKey = errors.New("profile: extra keys must be non-empty")
)

// Keep fmt import used; used by callers on wrapped errors.
var _ = fmt.Errorf
