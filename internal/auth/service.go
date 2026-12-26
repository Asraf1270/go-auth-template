package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/go-playground/validator/v10"

	"github.com/Asraf1270/go-auth-template/internal/security"
)

// (Your IDE import path must match go.mod's module line.)

// Service implements registration and (later) login.
type Service struct {
	repo        *Repository
	defaultRole string
	passwordMin int
	validate    *validator.Validate
}

func NewService(repo *Repository, defaultRole string, passwordMin int) *Service {
	return &Service{
		repo:        repo,
		defaultRole: defaultRole,
		passwordMin: passwordMin,
		validate:    validator.New(),
	}
}

// RegisterInput is the validated, normalized input to Service.Register.
type RegisterInput struct {
	Email    string
	Password string
	Profile  RegisterProfileRequest
}

// Register creates a user, profile, and default role assignment atomically.
func (s *Service) Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error) {
	// 1. Validate request shape
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}

	// 2. Normalize email
	email := normalizeEmail(req.Email)
	if !looksLikeEmail(email) {
		return nil, ErrInvalidEmail
	}

	// 3. Password requirements (beyond struct tag min)
	if len(req.Password) < s.passwordMin {
		return nil, ErrWeakPassword
	}
	if len(req.Password) > 128 {
		return nil, ErrWeakPassword
	}

	// 4. Check duplicate email (fast-path; DB constraint is authoritative)
	exists, err := s.repo.EmailExists(ctx, email)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrEmailAlreadyExists
	}

	// 5. Hash password
	hash, err := security.HashPassword(req.Password, security.DefaultArgon2Params)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	// 6. Resolve default role id
	roleID, err := s.repo.GetRoleIDByName(ctx, s.defaultRole)
	if err != nil {
		return nil, fmt.Errorf("resolve default role: %w", err)
	}

	// 7. Atomic create (user + profile + user_roles)
	userID, err := s.repo.CreateUserWithProfile(ctx, email, hash, req.Profile, roleID)
	if err != nil {
		return nil, err
	}

	// 8. Build response
	return &RegisterResponse{
		ID:    userID,
		Email: email,
		Role:  s.defaultRole,
		Profile: Profile{
			UserID:   userID,
			FullName: req.Profile.FullName,
			Phone:    req.Profile.Phone,
			Extra:    map[string]any{},
		},
	}, nil
}

// GetMe returns the authenticated user's profile aggregate.
func (s *Service) GetMe(ctx context.Context, userID int64) (*UserWithProfile, error) {
	user, err := s.repo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, nil
	}

	profile, err := s.repo.GetProfileByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		profile = &Profile{}
	}

	role, err := s.repo.GetPrimaryRoleForUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	return &UserWithProfile{
		ID:      user.ID,
		Email:   user.Email,
		Role:    role,
		Profile: *profile,
	}, nil
}

// ValidationError wraps validator errors for uniform handling in the handler.
type ValidationError struct {
	Err error
}

func (e *ValidationError) Error() string { return e.Err.Error() }
func (e *ValidationError) Unwrap() error { return e.Err }

func normalizeEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

var emailRegex = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func looksLikeEmail(s string) bool {
	return emailRegex.MatchString(s)
}

// IsNotFound is a small helper for callers.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrEmailAlreadyExists)
}
