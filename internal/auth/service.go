package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"

	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/internal/session"
)

type Service struct {
	repo        *Repository
	sessions    *session.Repository
	jwt         *security.JWTManager
	defaultRole string
	passwordMin int
	accessTTL   time.Duration
	refreshTTL  time.Duration
	validate    *validator.Validate
}

func NewService(
	repo *Repository,
	sessions *session.Repository,
	jwt *security.JWTManager,
	defaultRole string,
	passwordMin int,
	accessTTL, refreshTTL time.Duration,
) *Service {
	return &Service{
		repo:        repo,
		sessions:    sessions,
		jwt:         jwt,
		defaultRole: defaultRole,
		passwordMin: passwordMin,
		accessTTL:   accessTTL,
		refreshTTL:  refreshTTL,
		validate:    validator.New(),
	}
}

// --- Register (unchanged behavior) ---

type RegisterInput struct {
	Email    string
	Password string
	Profile  RegisterProfileRequest
}

func (s *Service) Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}

	email := normalizeEmail(req.Email)
	if !looksLikeEmail(email) {
		return nil, ErrInvalidEmail
	}

	if len(req.Password) < s.passwordMin || len(req.Password) > 128 {
		return nil, ErrWeakPassword
	}

	exists, err := s.repo.EmailExists(ctx, email)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrEmailAlreadyExists
	}

	hash, err := security.HashPassword(req.Password, security.DefaultArgon2Params)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	roleID, err := s.repo.GetRoleIDByName(ctx, s.defaultRole)
	if err != nil {
		return nil, fmt.Errorf("resolve default role: %w", err)
	}

	userID, err := s.repo.CreateUserWithProfile(ctx, email, hash, req.Profile, roleID)
	if err != nil {
		return nil, err
	}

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

// --- Login ---

// ClientInfo carries request metadata captured from the HTTP layer.
type ClientInfo struct {
	DeviceName *string
	IPAddress  *string
	UserAgent  *string
}

func (s *Service) Login(ctx context.Context, req LoginRequest, info ClientInfo) (*TokenResponse, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}

	email := normalizeEmail(req.Email)

	// 1. Look up user
	user, err := s.repo.GetByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if user == nil {
		// Do not reveal whether the email exists.
		return nil, ErrInvalidCredentials
	}

	// 2. Account status
	if !user.IsActive {
		return nil, ErrAccountInactive
	}

	// 3. Verify password
	ok, err := security.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	if !ok {
		return nil, ErrInvalidCredentials
	}

	// 4. Resolve primary role
	role, err := s.repo.GetPrimaryRoleForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if role == "" {
		role = s.defaultRole
	}

	// 5. Access token
	accessToken, accessExp, err := s.jwt.Generate(user.ID, user.Email, role)
	if err != nil {
		return nil, err
	}

	// 6. Refresh token + session (new family)
	rawRefresh, refreshHash, err := security.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}
	familyID := uuid.NewString()
	refreshExp := time.Now().UTC().Add(s.refreshTTL)

	sessionID, err := s.sessions.Create(
		ctx, user.ID, refreshHash, familyID,
		info.DeviceName, info.IPAddress, info.UserAgent,
		refreshExp,
	)
	if err != nil {
		return nil, err
	}

	return &TokenResponse{
		TokenType:       "Bearer",
		AccessToken:     accessToken,
		AccessTokenExp:  accessExp,
		RefreshToken:    rawRefresh,
		RefreshTokenExp: refreshExp,
		SessionID:       sessionID,
	}, nil
}

// --- Refresh ---

func (s *Service) Refresh(ctx context.Context, req RefreshRequest, info ClientInfo) (*TokenResponse, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}

	hash := security.HashRefreshToken(req.RefreshToken)
	sess, err := s.sessions.GetByRefreshTokenHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, ErrInvalidToken
	}

	// Reuse detection: a revoked token presented again → revoke the whole family.
	if sess.RevokedAt != nil {
		_ = s.sessions.RevokeByFamily(ctx, sess.TokenFamilyID)
		return nil, ErrTokenReuse
	}
	if time.Now().After(sess.ExpiresAt) {
		return nil, ErrInvalidToken
	}

	user, err := s.repo.GetByID(ctx, sess.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrInvalidToken
	}
	if !user.IsActive {
		return nil, ErrAccountInactive
	}

	role, err := s.repo.GetPrimaryRoleForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}

	accessToken, accessExp, err := s.jwt.Generate(user.ID, user.Email, role)
	if err != nil {
		return nil, err
	}

	// Rotate: revoke old, insert new in the same family.
	rawRefresh, refreshHash, err := security.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}
	refreshExp := time.Now().UTC().Add(s.refreshTTL)

	newID, err := s.sessions.Rotate(
		ctx, sess.ID, sess.UserID,
		refreshHash, sess.TokenFamilyID,
		info.DeviceName, info.IPAddress, info.UserAgent,
		refreshExp,
	)
	if err != nil {
		return nil, err
	}
	_ = s.sessions.TouchLastUsed(ctx, newID)

	return &TokenResponse{
		TokenType:       "Bearer",
		AccessToken:     accessToken,
		AccessTokenExp:  accessExp,
		RefreshToken:    rawRefresh,
		RefreshTokenExp: refreshExp,
		SessionID:       newID,
	}, nil
}

// --- Logout ---

func (s *Service) Logout(ctx context.Context, req LogoutRequest) error {
	if err := s.validate.Struct(req); err != nil {
		return &ValidationError{Err: err}
	}
	hash := security.HashRefreshToken(req.RefreshToken)
	sess, err := s.sessions.GetByRefreshTokenHash(ctx, hash)
	if err != nil {
		return err
	}
	if sess == nil {
		// Idempotent: nothing to revoke.
		return nil
	}
	return s.sessions.Revoke(ctx, sess.ID)
}

// --- Me ---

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

// --- helpers ---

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

func IsNotFound(err error) bool {
	return errors.Is(err, ErrEmailAlreadyExists)
}
