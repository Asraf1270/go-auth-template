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
	"github.com/Asraf1270/go-auth-template/modules/totp"
)

type Service struct {
	repo        *Repository
	sessions    *session.Repository
	jwt         *security.JWTManager
	throttler   *security.Throttler
	attempts    *security.LoginAttemptRepo
	audit       *security.AuditLogger
	defaultRole string
	passwordMin int
	accessTTL   time.Duration
	refreshTTL  time.Duration
	validate    *validator.Validate
	totp        TOTPChecker
}

func NewService(
	repo *Repository,
	sessions *session.Repository,
	jwt *security.JWTManager,
	throttler *security.Throttler,
	attempts *security.LoginAttemptRepo,
	audit *security.AuditLogger,
	defaultRole string,
	passwordMin int,
	accessTTL, refreshTTL time.Duration,
) *Service {
	return &Service{
		repo:        repo,
		sessions:    sessions,
		jwt:         jwt,
		throttler:   throttler,
		attempts:    attempts,
		audit:       audit,
		defaultRole: defaultRole,
		passwordMin: passwordMin,
		accessTTL:   accessTTL,
		refreshTTL:  refreshTTL,
		validate:    validator.New(),
	}
}

// --- Register ---

type RegisterInput struct {
	Email    string
	Password string
	Profile  RegisterProfileRequest
}

func (s *Service) Register(ctx context.Context, req RegisterRequest, info ClientInfo) (*RegisterResponse, error) {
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

	_ = s.audit.Log(ctx, userID, security.EventRegister, info.IPAddress, info.UserAgent, map[string]any{
		"email": email,
	})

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

type ClientInfo struct {
	DeviceName *string
	IPAddress  *string
	UserAgent  *string
}

// TOTPChecker is implemented by modules/totp.Service when TOTP is enabled.
type TOTPChecker interface {
	IsEnabled(ctx context.Context, userID int64) (bool, error)
	VerifyLoginCode(ctx context.Context, userID int64, code string) error
}

func (s *Service) Login(ctx context.Context, req LoginRequest, info ClientInfo) (*TokenResponse, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}

	email := normalizeEmail(req.Email)

	// 1. Throttle check (by identifier)
	blocked, wait, err := s.throttler.IsBlocked(ctx, email)
	if err != nil {
		return nil, err
	}
	if blocked {
		_ = s.attempts.Record(ctx, email, info.IPAddress, false)
		_ = s.audit.Log(ctx, 0, security.EventLoginThrottled, info.IPAddress, info.UserAgent, map[string]any{
			"email":     email,
			"wait_secs": int(wait.Seconds()),
		})
		return nil, &TooManyAttemptsError{RetryAfter: wait}
	}

	// 2. Look up user
	user, err := s.repo.GetByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if user == nil {
		_ = s.attempts.Record(ctx, email, info.IPAddress, false)
		_ = s.audit.Log(ctx, 0, security.EventLoginFailed, info.IPAddress, info.UserAgent, map[string]any{
			"email":  email,
			"reason": "unknown_email",
		})
		return nil, ErrInvalidCredentials
	}

	// 3. Status
	if !user.IsAuthenticatable() {
		_ = s.attempts.Record(ctx, email, info.IPAddress, false)
		_ = s.audit.Log(ctx, user.ID, security.EventLoginFailed, info.IPAddress, info.UserAgent, map[string]any{
			"reason": "inactive",
			"status": user.Status,
		})
		return nil, ErrAccountInactive
	}

	// 4. Password verify
	ok, err := security.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil {
		_ = s.attempts.Record(ctx, email, info.IPAddress, false)
		return nil, ErrInvalidCredentials
	}
	if !ok {
		_ = s.attempts.Record(ctx, email, info.IPAddress, false)
		_ = s.audit.Log(ctx, user.ID, security.EventLoginFailed, info.IPAddress, info.UserAgent, map[string]any{
			"reason": "wrong_password",
		})
		return nil, ErrInvalidCredentials
	}

	// 5. TOTP check (if enabled for this user)
	if s.totp != nil {
		enabled, err := s.totp.IsEnabled(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if enabled {
			if req.TOTPCode == "" {
				return nil, ErrTOTPRequired
			}
			if err := s.totp.VerifyLoginCode(ctx, user.ID, req.TOTPCode); err != nil {
				if errors.Is(err, totp.ErrCodeReused) {
					return nil, ErrTOTPCodeReused
				}
				return nil, ErrInvalidTOTPCode
			}
		}
	}

	// 5. On success: record success (resets counter logically), clear failures
	_ = s.attempts.Record(ctx, email, info.IPAddress, true)
	_ = s.attempts.ClearFailuresFor(ctx, email)

	// 6. Rehash if parameters upgraded
	if needs, _ := security.NeedsRehash(user.PasswordHash, security.DefaultArgon2Params); needs {
		if newHash, err := security.HashPassword(req.Password, security.DefaultArgon2Params); err == nil {
			_ = s.repo.UpdatePassword(ctx, user.ID, newHash)
		}
	}

	// 7. Role
	role, err := s.repo.GetPrimaryRoleForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if role == "" {
		role = s.defaultRole
	}

	// 8. Session + refresh token (create session first so we can embed its id in the JWT)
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

	// 9. Access token (with session id embedded)
	accessToken, accessExp, err := s.jwt.Generate(user.ID, user.Email, role, sessionID)
	if err != nil {
		return nil, err
	}

	_ = s.audit.Log(ctx, user.ID, security.EventLoginSuccess, info.IPAddress, info.UserAgent, map[string]any{
		"session_id": sessionID,
	})

	return &TokenResponse{
		TokenType:       "Bearer",
		AccessToken:     accessToken,
		AccessTokenExp:  accessExp,
		RefreshToken:    rawRefresh,
		RefreshTokenExp: refreshExp,
		SessionID:       sessionID,
	}, nil
}
func (s *Service) SetTOTPChecker(t TOTPChecker) {
	s.totp = t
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

	if time.Now().After(sess.ExpiresAt) {
		return nil, ErrInvalidToken
	}

	// Load user and check account status BEFORE treating a revoked session as
	// reuse — otherwise a suspension (which revokes sessions) looks like reuse.
	user, err := s.repo.GetByID(ctx, sess.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrInvalidToken
	}
	if !user.IsAuthenticatable() {
		return nil, ErrAccountInactive
	}

	if sess.RevokedAt != nil {
		_ = s.sessions.RevokeByFamily(ctx, sess.TokenFamilyID)
		_ = s.audit.Log(ctx, sess.UserID, security.EventTokenReuse, info.IPAddress, info.UserAgent, map[string]any{
			"family_id": sess.TokenFamilyID,
		})
		return nil, ErrTokenReuse
	}

	role, err := s.repo.GetPrimaryRoleForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}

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

	accessToken, accessExp, err := s.jwt.Generate(user.ID, user.Email, role, newID)
	if err != nil {
		return nil, err
	}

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

func (s *Service) Logout(ctx context.Context, req LogoutRequest, info ClientInfo) error {
	if err := s.validate.Struct(req); err != nil {
		return &ValidationError{Err: err}
	}
	hash := security.HashRefreshToken(req.RefreshToken)
	sess, err := s.sessions.GetByRefreshTokenHash(ctx, hash)
	if err != nil {
		return err
	}
	if sess == nil {
		return nil
	}
	if err := s.sessions.Revoke(ctx, sess.ID); err != nil {
		return err
	}
	_ = s.audit.Log(ctx, sess.UserID, security.EventLogout, info.IPAddress, info.UserAgent, map[string]any{
		"session_id": sess.ID,
	})
	return nil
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

// --- Change password ---

// ChangePassword verifies the current password, validates the new one, updates
// the hash, revokes all sessions (forcing re-login), and audits the event.
func (s *Service) ChangePassword(
	ctx context.Context,
	userID int64,
	req ChangePasswordRequest,
	info ClientInfo,
) error {
	if err := s.validate.Struct(req); err != nil {
		return &ValidationError{Err: err}
	}
	if len(req.NewPassword) < s.passwordMin || len(req.NewPassword) > 128 {
		return ErrWeakPassword
	}
	if req.CurrentPassword == req.NewPassword {
		return ErrPasswordUnchanged
	}

	user, err := s.repo.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if !user.IsAuthenticatable() {
		return ErrAccountInactive
	}

	ok, err := security.VerifyPassword(req.CurrentPassword, user.PasswordHash)
	if err != nil || !ok {
		return ErrInvalidCredentials
	}

	newHash, err := security.HashPassword(req.NewPassword, security.DefaultArgon2Params)
	if err != nil {
		return fmt.Errorf("hash new password: %w", err)
	}

	if err := s.repo.UpdatePassword(ctx, userID, newHash); err != nil {
		return err
	}

	// Revoke all sessions. Per Plan.md §6.2: change-password revokes existing
	// sessions and requires reauthentication.
	if err := s.sessions.RevokeAllForUser(ctx, userID); err != nil {
		return err
	}

	_ = s.audit.Log(ctx, userID, security.EventPasswordChanged, info.IPAddress, info.UserAgent, nil)
	return nil
}

// --- Account status (used by future admin API; also safe to call from tests) ---

// SuspendAccount sets status=suspended and revokes all sessions.
func (s *Service) SuspendAccount(ctx context.Context, userID int64, info ClientInfo) error {
	if err := s.repo.SetStatus(ctx, userID, "suspended"); err != nil {
		return err
	}
	if err := s.sessions.RevokeAllForUser(ctx, userID); err != nil {
		return err
	}
	_ = s.audit.Log(ctx, userID, security.EventAccountSuspend, info.IPAddress, info.UserAgent, nil)
	return nil
}

// DisableAccount sets status=disabled and revokes all sessions.
func (s *Service) DisableAccount(ctx context.Context, userID int64, info ClientInfo) error {
	if err := s.repo.SetStatus(ctx, userID, "disabled"); err != nil {
		return err
	}
	if err := s.sessions.RevokeAllForUser(ctx, userID); err != nil {
		return err
	}
	_ = s.audit.Log(ctx, userID, security.EventAccountDisable, info.IPAddress, info.UserAgent, nil)
	return nil
}

// ActivateAccount sets status=active.
func (s *Service) ActivateAccount(ctx context.Context, userID int64, info ClientInfo) error {
	if err := s.repo.SetStatus(ctx, userID, "active"); err != nil {
		return err
	}
	_ = s.audit.Log(ctx, userID, security.EventAccountActivate, info.IPAddress, info.UserAgent, nil)
	return nil
}

// --- Session management ---

// ListSessions returns the caller's active sessions.
// "current" is true for the session whose ID matches the access token's claim,
// if provided.
func (s *Service) ListSessions(ctx context.Context, userID int64, currentSessionID string) (*SessionsListResponse, error) {
	rows, err := s.sessions.ListActiveByUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	out := make([]SessionResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, SessionResponse{
			ID:         r.ID,
			DeviceName: r.DeviceName,
			IPAddress:  r.IPAddress,
			UserAgent:  r.UserAgent,
			ExpiresAt:  r.ExpiresAt,
			CreatedAt:  r.CreatedAt,
			LastUsedAt: r.LastUsedAt,
			Current:    r.ID == currentSessionID,
		})
	}
	return &SessionsListResponse{Sessions: out}, nil
}

// RevokeSession revokes a single session belonging to userID.
// Returns ErrSessionNotFound when the session doesn't exist or belongs to
// another user (ownership enforcement).
func (s *Service) RevokeSession(ctx context.Context, userID int64, sessionID string, info ClientInfo) error {
	sess, err := s.sessions.GetByID(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess == nil || sess.UserID != userID {
		// Do not reveal whether the id exists for another user.
		return ErrSessionNotFound
	}
	if sess.RevokedAt != nil {
		// Already revoked — idempotent success.
		return nil
	}
	if err := s.sessions.Revoke(ctx, sess.ID); err != nil {
		return err
	}
	_ = s.audit.Log(ctx, userID, security.EventSessionRevoked, info.IPAddress, info.UserAgent, map[string]any{
		"session_id": sess.ID,
	})
	return nil
}

// LogoutAll revokes every active session for the caller.
func (s *Service) LogoutAll(ctx context.Context, userID int64, info ClientInfo) error {
	if err := s.sessions.RevokeAllForUser(ctx, userID); err != nil {
		return err
	}
	_ = s.audit.Log(ctx, userID, security.EventLogout, info.IPAddress, info.UserAgent, map[string]any{
		"scope": "all",
	})
	return nil
}

// --- errors & helpers ---

type TooManyAttemptsError struct {
	RetryAfter time.Duration
}

func (e *TooManyAttemptsError) Error() string {
	return fmt.Sprintf("too many attempts; retry after %s", e.RetryAfter)
}

func (e *TooManyAttemptsError) Unwrap() error { return ErrTooManyAttempts }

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
