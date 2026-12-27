package server

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/authorization"
	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/profile"
	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/modules/rbac"
	"github.com/Asraf1270/go-auth-template/modules/totp"
	"github.com/Asraf1270/go-auth-template/modules/verification"
)

type Deps struct {
	AuthHandler         *auth.Handler
	ProfileHandler      *profile.Handler
	VerificationHandler *verification.Handler
	RBACHandler         *rbac.Handler
	RBACService         *rbac.Service
	JWT                 *security.JWTManager
	AuthzRepo           *authorization.Repository
	AuthorizationOn     bool
	RateLimitStore      appmw.RateLimitStore
	CORSOrigins         []string
	VerificationEnabled bool
	RBACEnabled         bool
	TOTPHandler         *totp.Handler
	TOTPEnabled         bool
}

func NewRouter(deps Deps) http.Handler {
	r := chi.NewRouter()

	// --- All global middlewares BEFORE any route ---
	corsOrigins := deps.CORSOrigins
	if len(corsOrigins) == 0 {
		corsOrigins = []string{"http://localhost:3000", "http://localhost:5173"}
	}

	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(chimw.Logger)
	r.Use(appmw.Recovery)
	r.Use(appmw.SecurityHeaders())
	r.Use(appmw.BodyLimit(1 << 20)) // 1 MiB
	r.Use(appmw.CORS(corsOrigins))

	// --- Routes ---
	r.Get("/health", healthHandler)
	r.Get("/ready", readyHandler)

	var fetchRoles func(context.Context, int64) ([]string, error)
	if deps.AuthorizationOn && deps.AuthzRepo != nil {
		fetchRoles = deps.AuthzRepo.RolesForUser
	} else {
		fetchRoles = func(_ context.Context, _ int64) ([]string, error) { return nil, nil }
	}

	rlStore := deps.RateLimitStore
	if rlStore == nil {
		rlStore = appmw.NewMemoryStore()
	}
	loginLimiter := appmw.RateLimit(rlStore, appmw.RateLimitByIPAndRoute, 10, time.Minute)
	registerLimiter := appmw.RateLimit(rlStore, appmw.RateLimitByIPAndRoute, 5, time.Minute)
	refreshLimiter := appmw.RateLimit(rlStore, appmw.RateLimitByIPAndRoute, 30, time.Minute)

	r.Route("/api/v1", func(r chi.Router) {
		r.Route("/auth", func(r chi.Router) {
			r.With(registerLimiter).Post("/register", deps.AuthHandler.Register)
			r.With(loginLimiter).Post("/login", deps.AuthHandler.Login)
			r.With(refreshLimiter).Post("/refresh", deps.AuthHandler.Refresh)
			r.Post("/logout", deps.AuthHandler.Logout)

			r.Group(func(r chi.Router) {
				r.Use(appmw.Authenticate(deps.JWT))
				r.Use(appmw.WithPrincipal(fetchRoles))

				r.Get("/me", deps.AuthHandler.Me)
				r.Post("/change-password", deps.AuthHandler.ChangePassword)
				r.Post("/logout-all", deps.AuthHandler.LogoutAll)
				r.Get("/sessions", deps.AuthHandler.ListSessions)
				r.Delete("/sessions/{id}", deps.AuthHandler.RevokeSession)
			})
		})

		r.Route("/profile", func(r chi.Router) {
			r.Use(appmw.Authenticate(deps.JWT))
			r.Use(appmw.WithPrincipal(fetchRoles))
			r.Get("/", deps.ProfileHandler.Get)
			r.Patch("/", deps.ProfileHandler.Update)
		})

		if deps.VerificationEnabled && deps.VerificationHandler != nil {
			r.Route("/verification", func(r chi.Router) {
				// Status is available for both providers; requires auth.
				r.Group(func(r chi.Router) {
					r.Use(appmw.Authenticate(deps.JWT))
					r.Use(appmw.WithPrincipal(fetchRoles))
					r.Get("/status", deps.VerificationHandler.Status)
				})

				// Send: requires auth.
				r.Group(func(r chi.Router) {
					r.Use(appmw.Authenticate(deps.JWT))
					r.Use(appmw.WithPrincipal(fetchRoles))
					r.Post("/email/send", deps.VerificationHandler.Send)
					r.Post("/otp/send", deps.VerificationHandler.Send)
				})

				// Verify: email needs no auth (token in body); OTP needs auth.
				r.Post("/email/verify", deps.VerificationHandler.Verify)
				r.Group(func(r chi.Router) {
					r.Use(appmw.Authenticate(deps.JWT))
					r.Use(appmw.WithPrincipal(fetchRoles))
					r.Post("/otp/verify", deps.VerificationHandler.Verify)
				})
			})
		}

		if deps.RBACEnabled && deps.RBACHandler != nil {
			r.Route("/rbac", func(r chi.Router) {
				// All RBAC routes require authentication.
				r.Use(appmw.Authenticate(deps.JWT))
				r.Use(appmw.WithPrincipal(fetchRoles))

				// Read endpoints — any authenticated user.
				r.Get("/permissions", deps.RBACHandler.ListPermissions)
				r.Get("/roles/{role}/permissions", deps.RBACHandler.ListRolePermissions)
				r.Get("/me/permissions", deps.RBACHandler.EffectivePermissions)

				// Mutation endpoints — require manage_rbac permission.
				r.Group(func(r chi.Router) {
					r.Use(rbac.RequirePermission(deps.RBACService, "manage_rbac"))
					r.Post("/permissions", deps.RBACHandler.CreatePermission)
					r.Post("/roles/{role}/permissions", deps.RBACHandler.GrantPermissionsToRole)
					r.Delete("/roles/{role}/permissions/{permission}", deps.RBACHandler.RevokePermissionFromRole)
				})
			})
		}

		if deps.TOTPEnabled && deps.TOTPHandler != nil {
			r.Route("/totp", func(r chi.Router) {
				r.Use(appmw.Authenticate(deps.JWT))
				r.Use(appmw.WithPrincipal(fetchRoles))

				r.Post("/enroll", deps.TOTPHandler.Enroll)
				r.Post("/verify-enrollment", deps.TOTPHandler.VerifyEnrollment)
				r.Post("/disable", deps.TOTPHandler.Disable)
				r.Post("/backup-codes/regenerate", deps.TOTPHandler.RegenerateBackupCodes)
				r.Get("/status", deps.TOTPHandler.Status)
			})
		}
	})

	return r
}
