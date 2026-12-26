package server

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/authorization"
	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/profile"
	"github.com/Asraf1270/go-auth-template/internal/security"
)

type Deps struct {
	AuthHandler     *auth.Handler
	ProfileHandler  *profile.Handler
	JWT             *security.JWTManager
	AuthzRepo       *authorization.Repository
	AuthorizationOn bool
}

func NewRouter(deps Deps) http.Handler {
	r := chi.NewRouter()

	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(chimw.Logger)
	r.Use(appmw.Recovery)
	r.Use(appmw.CORS([]string{
		"http://localhost:3000",
		"http://localhost:5173",
	}))

	r.Get("/health", healthHandler)
	r.Get("/ready", readyHandler)

	var fetchRoles func(context.Context, int64) ([]string, error)
	if deps.AuthorizationOn && deps.AuthzRepo != nil {
		fetchRoles = deps.AuthzRepo.RolesForUser
	} else {
		fetchRoles = func(_ context.Context, _ int64) ([]string, error) { return nil, nil }
	}

	r.Route("/api/v1", func(r chi.Router) {
		r.Route("/auth", func(r chi.Router) {
			r.Post("/register", deps.AuthHandler.Register)
			r.Post("/login", deps.AuthHandler.Login)
			r.Post("/refresh", deps.AuthHandler.Refresh)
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

		// Profile endpoints
		r.Route("/profile", func(r chi.Router) {
			r.Use(appmw.Authenticate(deps.JWT))
			r.Use(appmw.WithPrincipal(fetchRoles))
			r.Get("/", deps.ProfileHandler.Get)
			r.Patch("/", deps.ProfileHandler.Update)
		})
	})

	return r
}
