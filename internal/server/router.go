package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
)

// NewRouter builds the HTTP router. Dependencies are passed in as options.
func NewRouter(authHandler *auth.Handler) http.Handler {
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

	r.Route("/api/v1", func(r chi.Router) {
		if authHandler != nil {
			r.Post("/auth/register", authHandler.Register)
		}
	})

	return r
}
