package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
)

// NewRouter builds the HTTP router with global middleware and base routes.
func NewRouter() http.Handler {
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
		_ = r // placeholder for later phases
	})

	return r
}
