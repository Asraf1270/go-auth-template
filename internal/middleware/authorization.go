package middleware

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Asraf1270/go-auth-template/internal/authorization"
)

const principalKey ctxKey = "auth.principal"

// WithPrincipal stores the authenticated principal in the request context.
// Call after Authenticate.
func WithPrincipal(fetchRoles func(ctx context.Context, userID int64) ([]string, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}

			roles, err := fetchRoles(r.Context(), claims.UserID)
			if err != nil {
				forbidden(w, "Could not resolve roles.")
				return
			}

			roleSet := make(map[string]bool, len(roles)+1)
			for _, name := range roles {
				roleSet[name] = true
			}
			if claims.Role != "" {
				roleSet[claims.Role] = true
			}

			p := &authorization.Principal{
				UserID: claims.UserID,
				Email:  claims.Email,
				Roles:  roleSet,
			}
			ctx := context.WithValue(r.Context(), principalKey, p)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// PrincipalFromContext returns the principal, if present.
func PrincipalFromContext(ctx context.Context) (*authorization.Principal, bool) {
	p, ok := ctx.Value(principalKey).(*authorization.Principal)
	return p, ok
}

// RequireRole allows the request only if the principal has at least one of the
// listed roles.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFromContext(r.Context())
			if !ok {
				forbidden(w, "Missing authentication context.")
				return
			}
			if !p.HasAnyRole(roles...) {
				forbidden(w, "Insufficient permissions.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAuthenticated allows the request only if a principal is present.
func RequireAuthenticated() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := PrincipalFromContext(r.Context()); !ok {
				forbidden(w, "Authentication required.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CheckOwnership reports whether the principal owns the resource.
func CheckOwnership(p *authorization.Principal, ownerUserID int64) bool {
	return p != nil && p.UserID == ownerUserID
}

func forbidden(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"message": msg,
	})
}
