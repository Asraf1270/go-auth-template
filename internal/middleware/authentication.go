package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Asraf1270/go-auth-template/internal/security"
)

type ctxKey string

const claimsKey ctxKey = "auth.claims"

// Authenticate validates a Bearer access token and stores claims in the context.
// On failure, responds 401.
func Authenticate(jwt *security.JWTManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if h == "" || !strings.HasPrefix(h, "Bearer ") {
				unauthorized(w, "Missing or malformed Authorization header.")
				return
			}
			tokenStr := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
			if tokenStr == "" {
				unauthorized(w, "Empty access token.")
				return
			}

			claims, err := jwt.Parse(tokenStr)
			if err != nil {
				if err == security.ErrExpiredToken {
					unauthorized(w, "Access token has expired.")
					return
				}
				unauthorized(w, "Invalid access token.")
				return
			}

			ctx := context.WithValue(r.Context(), claimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClaimsFromContext returns the authenticated claims, if any.
func ClaimsFromContext(ctx context.Context) (*security.Claims, bool) {
	c, ok := ctx.Value(claimsKey).(*security.Claims)
	return c, ok
}

func unauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"message": msg,
	})
}
