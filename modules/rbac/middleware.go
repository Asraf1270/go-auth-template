package rbac

import (
	"encoding/json"
	"net/http"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
)

// RequirePermission returns middleware that allows the request only if the
// authenticated user's effective permissions include the given permission.
// Must be placed after Authenticate.
func RequirePermission(svc *Service, permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := appmw.ClaimsFromContext(r.Context())
			if !ok {
				deny(w, "Unauthorized.")
				return
			}
			has, err := svc.UserHasPermission(r.Context(), claims.UserID, permission)
			if err != nil {
				deny(w, "Could not verify permissions.")
				return
			}
			if !has {
				deny(w, "Insufficient permissions.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func deny(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"message": msg,
	})
}
