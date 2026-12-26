package middleware

import (
	"encoding/json"
	"net/http"
)

// BodyLimit wraps every request body with http.MaxBytesReader so no handler can
// stream more than limit bytes, regardless of Content-Length.
func BodyLimit(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// BodyLimitErrorJSON writes a 413 JSON response. Call from handlers when
// decoding fails due to MaxBytesReader.
func BodyLimitErrorJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"message": "Request body too large.",
	})
}
