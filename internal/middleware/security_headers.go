package middleware

import "net/http"

// SecurityHeaders injects a conservative baseline of security response headers.
// HSTS is only set when the request arrived over TLS (r.TLS != nil), so plain
// HTTP dev traffic doesn't get permanently upgraded.
func SecurityHeaders() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()

			// Prevent MIME sniffing.
			h.Set("X-Content-Type-Options", "nosniff")

			// Clickjacking protection (modern CSP + legacy fallback).
			h.Set("X-Frame-Options", "DENY")

			// Referrer leakage control.
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")

			// Disable risky browser features by default.
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

			// Baseline CSP for JSON APIs. If you serve HTML from this server,
			// tighten/relax as needed per route.
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

			// HSTS only over TLS.
			if r.TLS != nil {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}

			next.ServeHTTP(w, r)
		})
	}
}
