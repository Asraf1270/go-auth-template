package integration

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
)

func TestRateLimit_BlocksAfterLimit(t *testing.T) {
	store := appmw.NewMemoryStore()
	limiter := appmw.RateLimit(store, appmw.RateLimitByIP, 3, time.Minute)

	h := limiter(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.RemoteAddr = "203.0.113.5:12345"

	for i := 1; i <= 3; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, rec.Code)
		}
	}

	// 4th request → 429
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th request, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header")
	}
}

func TestSecurityHeaders_Present(t *testing.T) {
	h := appmw.SecurityHeaders()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	required := []string{
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Content-Security-Policy",
	}
	for _, name := range required {
		if rec.Header().Get(name) == "" {
			t.Fatalf("missing header %s", name)
		}
	}

	// HSTS must NOT be set on plain HTTP (no r.TLS)
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS should not be set over plain HTTP")
	}
}

func TestBodyLimit_RejectsOversized(t *testing.T) {
	h := appmw.BodyLimit(10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 100)
		_, err := r.Body.Read(buf)
		if err != nil {
			appmw.BodyLimitErrorJSON(w)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("0123456789abcdef"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
}
