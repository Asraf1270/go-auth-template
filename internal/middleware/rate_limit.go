package middleware

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RateLimitStore is the backing store for rate limit counters.
// Swap for a Redis-backed implementation in multi-instance deployments.
type RateLimitStore interface {
	// Increment returns the new count and the time the window resets.
	Increment(key string, window time.Duration) (count int, resetAt time.Time)
}

// MemoryStore is a simple in-memory RateLimitStore suitable for single-instance
// and development use. It is not distributed-safe.
type MemoryStore struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	count   int
	resetAt time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{buckets: make(map[string]*bucket)}
}

func (s *MemoryStore) Increment(key string, window time.Duration) (int, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	b, ok := s.buckets[key]
	if !ok || now.After(b.resetAt) {
		b = &bucket{count: 0, resetAt: now.Add(window)}
		s.buckets[key] = b
	}
	b.count++
	return b.count, b.resetAt
}

// RateLimit returns middleware that limits requests per key.
// keyFn extracts the limiting key from the request (e.g., IP + route).
// limit is the max requests per window.
func RateLimit(store RateLimitStore, keyFn func(*http.Request) string, limit int, window time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFn(r)
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}

			count, resetAt := store.Increment(key, window)
			remaining := limit - count
			if remaining < 0 {
				remaining = 0
			}

			// Standard rate limit headers (RFC 9331-ish)
			w.Header().Set("RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("RateLimit-Remaining", strconv.Itoa(remaining))
			w.Header().Set("RateLimit-Reset", strconv.FormatInt(resetAt.Unix(), 10))

			if count > limit {
				retryAfter := int(time.Until(resetAt).Seconds())
				if retryAfter < 1 {
					retryAfter = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": false,
					"message": "Too many requests. Try again later.",
				})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RateLimitByIP returns a keyFn that uses the client IP.
func RateLimitByIP(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	return "ip:" + host
}

// RateLimitByIPAndRoute combines IP and route pattern for per-endpoint limits.
func RateLimitByIPAndRoute(r *http.Request) string {
	ip := RateLimitByIP(r)
	if ip == "" {
		return ""
	}
	// r.URL.Path is the concrete path; chi's RoutePattern is not available here.
	// Use the raw path for a coarse per-path limit.
	return ip + ":" + r.URL.Path
}
