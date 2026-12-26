package e2e

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/authorization"
	"github.com/Asraf1270/go-auth-template/internal/config"
	"github.com/Asraf1270/go-auth-template/internal/database"
	"github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/profile"
	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/internal/server"
	"github.com/Asraf1270/go-auth-template/internal/session"
)

type testServer struct {
	URL string
	DB  *sql.DB
	srv *httptest.Server
}

func setupE2E(t *testing.T) *testServer {
	t.Helper()
	dsn := os.Getenv("TEST_DSN")
	if dsn == "" {
		t.Skip("TEST_DSN not set; skipping e2e test")
	}

	ctx := context.Background()
	db, err := database.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	jwt := security.NewJWTManager(
		"test-secret-that-is-long-enough-1234",
		"test-iss",
		"test-aud",
		5*time.Minute,
	)
	attempts := security.NewLoginAttemptRepo(db.DB)
	throttler := security.NewThrottler(attempts, 5, 15*time.Minute, 24*time.Hour)
	audit := security.NewAuditLogger(db.DB)

	authRepo := auth.NewRepository(db.DB)
	sessRepo := session.NewRepository(db.DB)
	authSvc := auth.NewService(
		authRepo, sessRepo, jwt,
		throttler, attempts, audit,
		"user", 8, 5*time.Minute, 24*time.Hour,
	)
	authHandler := auth.NewHandler(authSvc)

	profileRepo := profile.NewRepository(db.DB)
	profileSvc := profile.NewService(profileRepo)
	profileHandler := profile.NewHandler(profileSvc)

	authzRepo := authorization.NewRepository(db.DB)

	cfg := &config.Config{
		App:  config.AppConfig{Env: "test", Port: "0"},
		Auth: config.AuthConfig{DefaultRole: "user", AuthorizationEnabled: true},
	}

	router := server.NewRouter(server.Deps{
		AuthHandler:     authHandler,
		ProfileHandler:  profileHandler,
		JWT:             jwt,
		AuthzRepo:       authzRepo,
		AuthorizationOn: true,
		RateLimitStore:  middleware.NewMemoryStore(),
		CORSOrigins:     []string{"http://localhost:3000"},
	})
	_ = cfg

	ts := httptest.NewServer(router)
	t.Cleanup(func() {
		ts.Close()
		_ = db.Close()
	})
	return &testServer{URL: ts.URL, DB: db.DB, srv: ts}
}

func postJSON(t *testing.T, url string, body any, headers map[string]string) *http.Response {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func decodeEnvelope(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func TestE2E_FullFlow(t *testing.T) {
	ts := setupE2E(t)
	email := "e2e-" + strings.ToLower(t.Name()) + "@example.com"
	_, _ = ts.DB.Exec(`DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = ts.DB.Exec(`DELETE FROM users WHERE email = $1`, email) })

	// 1. Register
	resp := postJSON(t, ts.URL+"/api/v1/auth/register", map[string]any{
		"email":    email,
		"password": "StrongPassword123",
		"profile":  map[string]any{"full_name": "E2E User"},
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: expected 201, got %d", resp.StatusCode)
	}
	_ = decodeEnvelope(t, resp)

	// 2. Login
	resp = postJSON(t, ts.URL+"/api/v1/auth/login", map[string]any{
		"email":    email,
		"password": "StrongPassword123",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: expected 200, got %d", resp.StatusCode)
	}
	loginEnv := decodeEnvelope(t, resp)
	data := loginEnv["data"].(map[string]any)
	access := data["access_token"].(string)
	refresh := data["refresh_token"].(string)

	// 3. /me
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/me: expected 200, got %d", resp.StatusCode)
	}
	_ = decodeEnvelope(t, resp)

	// 4. /profile GET
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/profile", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/profile: expected 200, got %d", resp.StatusCode)
	}
	_ = decodeEnvelope(t, resp)

	// 5. /profile PATCH
	patchBody, _ := json.Marshal(map[string]any{"phone": "+8801711111111"})
	req, _ = http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/profile", bytes.NewReader(patchBody))
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/profile PATCH: expected 200, got %d", resp.StatusCode)
	}
	_ = decodeEnvelope(t, resp)

	// 6. Refresh
	resp = postJSON(t, ts.URL+"/api/v1/auth/refresh", map[string]any{
		"refresh_token": refresh,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh: expected 200, got %d", resp.StatusCode)
	}
	_ = decodeEnvelope(t, resp)

	// 7. Logout
	resp = postJSON(t, ts.URL+"/api/v1/auth/logout", map[string]any{
		"refresh_token": refresh,
	}, nil)
	// refresh was rotated, so logout with old token is idempotent → 200
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: expected 200, got %d", resp.StatusCode)
	}
	_ = decodeEnvelope(t, resp)
}

func TestE2E_SecurityHeaders(t *testing.T) {
	ts := setupE2E(t)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/health", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	required := []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"}
	for _, h := range required {
		if resp.Header.Get(h) == "" {
			t.Fatalf("missing security header %s", h)
		}
	}
}

func TestE2E_UnauthorizedProfile(t *testing.T) {
	ts := setupE2E(t)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/profile", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}
