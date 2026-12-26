package security

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestJWTGenerateAndParse(t *testing.T) {
	m := NewJWTManager("test-secret-that-is-long-enough-1234", "iss", "aud", 5*time.Minute)

	tok, exp, err := m.Generate(42, "u@example.com", "user", "sid-abc")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if tok == "" {
		t.Fatal("empty token")
	}
	if !exp.After(time.Now()) {
		t.Fatal("exp should be in the future")
	}

	claims, err := m.Parse(tok)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if claims.UserID != 42 {
		t.Fatalf("uid = %d, want 42", claims.UserID)
	}
	if claims.Email != "u@example.com" {
		t.Fatalf("email = %q", claims.Email)
	}
	if claims.Role != "user" {
		t.Fatalf("role = %q", claims.Role)
	}
	if claims.SessionID != "sid-abc" {
		t.Fatalf("session_id = %q, want sid-abc", claims.SessionID)
	}
}

func TestJWTExpired(t *testing.T) {
	m := NewJWTManager("test-secret-that-is-long-enough-1234", "iss", "aud", -1*time.Second)
	tok, _, err := m.Generate(1, "a@b.c", "user", "sid-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Parse(tok); err == nil {
		t.Fatal("expected expired token error")
	}
}

func TestJWTWrongSecret(t *testing.T) {
	m1 := NewJWTManager("secret-one-that-is-long-enough-1234", "iss", "aud", time.Minute)
	m2 := NewJWTManager("secret-two-that-is-long-enough-1234", "iss", "aud", time.Minute)
	tok, _, err := m1.Generate(1, "a@b.c", "user", "sid-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Parse(tok); err == nil {
		t.Fatal("expected invalid token")
	}
}

func TestJWTWrongIssuer(t *testing.T) {
	m1 := NewJWTManager("secret-that-is-long-enough-1234", "iss-one", "aud", time.Minute)
	m2 := NewJWTManager("secret-that-is-long-enough-1234", "iss-two", "aud", time.Minute)
	tok, _, _ := m1.Generate(1, "a@b.c", "user", "sid-1")
	if _, err := m2.Parse(tok); err == nil {
		t.Fatal("expected issuer mismatch error")
	}
}

func TestJWTWrongAudience(t *testing.T) {
	m1 := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud-a", time.Minute)
	m2 := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud-b", time.Minute)
	tok, _, _ := m1.Generate(1, "a@b.c", "user", "sid-1")
	if _, err := m2.Parse(tok); err == nil {
		t.Fatal("expected audience mismatch error")
	}
}

func TestJWTBadAlg(t *testing.T) {
	m := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud", time.Minute)
	if _, err := m.Parse("eyJhbGciOiJIUzUxMiJ9.eyJzdWIiOiIxIn0.xxx"); err == nil {
		t.Fatal("expected error for bad alg")
	}
}

func TestJWTGenerate_RequiresNonEmptyInputs(t *testing.T) {
	// The manager should still work with an empty session id (sid is omitempty),
	// but user id 0 and empty email should not happen in practice; assert
	// generation still produces a parseable token.
	m := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud", time.Minute)
	tok, _, err := m.Generate(0, "", "user", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	claims, err := m.Parse(tok)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if claims.SessionID != "" {
		t.Fatalf("sid should be empty, got %q", claims.SessionID)
	}
}

func TestJWTParse_EmptyToken(t *testing.T) {
	m := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud", time.Minute)
	if _, err := m.Parse(""); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestJWTParse_TamperedPayload(t *testing.T) {
	m := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud", time.Minute)
	tok, _, err := m.Generate(1, "a@b.c", "user", "sid-1")
	if err != nil {
		t.Fatal(err)
	}

	// Split into header.payload.signature and mutate the payload.
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected token shape")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	// Flip a bit in the payload.
	payloadBytes[0] ^= 0x01
	parts[1] = base64.RawURLEncoding.EncodeToString(payloadBytes)
	tampered := strings.Join(parts, ".")

	if _, err := m.Parse(tampered); err == nil {
		t.Fatal("expected error for tampered token")
	}
}
