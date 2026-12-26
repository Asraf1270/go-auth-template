package security

import (
	"testing"
	"time"
)

func TestJWTGenerateAndParse(t *testing.T) {
	m := NewJWTManager("test-secret-that-is-long-enough-1234", "iss", "aud", 5*time.Minute)

	tok, exp, err := m.Generate(42, "u@example.com", "user")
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
}

func TestJWTExpired(t *testing.T) {
	m := NewJWTManager("test-secret-that-is-long-enough-1234", "iss", "aud", -1*time.Second)
	tok, _, err := m.Generate(1, "a@b.c", "user")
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
	tok, _, err := m1.Generate(1, "a@b.c", "user")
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
	tok, _, _ := m1.Generate(1, "a@b.c", "user")
	if _, err := m2.Parse(tok); err == nil {
		t.Fatal("expected issuer mismatch error")
	}
}

func TestJWTWrongAudience(t *testing.T) {
	m1 := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud-a", time.Minute)
	m2 := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud-b", time.Minute)
	tok, _, _ := m1.Generate(1, "a@b.c", "user")
	if _, err := m2.Parse(tok); err == nil {
		t.Fatal("expected audience mismatch error")
	}
}

func TestJWTBadAlg(t *testing.T) {
	// A token signed with HS512 should be rejected.
	m := NewJWTManager("secret-that-is-long-enough-1234", "iss", "aud", time.Minute)
	_, err := m.Parse("eyJhbGciOiJIUzUxMiJ9.eyJzdWIiOiIxIn0.xxx")
	if err == nil {
		t.Fatal("expected error for bad alg")
	}
}
