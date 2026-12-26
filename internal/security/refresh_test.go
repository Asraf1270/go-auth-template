package security

import (
	"encoding/base64"
	"testing"
)

func TestGenerateRefreshToken_Random(t *testing.T) {
	raw1, h1, err := GenerateRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	raw2, h2, err := GenerateRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	if raw1 == raw2 {
		t.Fatal("tokens must be unique")
	}
	if h1 == h2 {
		t.Fatal("hashes must be unique")
	}
	if len(raw1) < 32 {
		t.Fatalf("token too short: %d", len(raw1))
	}
	if h1 != HashRefreshToken(raw1) {
		t.Fatal("hash mismatch")
	}
}

func TestGenerateRefreshToken_Base64URL(t *testing.T) {
	raw, _, err := GenerateRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base64.RawURLEncoding.DecodeString(raw); err != nil {
		t.Fatalf("not valid base64url: %v", err)
	}
}

func TestHashRefreshToken_Deterministic(t *testing.T) {
	h1 := HashRefreshToken("abc")
	h2 := HashRefreshToken("abc")
	if h1 != h2 {
		t.Fatal("hash should be deterministic")
	}
	if h1 == "abc" {
		t.Fatal("hash should not equal input")
	}
}
