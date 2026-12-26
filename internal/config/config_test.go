package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("DB_PASSWORD", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.App.Port == "" {
		t.Fatal("expected default port")
	}
	if cfg.Tokens.AccessTokenTTL != 15*time.Minute {
		t.Fatalf("expected 15m access TTL, got %v", cfg.Tokens.AccessTokenTTL)
	}
	if cfg.Auth.DefaultRole != "user" {
		t.Fatalf("expected default role 'user', got %q", cfg.Auth.DefaultRole)
	}
}

func TestValidateRejectsBadPasswordMinLength(t *testing.T) {
	t.Setenv("PASSWORD_MIN_LENGTH", "4")
	if _, err := Load(); err == nil {
		t.Fatal("expected validation error for PASSWORD_MIN_LENGTH < 8")
	}
}
