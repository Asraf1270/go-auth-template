package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Config holds all application configuration loaded from environment variables.
type Config struct {
	App          AppConfig
	DB           DBConfig
	Auth         AuthConfig
	Tokens       TokenConfig
	Security     SecurityConfig
	Mailer       MailerConfig
	Verification VerificationConfig
	RBAC         RBACConfig
}

type AppConfig struct {
	Name        string
	Env         string
	Port        string
	Debug       bool
	CORSOrigins []string
}

type DBConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	Name     string
	SSLMode  string
}

type AuthConfig struct {
	DefaultRole          string
	AuthorizationEnabled bool
}

type TokenConfig struct {
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	JWTSecret       string
	JWTIssuer       string
	JWTAudience     string
}

type SecurityConfig struct {
	PasswordMinLength    int
	LoginMaxAttempts     int
	LoginLockoutDuration time.Duration
}

type MailerConfig struct {
	Enabled  bool
	Host     string
	Port     string
	Username string
	Password string
	From     string
}

type VerificationConfig struct {
	Enabled  bool
	Provider string // "email" or "otp"
	// Email verification
	EmailTokenTTL time.Duration
	EmailBaseURL  string // e.g. https://app.example.com/verify/email
	// Phone OTP
	OTPTTL         time.Duration
	OTPMaxAttempts int
	OTPCodeLength  int
}

type RBACConfig struct {
	Enabled bool
}

type TOTPConfig struct {
	Enabled         bool
	Issuer          string
	EncryptionKey   string // base64-encoded 32-byte key
	BackupCodeCount int
}

// Load reads environment variables (optionally from .env) and returns a validated Config.
func Load() (*Config, error) {
	// Load .env if present; ignore error if file does not exist.
	_ = godotenv.Load()

	cfg := &Config{
		App: AppConfig{
			Name:        getEnv("APP_NAME", "GoAuth"),
			Env:         getEnv("APP_ENV", "development"),
			Port:        getEnv("APP_PORT", "8080"),
			Debug:       getEnvBool("APP_DEBUG", false),
			CORSOrigins: splitCSV(getEnv("CORS_ORIGINS", "http://localhost:3000,http://localhost:5173")),
		},
		DB: DBConfig{
			Host:     getEnv("DB_HOST", "localhost"),
			Port:     getEnv("DB_PORT", "5432"),
			User:     getEnv("DB_USER", "postgres"),
			Password: getEnv("DB_PASSWORD", ""),
			Name:     getEnv("DB_NAME", "go_auth"),
			SSLMode:  getEnv("DB_SSLMODE", "disable"),
		},
		Auth: AuthConfig{
			DefaultRole:          getEnv("AUTH_DEFAULT_ROLE", "user"),
			AuthorizationEnabled: getEnvBool("AUTHORIZATION_ENABLED", true),
		},
		Tokens: TokenConfig{
			AccessTokenTTL:  getEnvDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
			RefreshTokenTTL: getEnvDuration("REFRESH_TOKEN_TTL", 720*time.Hour),
			JWTSecret:       getEnv("JWT_SECRET", "dev-insecure-secret-change-me"),
			JWTIssuer:       getEnv("JWT_ISSUER", "go-auth-template"),
			JWTAudience:     getEnv("JWT_AUDIENCE", "go-auth-template-clients"),
		},
		Security: SecurityConfig{
			PasswordMinLength:    getEnvInt("PASSWORD_MIN_LENGTH", 8),
			LoginMaxAttempts:     getEnvInt("LOGIN_MAX_ATTEMPTS", 5),
			LoginLockoutDuration: getEnvDuration("LOGIN_LOCKOUT_DURATION", 15*time.Minute),
		},
		Mailer: MailerConfig{
			Enabled:  getEnvBool("MAIL_ENABLED", false),
			Host:     getEnv("SMTP_HOST", ""),
			Port:     getEnv("SMTP_PORT", ""),
			Username: getEnv("SMTP_USERNAME", ""),
			Password: getEnv("SMTP_PASSWORD", ""),
			From:     getEnv("SMTP_FROM", ""),
		},

		Verification: VerificationConfig{
			Enabled:        getEnvBool("VERIFICATION_ENABLED", false),
			Provider:       getEnv("VERIFICATION_PROVIDER", "email"),
			EmailTokenTTL:  getEnvDuration("VERIFICATION_EMAIL_TTL", 24*time.Hour),
			EmailBaseURL:   getEnv("VERIFICATION_EMAIL_BASE_URL", "http://localhost:8080/verify/email"),
			OTPTTL:         getEnvDuration("VERIFICATION_OTP_TTL", 5*time.Minute),
			OTPMaxAttempts: getEnvInt("VERIFICATION_OTP_MAX_ATTEMPTS", 5),
			OTPCodeLength:  getEnvInt("VERIFICATION_OTP_CODE_LENGTH", 6),
		},
		RBAC: RBACConfig{
			Enabled: getEnvBool("RBAC_ENABLED", false),
		},

		TOTP: TOTPConfig{
			Enabled:         getEnvBool("TOTP_ENABLED", false),
			Issuer:          getEnv("TOTP_ISSUER", "GoAuth"),
			EncryptionKey:   getEnv("TOTP_ENCRYPTION_KEY", ""),
			BackupCodeCount: getEnvInt("TOTP_BACKUP_CODE_COUNT", 10),
		},
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Validate ensures mandatory configuration is present and sane.
func (c *Config) Validate() error {
	if c.App.Port == "" {
		return fmt.Errorf("APP_PORT is required")
	}
	if c.DB.Host == "" || c.DB.Port == "" || c.DB.User == "" || c.DB.Name == "" {
		return fmt.Errorf("DB_HOST, DB_PORT, DB_USER, DB_NAME are required")
	}
	if c.Tokens.AccessTokenTTL <= 0 {
		return fmt.Errorf("ACCESS_TOKEN_TTL must be positive")
	}
	if c.Tokens.RefreshTokenTTL <= 0 {
		return fmt.Errorf("REFRESH_TOKEN_TTL must be positive")
	}
	if c.Security.PasswordMinLength < 8 {
		return fmt.Errorf("PASSWORD_MIN_LENGTH must be at least 8")
	}
	if c.Auth.DefaultRole == "" {
		return fmt.Errorf("AUTH_DEFAULT_ROLE is required")
	}
	if c.Tokens.JWTAudience == "" {
		return fmt.Errorf("JWT_AUDIENCE is required")
	}
	if c.TOTP.Enabled {
		if c.TOTP.Issuer == "" {
			return fmt.Errorf("TOTP_ISSUER is required when TOTP_ENABLED=true")
		}
		if c.TOTP.EncryptionKey == "" {
			return fmt.Errorf("TOTP_ENCRYPTION_KEY is required when TOTP_ENABLED=true")
		}
		if c.TOTP.BackupCodeCount < 1 || c.TOTP.BackupCodeCount > 20 {
			return fmt.Errorf("TOTP_BACKUP_CODE_COUNT must be between 1 and 20")
		}
	}
	return nil
}

// DSN returns the PostgreSQL connection string.
func (c *Config) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=%s",
		c.DB.Host, c.DB.Port, c.DB.User, c.DB.Password, c.DB.Name, c.DB.SSLMode,
	)
}

// Redacted returns a copy of the config safe for logging (secrets blanked).
func (c *Config) Redacted() Config {
	cp := *c
	cp.DB.Password = "***"
	cp.Mailer.Password = "***"
	return cp
}

// --- helpers ---

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if v, ok := os.LookupEnv(key); ok {
		b, err := strconv.ParseBool(v)
		if err == nil {
			return b
		}
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v, ok := os.LookupEnv(key); ok {
		i, err := strconv.Atoi(v)
		if err == nil {
			return i
		}
	}
	return fallback
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok {
		d, err := time.ParseDuration(v)
		if err == nil {
			return d
		}
	}
	return fallback
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
