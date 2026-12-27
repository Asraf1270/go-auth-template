package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/authorization"
	"github.com/Asraf1270/go-auth-template/internal/config"
	"github.com/Asraf1270/go-auth-template/internal/database"
	"github.com/Asraf1270/go-auth-template/internal/mailer"
	"github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/profile"
	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/internal/server"
	"github.com/Asraf1270/go-auth-template/internal/session"
	"github.com/Asraf1270/go-auth-template/modules/rbac"
	"github.com/Asraf1270/go-auth-template/modules/totp"
	"github.com/Asraf1270/go-auth-template/modules/verification"
	veremail "github.com/Asraf1270/go-auth-template/modules/verification/email"
	verotp "github.com/Asraf1270/go-auth-template/modules/verification/otp"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := database.Connect(ctx, cfg.DSN())
	if err != nil {
		log.Fatalf("database error: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("db close error: %v", err)
		}
	}()

	jwt := security.NewJWTManager(
		cfg.Tokens.JWTSecret,
		cfg.Tokens.JWTIssuer,
		cfg.Tokens.JWTAudience,
		cfg.Tokens.AccessTokenTTL,
	)

	// Security services
	attempts := security.NewLoginAttemptRepo(db.DB)
	throttler := security.NewThrottler(
		attempts,
		cfg.Security.LoginMaxAttempts,
		cfg.Security.LoginLockoutDuration,
		24*time.Hour,
	)
	audit := security.NewAuditLogger(db.DB)

	// Auth module
	authRepo := auth.NewRepository(db.DB)
	sessionRepo := session.NewRepository(db.DB)
	authService := auth.NewService(
		authRepo,
		sessionRepo,
		jwt,
		throttler,
		attempts,
		audit,
		cfg.Auth.DefaultRole,
		cfg.Security.PasswordMinLength,
		cfg.Tokens.AccessTokenTTL,
		cfg.Tokens.RefreshTokenTTL,
	)
	authHandler := auth.NewHandler(authService)

	// Profile module
	profileRepo := profile.NewRepository(db.DB)
	profileService := profile.NewService(profileRepo)
	profileHandler := profile.NewHandler(profileService)

	// Authorization module
	authzRepo := authorization.NewRepository(db.DB)

	// RBAC module (optional)
	var rbacHandler *rbac.Handler
	var rbacService *rbac.Service
	if cfg.RBAC.Enabled {
		rbacRepo := rbac.NewRepository(db.DB)
		rbacService = rbac.NewService(rbacRepo)
		rbacHandler = rbac.NewHandler(rbacService)
	}

	// Mailer (no-op unless MAIL_ENABLED=true)
	var m mailer.Mailer
	if cfg.Mailer.Enabled {
		m = &mailer.SMTPMailer{
			Host:     cfg.Mailer.Host,
			Port:     cfg.Mailer.Port,
			Username: cfg.Mailer.Username,
			Password: cfg.Mailer.Password,
			From:     cfg.Mailer.From,
		}
	} else {
		m = mailer.NewNoop()
	}

	// Verification module (optional) — MUST come before NewRouter
	var verificationHandler *verification.Handler
	if cfg.Verification.Enabled {
		verRepo := verification.NewRepository(db.DB)

		var provider verification.VerificationProvider
		switch cfg.Verification.Provider {
		case "email":
			provider = veremail.NewProvider(
				verRepo,
				m,
				authRepo,
				cfg.Verification.EmailTokenTTL,
				cfg.Verification.EmailBaseURL,
			)
		case "otp":
			provider = verotp.NewProvider(
				verRepo,
				verotp.NewLogSMSSender(log.Printf),
				profileRepo,
				cfg.Verification.OTPTTL,
				cfg.Verification.OTPMaxAttempts,
				cfg.Verification.OTPCodeLength,
			)
		default:
			log.Fatalf("unknown VERIFICATION_PROVIDER: %q", cfg.Verification.Provider)
		}

		verSvc := verification.NewService(verRepo, provider)
		verificationHandler = verification.NewHandler(verSvc)
	}

	// TOTP module (optional)
	var totpHandler *totp.Handler
	if cfg.TOTP.Enabled {
		totpRepo := totp.NewRepository(db.DB)
		totpSvc := totp.NewService(
			totpRepo,
			cfg.TOTP.Issuer,
			cfg.TOTP.EncryptionKey,
			cfg.TOTP.BackupCodeCount,
		)
		totpHandler = totp.NewHandler(totpSvc, authRepo)
		authService.SetTOTPChecker(totpSvc)
	}

	router := server.NewRouter(server.Deps{
		AuthHandler:         authHandler,
		ProfileHandler:      profileHandler,
		VerificationHandler: verificationHandler,
		RBACHandler:         rbacHandler,
		RBACService:         rbacService,
		JWT:                 jwt,
		AuthzRepo:           authzRepo,
		AuthorizationOn:     cfg.Auth.AuthorizationEnabled,
		RateLimitStore:      middleware.NewMemoryStore(),
		CORSOrigins:         cfg.App.CORSOrigins,
		VerificationEnabled: cfg.Verification.Enabled,
		RBACEnabled:         cfg.RBAC.Enabled,
		TOTPHandler:         totpHandler,
		TOTPEnabled:         cfg.TOTP.Enabled,
	})
	srv := server.New(cfg, router)

	if err := srv.Start(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
	log.Println("server stopped cleanly")
}
