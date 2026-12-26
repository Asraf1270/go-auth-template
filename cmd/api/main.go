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
	"github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/profile"
	"github.com/Asraf1270/go-auth-template/internal/security"
	"github.com/Asraf1270/go-auth-template/internal/server"
	"github.com/Asraf1270/go-auth-template/internal/session"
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

	router := server.NewRouter(server.Deps{
		AuthHandler:     authHandler,
		ProfileHandler:  profileHandler,
		JWT:             jwt,
		AuthzRepo:       authzRepo,
		AuthorizationOn: cfg.Auth.AuthorizationEnabled,
		RateLimitStore:  middleware.NewMemoryStore(),
		CORSOrigins:     cfg.App.CORSOrigins,
	})
	srv := server.New(cfg, router)

	if err := srv.Start(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
	log.Println("server stopped cleanly")
}
