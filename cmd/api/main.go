package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/config"
	"github.com/Asraf1270/go-auth-template/internal/database"
	"github.com/Asraf1270/go-auth-template/internal/server"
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

	// Wire auth module
	authRepo := auth.NewRepository(db.DB)
	authService := auth.NewService(authRepo, cfg.Auth.DefaultRole, cfg.Security.PasswordMinLength)
	authHandler := auth.NewHandler(authService)

	router := server.NewRouter(authHandler)
	srv := server.New(cfg, router)

	if err := srv.Start(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
	log.Println("server stopped cleanly")
}
