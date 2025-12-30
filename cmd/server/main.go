package main

import (
	"log"

	"auth-service/internal/account"
	"auth-service/internal/auth"
	"auth-service/internal/shared/config"
	"auth-service/internal/shared/database"
	"auth-service/internal/shared/grpc"
	"auth-service/internal/shared/jwt"
)

func main() {
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("❌ Failed to load config: %v", err)
	}

	// Initialize database
	db, err := database.NewConnection(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("❌ Failed to initialize database: %v", err)
	}
	defer db.Close()

	// Initialize JWT service
	jwtService := jwt.NewJWTService(
		cfg.JWTSecret,
		cfg.JWTAccessExpiry,
		cfg.JWTRefreshExpiry,
	)
	log.Println("✅ JWT service initialized")

	// Initialize domain services
	authService := auth.NewService(db, jwtService)
	accountService := account.NewService(db)

	// Initialize domain handlers
	authHandler := auth.NewHandler(authService)
	accountHandler := account.NewHandler(accountService)

	// Create unified gRPC handler
	unifiedHandler := grpc.NewUnifiedHandler(authHandler, accountHandler)

	// Create and start gRPC server
	server := grpc.NewServer(cfg.GRPCPort, unifiedHandler)

	log.Println("🚀 Starting Auth Service...")
	if err := server.Start(); err != nil {
		log.Fatalf("❌ Failed to start gRPC server: %v", err)
	}
}
