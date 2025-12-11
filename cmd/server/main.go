package main

import (
	"log"

	"auth-service/internal/config"
	"auth-service/internal/database"
	"auth-service/internal/grpc"
	jwtPkg "auth-service/internal/jwt"
	"auth-service/internal/service"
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
	log.Println("✅ Database connected successfully")

	// Initialize JWT service
	jwtService := jwtPkg.NewJWTService(
		cfg.JWTSecret,
		cfg.JWTAccessExpiry,
		cfg.JWTRefreshExpiry,
	)
	log.Println("✅ JWT service initialized")

	// Initialize auth service
	authService := service.NewAuthService(db, jwtService)

	// Initialize gRPC handler
	authHandler := grpc.NewAuthGrpcHandler(authService)

	// Start gRPC server
	log.Println("🚀 Starting Auth Service...")
	if err := grpc.StartGRPCServer(cfg.GRPCPort, authHandler); err != nil {
		log.Fatalf("❌ Failed to start gRPC server: %v", err)
	}
}
