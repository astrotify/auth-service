package config

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	// gRPC Server
	GRPCPort int

	// Database
	DatabaseURL string
	DBHost      string
	DBPort      int
	DBUser      string
	DBPassword  string
	DBName      string

	// JWT
	JWTSecret        string
	JWTAccessExpiry  time.Duration
	JWTRefreshExpiry time.Duration

	// Redis (optional - for token blacklist)
	RedisURL string

	// Kafka (optional - for events)
	KafkaBrokers string
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	config := &Config{}

	// gRPC
	config.GRPCPort = getEnvAsInt("GRPC_PORT", 5000)

	// Database
	config.DatabaseURL = getEnv("DATABASE_URL", "")
	if config.DatabaseURL == "" {
		config.DBHost = getEnv("DB_HOST", "localhost")
		config.DBPort = getEnvAsInt("DB_PORT", 5432)
		config.DBUser = getEnv("DB_USER", "postgres")
		config.DBPassword = getEnv("DB_PASSWORD", "postgres")
		config.DBName = getEnv("DB_NAME", "authdb")
		sslMode := getEnv("DB_SSL_MODE", "disable")
		config.DatabaseURL = fmt.Sprintf(
			"postgres://%s:%s@%s:%d/%s?sslmode=%s&timezone=UTC",
			config.DBUser, config.DBPassword, config.DBHost, config.DBPort, config.DBName, sslMode,
		)
	}

	// JWT
	config.JWTSecret = getEnv("JWT_SECRET", "your-super-secret-key-change-in-production")
	config.JWTAccessExpiry = getEnvAsDuration("JWT_ACCESS_EXPIRY", 15*time.Minute)
	config.JWTRefreshExpiry = getEnvAsDuration("JWT_REFRESH_EXPIRY", 7*24*time.Hour)

	// Redis
	config.RedisURL = getEnv("REDIS_URL", "localhost:6379")

	// Kafka
	config.KafkaBrokers = getEnv("KAFKA_BROKERS", "localhost:9092")

	return config, nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	valueStr := getEnv(key, "")
	if value, err := strconv.Atoi(valueStr); err == nil {
		return value
	}
	return defaultValue
}

func getEnvAsDuration(key string, defaultValue time.Duration) time.Duration {
	valueStr := getEnv(key, "")
	if value, err := time.ParseDuration(valueStr); err == nil {
		return value
	}
	return defaultValue
}
