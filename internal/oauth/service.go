package oauth

import (
	"auth-service/internal/oauth/providers"
	"auth-service/internal/shared/database"
	"auth-service/internal/shared/database/db"
	"auth-service/internal/shared/errors"
	"auth-service/internal/shared/jwt"
	"context"
)

type Service struct {
	db         *database.DB
	queries    *db.Queries
	jwtService *jwt.JWTService
}

func NewService(db *database.DB, jwtService *jwt.JWTService) *Service {
	return &Service{
		db:         db,
		queries:    db.Queries,
		jwtService: jwtService,
	}
}

func (s *Service) OAuthLogin(ctx context.Context, providerName string, idToken string, accessToken string) (*db.Account, *jwt.TokenPair, error) {
	provider, err := providers.Get(providerName)

	if err != nil {
		return nil, nil, errors.ErrInvalidProvider
	}

	token := idToken
	if token == "" {
		token = accessToken
	}

	if token == "" {
		return nil, nil, errors.ErrInvalidToken
	}

	oathUser, err := provider.VerifyToken(ctx, token)
}
