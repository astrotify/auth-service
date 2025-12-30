package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"auth-service/internal/shared/database"
	"auth-service/internal/shared/database/db"
	autherrors "auth-service/internal/shared/errors"
	"auth-service/internal/shared/jwt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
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

func (s *Service) Register(ctx context.Context, email, password, fullName, phone, username string) (*db.Account, *jwt.TokenPair, error) {
	exists, err := s.queries.CheckIfAccountExists(ctx, db.CheckIfAccountExistsParams{
		Email:    email,
		Phone:    pgtype.Text{String: phone, Valid: phone != ""},
		Username: username,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to check if account exists: %w", err)
	}
	if exists {
		return nil, nil, autherrors.ErrUserExists
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, nil, autherrors.ErrInternalError
	}

	newAccount, err := s.queries.CreateAccount(ctx, db.CreateAccountParams{
		Email:    email,
		Password: pgtype.Text{String: string(hashedPassword), Valid: true},
		FullName: fullName,
		Phone:    pgtype.Text{String: phone, Valid: phone != ""},
		Username: username,
	})

	if err != nil {
		return nil, nil, err
	}

	tokenPair, err := s.generateToken(ctx, &newAccount)

	if err != nil {
		return nil, nil, err
	}

	return &newAccount, tokenPair, nil
}

func (s *Service) LoginByEmail(ctx context.Context, email string, password string) (*db.Account, *jwt.TokenPair, error) {
	account, err := s.queries.GetAccountByEmailOrPhoneOrUsername(ctx, db.GetAccountByEmailOrPhoneOrUsernameParams{
		Email: email,
	})

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, autherrors.ErrUserNotFound
		}
		return nil, nil, fmt.Errorf("failed to check if account exists: %w", err)
	}

	tokenPair, err := s.comparePasswordAndGenerateToken(ctx, &account, password)

	if err != nil {
		return nil, nil, err
	}

	return &account, tokenPair, nil
}

func (s *Service) LoginByPhone(ctx context.Context, phone string, password string) (*db.Account, *jwt.TokenPair, error) {
	account, err := s.queries.GetAccountByEmailOrPhoneOrUsername(ctx, db.GetAccountByEmailOrPhoneOrUsernameParams{
		Phone: pgtype.Text{String: phone, Valid: true},
	})

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, autherrors.ErrUserNotFound
		}
		return nil, nil, fmt.Errorf("failed to check if account exists: %w", err)
	}

	tokenPair, err := s.comparePasswordAndGenerateToken(ctx, &account, password)

	if err != nil {
		return nil, nil, err
	}

	return &account, tokenPair, nil
}

func (s *Service) LoginByUsername(ctx context.Context, username string, password string) (*db.Account, *jwt.TokenPair, error) {
	account, err := s.queries.GetAccountByEmailOrPhoneOrUsername(ctx, db.GetAccountByEmailOrPhoneOrUsernameParams{
		Username: username,
	})

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, autherrors.ErrUserNotFound
		}
		return nil, nil, fmt.Errorf("failed to check if account exists: %w", err)
	}

	tokenPair, err := s.comparePasswordAndGenerateToken(ctx, &account, password)

	if err != nil {
		return nil, nil, err
	}

	return &account, tokenPair, nil
}

func (s *Service) VerifyAccessToken(accessToken string) (*jwt.TokenClaims, error) {
	return s.jwtService.ValidateAccessToken(accessToken)
}

func (s *Service) RefreshToken(ctx context.Context, refreshToken string) (*db.Account, *jwt.TokenPair, error) {
	tokenHash := jwt.HashToken(refreshToken)

	storedToken, err := s.queries.GetRefreshTokenByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, autherrors.ErrInvalidToken
		}

		return nil, nil, err
	}

	_, err = s.queries.RevokeRefreshToken(ctx, tokenHash)

	if err != nil {
		return nil, nil, err
	}

	account, err := s.queries.GetAccountByID(ctx, storedToken.AccountID)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, autherrors.ErrUserNotFound
		}
		return nil, nil, fmt.Errorf("failed to check if account exists: %w", err)
	}

	tokenPair, err := s.generateToken(ctx, &account)

	if err != nil {
		return nil, nil, err
	}

	return &account, tokenPair, nil
}

func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	tokenHash := jwt.HashToken(refreshToken)
	_, err := s.queries.RevokeRefreshToken(ctx, tokenHash)
	return err
}

func (s *Service) comparePasswordAndGenerateToken(ctx context.Context, account *db.Account, password string) (*jwt.TokenPair, error) {
	// Check if password exists (OAuth accounts may not have password)
	if !account.Password.Valid || account.Password.String == "" {
		return nil, autherrors.ErrInvalidPassword
	}

	if err := bcrypt.CompareHashAndPassword([]byte(account.Password.String), []byte(password)); err != nil {
		return nil, autherrors.ErrInvalidPassword
	}

	return s.generateToken(ctx, account)
}

func (s *Service) generateToken(ctx context.Context, account *db.Account) (*jwt.TokenPair, error) {
	tokenPair, err := s.jwtService.GenerateTokenPair(account.ID)

	if err != nil {
		return nil, err
	}

	_, err = s.queries.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
		AccountID: account.ID,
		TokenHash: jwt.HashToken(tokenPair.RefreshToken),
		ExpiresAt: pgtype.Timestamp{
			Time:  time.Now().Add(s.jwtService.GetRefreshExpiry()),
			Valid: true,
		},
	})

	if err != nil {
		return nil, err
	}

	return tokenPair, nil
}

// GetJWTService returns the JWT service for use in other domains
func (s *Service) GetJWTService() *jwt.JWTService {
	return s.jwtService
}

// GetQueries returns the database queries for use in other domains
func (s *Service) GetQueries() *db.Queries {
	return s.queries
}
