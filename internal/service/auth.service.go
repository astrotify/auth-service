package service

import (
	"auth-service/internal/database"
	"auth-service/internal/database/db"
	autherrors "auth-service/internal/errors"
	"auth-service/internal/jwt"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

type AuthService struct {
	db         *database.DB
	queries    *db.Queries
	jwtService *jwt.JWTService
}

func NewAuthService(db *database.DB, jwtService *jwt.JWTService) *AuthService {
	return &AuthService{
		db:         db,
		queries:    db.Queries,
		jwtService: jwtService,
	}
}

func (s *AuthService) Register(ctx context.Context, params db.CreateAccountParams) (*db.Account, *jwt.TokenPair, error) {
	exists, err := s.queries.CheckIfAccountExists(ctx, db.CheckIfAccountExistsParams{
		Email:    params.Email,
		Phone:    params.Phone,
		Username: params.Username,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to check if account exists: %w", err)
	}
	if exists {
		return nil, nil, autherrors.ErrUserExists
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(params.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, nil, autherrors.ErrInternalError
	}

	newAccount, err := s.queries.CreateAccount(ctx, db.CreateAccountParams{
		Email:    params.Email,
		Password: string(hashedPassword),
		FullName: params.FullName,
		Phone:    params.Phone,
		Username: params.Username,
	})

	if err != nil {
		return nil, nil, err
	}

	tokenPair, err := s.jwtService.GenerateTokenPair(newAccount.ID)

	if err != nil {
		return nil, nil, err
	}

	_, err = s.queries.CreateRefreshToken(ctx, db.CreateRefreshTokenParams{
		AccountID: newAccount.ID,
		TokenHash: jwt.HashToken(tokenPair.RefreshToken),
		ExpiresAt: pgtype.Timestamp{
			Time:  time.Now().Add(s.jwtService.GetRefreshExpiry()),
			Valid: true,
		},
	})

	if err != nil {
		return nil, nil, err
	}

	return &newAccount, tokenPair, nil
}

func (s *AuthService) LoginByEmail(ctx context.Context, email string, password string) (*db.Account, *jwt.TokenPair, error) {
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

func (s *AuthService) LoginByPhone(ctx context.Context, phone string, password string) (*db.Account, *jwt.TokenPair, error) {
	account, err := s.queries.GetAccountByEmailOrPhoneOrUsername(ctx, db.GetAccountByEmailOrPhoneOrUsernameParams{
		Phone: phone,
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

func (s *AuthService) LoginByUsername(ctx context.Context, username string, password string) (*db.Account, *jwt.TokenPair, error) {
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

func (s *AuthService) VerifyAccessToken(accessToken string) (*jwt.TokenClaims, error) {
	return s.jwtService.ValidateAccessToken(accessToken)
}

func (s *AuthService) RefreshToken(ctx context.Context, refreshToken string) (*db.Account, *jwt.TokenPair, error) {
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

func (s *AuthService) Logout(ctx context.Context, refreshToken string) error {
	tokenHash := jwt.HashToken(refreshToken)
	_, err := s.queries.RevokeRefreshToken(ctx, tokenHash)
	return err
}

func (s *AuthService) GetAccountInfo(ctx context.Context, accountID int32) (*db.Account, error) {
	account, err := s.queries.GetAccountByID(ctx, accountID)
	if err != nil {
		return nil, err
	}

	return &account, nil
}

func (s *AuthService) UpdateAccountInfo(ctx context.Context, accountID int32, params db.UpdateAccountParams) (*db.Account, error) {
	// Verify account exists
	_, err := s.queries.GetAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, autherrors.ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to get account: %w", err)
	}

	// Set the account ID for the update
	params.ID = accountID

	account, err := s.queries.UpdateAccount(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("failed to update account: %w", err)
	}

	return &account, nil
}

func (s *AuthService) comparePasswordAndGenerateToken(ctx context.Context, account *db.Account, password string) (*jwt.TokenPair, error) {
	if err := bcrypt.CompareHashAndPassword([]byte(account.Password), []byte(password)); err != nil {
		return nil, autherrors.ErrInvalidPassword
	}

	return s.generateToken(ctx, account)
}

func (s *AuthService) generateToken(ctx context.Context, account *db.Account) (*jwt.TokenPair, error) {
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
