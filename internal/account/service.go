package account

import (
	"context"
	"errors"
	"fmt"

	"auth-service/internal/shared/database"
	"auth-service/internal/shared/database/db"
	autherrors "auth-service/internal/shared/errors"

	"github.com/jackc/pgx/v5"
)

type Service struct {
	db      *database.DB
	queries *db.Queries
}

func NewService(database *database.DB) *Service {
	return &Service{
		db:      database,
		queries: database.Queries,
	}
}

func (s *Service) GetAccountInfo(ctx context.Context, accountID int32) (*db.Account, error) {
	account, err := s.queries.GetAccountByID(ctx, accountID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, autherrors.ErrUserNotFound
		}
		return nil, err
	}

	return &account, nil
}

func (s *Service) UpdateAccountInfo(ctx context.Context, accountID int32, params db.UpdateAccountParams) (*db.Account, error) {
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
