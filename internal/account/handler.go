package account

import (
	"context"

	authGrpc "auth-service/go-proto/modules/auth"
	"auth-service/internal/auth"
	"auth-service/internal/shared/database/db"
	"auth-service/internal/shared/errors"

	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{
		service: service,
	}
}

func (h *Handler) GetProfile(ctx context.Context, req *authGrpc.GetProfileRequest) (*authGrpc.GetProfileResponse, error) {
	account, err := h.service.GetAccountInfo(ctx, req.GetAccountId())
	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.GetProfileResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.GetProfileResponse{
		Success: true,
		Message: "Get profile successfully",
		Code:    "SUCCESS",
		Data:    auth.AccountToProto(account),
	}, nil
}

func (h *Handler) UpdateProfile(ctx context.Context, req *authGrpc.UpdateProfileRequest) (*authGrpc.UpdateProfileResponse, error) {
	params := db.UpdateAccountParams{}

	if req.Email != nil {
		params.Email = pgtype.Text{String: *req.Email, Valid: true}
	}
	if req.Username != nil {
		params.Username = pgtype.Text{String: *req.Username, Valid: true}
	}
	if req.FullName != nil {
		params.FullName = pgtype.Text{String: *req.FullName, Valid: true}
	}
	if req.Phone != nil {
		params.Phone = pgtype.Text{String: *req.Phone, Valid: true}
	}
	if req.AvatarUrl != nil {
		params.AvatarUrl = pgtype.Text{String: *req.AvatarUrl, Valid: true}
	}
	if req.Status != nil {
		params.Status = pgtype.Text{String: req.Status.String(), Valid: true}
	}
	if req.IsVerified != nil {
		params.IsVerified = pgtype.Bool{Bool: *req.IsVerified, Valid: true}
	}
	if req.Password != nil {
		hashedPassword, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			authError := errors.GetError(err)
			return &authGrpc.UpdateProfileResponse{
				Success: false,
				Message: authError.Message,
				Code:    authError.ErrorCode,
			}, nil
		}
		params.Password = pgtype.Text{String: string(hashedPassword), Valid: true}
	}

	account, err := h.service.UpdateAccountInfo(ctx, req.GetAccountId(), params)
	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.UpdateProfileResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.UpdateProfileResponse{
		Success: true,
		Message: "Profile updated successfully",
		Code:    "SUCCESS",
		Data:    auth.AccountToProto(account),
	}, nil
}
