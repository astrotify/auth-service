package auth

import (
	"context"

	authGrpc "auth-service/go-proto/modules/auth"
	"auth-service/internal/shared/database/db"
	"auth-service/internal/shared/errors"
	"auth-service/internal/shared/jwt"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{
		service: service,
	}
}

func (h *Handler) Register(ctx context.Context, req *authGrpc.RegisterRequest) (*authGrpc.AuthResponse, error) {
	account, tokens, err := h.service.Register(
		ctx,
		req.GetEmail(),
		req.GetPassword(),
		req.GetFullName(),
		req.GetPhone(),
		req.GetUsername(),
	)
	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.AuthResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.AuthResponse{
		Success: true,
		Message: "Registration successful",
		Code:    "SUCCESS",
		Data: &authGrpc.AuthResponse_Data{
			Token:   TokenPairToProto(tokens),
			Account: AccountToProto(account),
		},
	}, nil
}

func (h *Handler) Login(ctx context.Context, req *authGrpc.LoginRequest) (*authGrpc.AuthResponse, error) {
	var (
		account *db.Account
		tokens  *jwt.TokenPair
		err     error
	)
	switch v := req.GetLogin().(type) {
	case *authGrpc.LoginRequest_Email:
		account, tokens, err = h.service.LoginByEmail(ctx, v.Email, req.Password)
	case *authGrpc.LoginRequest_Phone:
		account, tokens, err = h.service.LoginByPhone(ctx, v.Phone, req.Password)
	case *authGrpc.LoginRequest_Username:
		account, tokens, err = h.service.LoginByUsername(ctx, v.Username, req.Password)
	default:
		return nil, errors.ErrInvalidInput
	}

	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.AuthResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.AuthResponse{
		Success: true,
		Message: "Login successfully",
		Code:    "SUCCESS",
		Data: &authGrpc.AuthResponse_Data{
			Token:   TokenPairToProto(tokens),
			Account: AccountToProto(account),
		},
	}, nil
}

func (h *Handler) VerifyToken(ctx context.Context, req *authGrpc.VerifyTokenRequest) (*authGrpc.VerifyTokenResponse, error) {
	tokens, err := h.service.VerifyAccessToken(req.GetAccessToken())
	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.VerifyTokenResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.VerifyTokenResponse{
		Success: true,
		Message: "Token valid",
		Data: &authGrpc.VerifyTokenResponse_Data{
			IsValid:   true,
			AccountID: tokens.AccountID,
		},
	}, nil
}

func (h *Handler) RefreshToken(ctx context.Context, req *authGrpc.RefreshTokenRequest) (*authGrpc.AuthResponse, error) {
	account, tokens, err := h.service.RefreshToken(ctx, req.GetRefreshToken())
	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.AuthResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.AuthResponse{
		Success: true,
		Message: "Refresh token successfully",
		Code:    "SUCCESS",
		Data: &authGrpc.AuthResponse_Data{
			Token:   TokenPairToProto(tokens),
			Account: AccountToProto(account),
		},
	}, nil
}

func (h *Handler) Logout(ctx context.Context, req *authGrpc.LogoutRequest) (*authGrpc.MessageResponse, error) {
	err := h.service.Logout(ctx, req.GetRefreshToken())
	if err != nil {
		authError := errors.GetError(err)
		return &authGrpc.MessageResponse{
			Success: false,
			Message: authError.Message,
			Code:    authError.ErrorCode,
		}, nil
	}

	return &authGrpc.MessageResponse{
		Success: true,
		Message: "Logout Successfully",
		Code:    "SUCCESS",
	}, nil
}
