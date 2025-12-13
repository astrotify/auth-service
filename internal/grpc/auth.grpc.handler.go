package grpc

import (
	authGrpc "auth-service/go-proto/modules/auth"
	grpc "auth-service/go-proto/services"
	"auth-service/internal/database/db"
	"auth-service/internal/errors"
	"auth-service/internal/jwt"
	"auth-service/internal/service"
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

type AuthGrpcHandler struct {
	grpc.UnimplementedAuthGRPCServiceServer
	authService *service.AuthService
}

func NewAuthGrpcHandler(authService *service.AuthService) *AuthGrpcHandler {
	return &AuthGrpcHandler{
		authService: authService,
	}
}

func (h *AuthGrpcHandler) Register(ctx context.Context, req *authGrpc.RegisterRequest) (*authGrpc.AuthResponse, error) {
	account, tokens, err := h.authService.Register(ctx, db.CreateAccountParams{
		Email:    req.GetEmail(),
		Password: req.GetPassword(),
		FullName: req.GetFullName(),
		Phone:    req.GetPhone(),
		Username: req.GetUsername(),
	})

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
			Token:   tokenPairToProto(tokens),
			Account: accountToProto(account),
		},
	}, nil
}

func (h *AuthGrpcHandler) Login(ctx context.Context, req *authGrpc.LoginRequest) (*authGrpc.AuthResponse, error) {

	var (
		account *db.Account
		tokens  *jwt.TokenPair
		err     error
	)
	switch v := req.GetLogin().(type) {
	case *authGrpc.LoginRequest_Email:
		account, tokens, err = h.authService.LoginByEmail(ctx, v.Email, req.Password)
	case *authGrpc.LoginRequest_Phone:
		account, tokens, err = h.authService.LoginByPhone(ctx, v.Phone, req.Password)
	case *authGrpc.LoginRequest_Username:
		account, tokens, err = h.authService.LoginByUsername(ctx, v.Username, req.Password)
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
			Token:   tokenPairToProto(tokens),
			Account: accountToProto(account),
		},
	}, nil
}

func (h *AuthGrpcHandler) VerifyToken(ctx context.Context, req *authGrpc.VerifyTokenRequest) (*authGrpc.VerifyTokenResponse, error) {
	tokens, err := h.authService.VerifyAccessToken(req.GetAccessToken())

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

func (h *AuthGrpcHandler) RefreshToken(ctx context.Context, req *authGrpc.RefreshTokenRequest) (*authGrpc.AuthResponse, error) {
	account, tokens, err := h.authService.RefreshToken(ctx, req.GetRefreshToken())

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
			Token:   tokenPairToProto(tokens),
			Account: accountToProto(account),
		},
	}, nil
}

func (h *AuthGrpcHandler) Logout(ctx context.Context, req *authGrpc.LogoutRequest) (*authGrpc.MessageResponse, error) {
	err := h.authService.Logout(ctx, req.GetRefreshToken())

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

func (h *AuthGrpcHandler) GetProfile(ctx context.Context, req *authGrpc.GetProfileRequest) (*authGrpc.GetProfileResponse, error) {
	account, err := h.authService.GetAccountInfo(ctx, req.GetAccountId())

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
		Data:    accountToProto(account),
	}, nil
}

func (h *AuthGrpcHandler) UpdateProfile(ctx context.Context, req *authGrpc.UpdateProfileRequest) (*authGrpc.UpdateProfileResponse, error) {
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

	account, err := h.authService.UpdateAccountInfo(ctx, req.GetAccountId(), params)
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
		Data:    accountToProto(account),
	}, nil
}

func tokenPairToProto(tokens *jwt.TokenPair) *authGrpc.Token {
	return &authGrpc.Token{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresIn:    tokens.ExpiresIn,
	}
}

func accountToProto(account *db.Account) *authGrpc.Account {
	return &authGrpc.Account{
		Id:         account.ID,
		Email:      account.Email,
		Username:   account.Username,
		FullName:   account.FullName,
		AvatarUrl:  account.AvatarUrl.String,
		IsVerified: account.IsVerified,
		Status:     stringToAccountStatus(account.Status),
		CreatedAt: func() string {
			if account.CreatedAt.Valid {
				return account.CreatedAt.Time.UTC().Format(time.RFC3339)
			}
			return ""
		}(),
	}
}

func stringToAccountStatus(status string) authGrpc.AccountStatus {
	switch status {
	case "ACTIVE":
		return authGrpc.AccountStatus_ACTIVE
	case "BLOCKED":
		return authGrpc.AccountStatus_BLOCKED
	case "DELETED":
		return authGrpc.AccountStatus_DELETED
	default:
		return authGrpc.AccountStatus_ACTIVE
	}
}
