package grpc

import (
	"context"

	authGrpc "auth-service/go-proto/modules/auth"
	grpcServices "auth-service/go-proto/services"
	"auth-service/internal/account"
	"auth-service/internal/auth"
)

// UnifiedHandler combines all domain handlers into a single gRPC service handler
type UnifiedHandler struct {
	grpcServices.UnimplementedAuthGRPCServiceServer
	authHandler    *auth.Handler
	accountHandler *account.Handler
}

func NewUnifiedHandler(authHandler *auth.Handler, accountHandler *account.Handler) *UnifiedHandler {
	return &UnifiedHandler{
		authHandler:    authHandler,
		accountHandler: accountHandler,
	}
}

// Auth methods - delegated to auth.Handler
func (h *UnifiedHandler) Register(ctx context.Context, req *authGrpc.RegisterRequest) (*authGrpc.AuthResponse, error) {
	return h.authHandler.Register(ctx, req)
}

func (h *UnifiedHandler) Login(ctx context.Context, req *authGrpc.LoginRequest) (*authGrpc.AuthResponse, error) {
	return h.authHandler.Login(ctx, req)
}

func (h *UnifiedHandler) VerifyToken(ctx context.Context, req *authGrpc.VerifyTokenRequest) (*authGrpc.VerifyTokenResponse, error) {
	return h.authHandler.VerifyToken(ctx, req)
}

func (h *UnifiedHandler) RefreshToken(ctx context.Context, req *authGrpc.RefreshTokenRequest) (*authGrpc.AuthResponse, error) {
	return h.authHandler.RefreshToken(ctx, req)
}

func (h *UnifiedHandler) Logout(ctx context.Context, req *authGrpc.LogoutRequest) (*authGrpc.MessageResponse, error) {
	return h.authHandler.Logout(ctx, req)
}

// Account methods - delegated to account.Handler
func (h *UnifiedHandler) GetProfile(ctx context.Context, req *authGrpc.GetProfileRequest) (*authGrpc.GetProfileResponse, error) {
	return h.accountHandler.GetProfile(ctx, req)
}

func (h *UnifiedHandler) UpdateProfile(ctx context.Context, req *authGrpc.UpdateProfileRequest) (*authGrpc.UpdateProfileResponse, error) {
	return h.accountHandler.UpdateProfile(ctx, req)
}
