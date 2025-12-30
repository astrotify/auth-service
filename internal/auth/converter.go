package auth

import (
	"time"

	authGrpc "auth-service/go-proto/modules/auth"
	"auth-service/internal/shared/database/db"
	"auth-service/internal/shared/jwt"
)

// TokenPairToProto converts jwt.TokenPair to proto Token
func TokenPairToProto(tokens *jwt.TokenPair) *authGrpc.Token {
	return &authGrpc.Token{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresIn:    tokens.ExpiresIn,
	}
}

// AccountToProto converts db.Account to proto Account
func AccountToProto(account *db.Account) *authGrpc.Account {
	return &authGrpc.Account{
		Id:         account.ID,
		Email:      account.Email,
		Username:   account.Username,
		FullName:   account.FullName,
		Phone:      account.Phone.String,
		AvatarUrl:  account.AvatarUrl.String,
		IsVerified: account.IsVerified,
		Status:     StringToAccountStatus(account.Status),
		CreatedAt: func() string {
			if account.CreatedAt.Valid {
				return account.CreatedAt.Time.UTC().Format(time.RFC3339)
			}
			return ""
		}(),
	}
}

// StringToAccountStatus converts string to proto AccountStatus
func StringToAccountStatus(status string) authGrpc.AccountStatus {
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
