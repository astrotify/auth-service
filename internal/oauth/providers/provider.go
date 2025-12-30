package providers

import (
	"auth-service/internal/shared/errors"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
)

type OAuthUser struct {
	ProviderID string
	Email      string
	Name       string
	AvatarURL  string
	Provider   string
	RawData    map[string]any
}

type Provider interface {
	VerifyToken(ctx context.Context, token string) (*OAuthUser, error)
	GetProviderName() string
}

var registry = map[string]Provider{}

func Register(provider Provider) {
	registry[provider.GetProviderName()] = provider
}

func Get(name string) (Provider, error) {
	p, ok := registry[name]
	if !ok {
		return nil, errors.ErrInvalidProvider
	}

	return p, nil
}

func NameFromEnum(enum int32) string {
	switch enum {
	case 1:
		return "google"
	case 2:
		return "apple"
	case 3:
		return "facebook"
	default:
		return ""
	}
}

func EnumFromName(name string) int32 {
	switch name {
	case "google":
		return 1
	case "apple":
		return 2
	case "facebook":
		return 3
	default:
		return 0
	}
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode N: %w", err)
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode E: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)

	return &rsa.PublicKey{
		N: n,
		E: int(e.Int64()),
	}, err
}
