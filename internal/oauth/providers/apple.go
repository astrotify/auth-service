package providers

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type AppleProvider struct {
	ClientID string
	keys     map[string]*rsa.PublicKey
	keysMu   sync.RWMutex
	keysExp  time.Time
}

type appleKeysResponse struct {
	Keys []appleKey `json:"keys"`
}

type appleKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func NewAppleProvider(clientID string) *AppleProvider {
	p := &AppleProvider{
		ClientID: clientID,
		keys:     make(map[string]*rsa.PublicKey),
	}

	Register(p)

	return p
}

func (a *AppleProvider) GetProviderName() string {
	return "apple"
}

func (a *AppleProvider) VerifyToken(ctx context.Context, idToken string) (*OAuthUser, error) {
	token, _, err := new(jwt.Parser).ParseUnverified(idToken, jwt.MapClaims{})

	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	kid, ok := token.Header["kid"].(string)
	if !ok {
		return nil, fmt.Errorf("missing kid in token header")
	}

	publicKey, err := a.getPublicKey(ctx, kid)
	if err != nil {
		return nil, fmt.Errorf("failed to get public key %w", err)
	}

	verifiedToken, err := jwt.Parse(idToken, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return publicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))

	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	claims, ok := verifiedToken.Claims.(jwt.MapClaims)
	if !ok || !verifiedToken.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	iss, _ := claims["iss"].(string)
	if iss != "https://appleid.apple.com" {
		return nil, fmt.Errorf("invalid issuer: %s", iss)
	}

	aud, _ := claims["aud"].(string)
	if aud != a.ClientID {
		return nil, fmt.Errorf("invalid audience: %s", aud)
	}

	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)

	if sub == "" {
		return nil, fmt.Errorf("missing subject in token")
	}

	return &OAuthUser{
		ProviderID: sub,
		Email:      email,
		Name:       "",
		AvatarURL:  "",
		Provider:   "apple",
		RawData:    claims,
	}, nil
}

func (a *AppleProvider) getPublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	a.keysMu.RLock()
	if time.Now().Before(a.keysExp) {
		if key, ok := a.keys[kid]; ok {
			a.keysMu.RUnlock()
			return key, nil
		}
	}
	a.keysMu.RUnlock()

	if err := a.fetchPublicKeys(ctx); err != nil {
		return nil, err
	}

	a.keysMu.RLock()
	defer a.keysMu.RUnlock()

	if key, ok := a.keys[kid]; ok {
		return key, nil
	}

	return nil, fmt.Errorf("public key not found for kid: %s", kid)
}

func (a *AppleProvider) fetchPublicKeys(ctx context.Context) error {
	const appleKeysURL = "https://appleid.apple.com/auth/keys"

	req, err := http.NewRequestWithContext(ctx, "GET", appleKeysURL, nil)

	if err != nil {
		return err
	}

	client := &http.Client{Timeout: 10 * time.Second}

	resp, err := client.Do(req)

	if err != nil {
		return fmt.Errorf("failed to fetch apple keys: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch apple keys: status %d", resp.StatusCode)
	}

	var keysResp appleKeysResponse
	if err := json.NewDecoder(resp.Body).Decode(&keysResp); err != nil {
		return fmt.Errorf("failed to decode apple keys: %w", err)
	}

	a.keysMu.Lock()
	defer a.keysMu.Unlock()

	a.keys = make(map[string]*rsa.PublicKey)

	for _, key := range keysResp.Keys {
		if key.Kty != "RSA" {
			continue
		}

		publicKey, err := parseRSAPublicKey(key.N, key.E)

		if err != nil {
			continue
		}

		a.keys[key.Kid] = publicKey
	}

	a.keysExp = time.Now().Add(1 * time.Hour)

	return nil
}
