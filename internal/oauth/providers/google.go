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

type GoogleProvider struct {
	ClientID string
	keys     map[string]*rsa.PublicKey
	keysMu   sync.RWMutex
	keysExp  time.Time
}

type googleKeysResponse struct {
	Keys []googleKey `json:"keys"`
}

type googleKey struct {
	Kid string `json:"kid"` // Key ID
	Kty string `json:"kty"` // Key type (RSA)
	Alg string `json:"alg"` // Algorithm (RS256)
	Use string `json:"use"` // Usage (sig)
	N   string `json:"n"`   // RSA modulus
	E   string `json:"e"`   // RSA exponent
}

func NewGoogleProvider(clientID string) *GoogleProvider {
	p := &GoogleProvider{
		ClientID: clientID,
		keys:     make(map[string]*rsa.PublicKey),
	}

	Register(p)
	return p
}

func (g *GoogleProvider) GetProviderName() string {
	return "google"
}

func (g *GoogleProvider) VerifyToken(ctx context.Context, idToken string) (*OAuthUser, error) {
	token, _, err := new(jwt.Parser).ParseUnverified(idToken, jwt.MapClaims{})

	if err != nil {
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	kid, ok := token.Header["kid"].(string)

	if !ok {
		return nil, fmt.Errorf("missing kid in token header")
	}

	publicKey, err := g.getPublicKey(ctx, kid)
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
	if iss != "https://accounts.google.com" && iss != "accounts.google.com" {
		return nil, fmt.Errorf("invalid issuer: %s", iss)
	}

	aud, _ := claims["aud"].(string)
	if aud != g.ClientID {
		return nil, fmt.Errorf("invalid audience: %s", aud)
	}

	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	picture, _ := claims["picture"].(string)

	if sub == "" {
		return nil, fmt.Errorf("missing subject in token claims")
	}

	return &OAuthUser{
		ProviderID: sub,
		Email:      email,
		Name:       name,
		AvatarURL:  picture,
		Provider:   g.GetProviderName(),
		RawData:    claims,
	}, nil
}

func (g *GoogleProvider) getPublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	g.keysMu.RLock()

	if time.Now().Before(g.keysExp) {
		if key, ok := g.keys[kid]; ok {
			g.keysMu.RUnlock()
			return key, nil
		}
	}

	g.keysMu.RUnlock()

	if err := g.fetchPublicKeys(ctx); err != nil {
		return nil, err
	}

	g.keysMu.RLock()
	defer g.keysMu.RUnlock()

	key, ok := g.keys[kid]
	if !ok {
		return nil, fmt.Errorf("public key not found for kid: %s", kid)
	}

	return key, nil
}

func (g *GoogleProvider) fetchPublicKeys(ctx context.Context) error {
	const googleKeysURL = "https://www.googleapis.com/oauth2/v3/certs"

	req, err := http.NewRequestWithContext(ctx, "GET", googleKeysURL, nil)
	if err != nil {
		return err
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch google keys: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch google keys: status %d", resp.StatusCode)
	}

	var keysResp googleKeysResponse
	if err := json.NewDecoder(resp.Body).Decode(&keysResp); err != nil {
		return fmt.Errorf("failed to decode google keys: %w", err)
	}

	g.keysMu.Lock()
	defer g.keysMu.Unlock()

	g.keys = make(map[string]*rsa.PublicKey)

	for _, key := range keysResp.Keys {
		if key.Kty != "RSA" {
			continue
		}

		publicKey, err := parseRSAPublicKey(key.N, key.E)

		if err != nil {
			continue
		}

		g.keys[key.Kid] = publicKey
	}

	g.keysExp = time.Now().Add(1 * time.Hour)

	return nil
}
