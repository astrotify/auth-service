package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type FacebookProvider struct {
	AppID     string
	AppSecret string
}

type facebookDebugResponse struct {
	Data struct {
		AppID   string `json:"app_id"`
		IsValid bool   `json:"is_valid"`
		UserID  string `json:"user_id"`
	} `json:"data"`
}

type facebookUserResponse struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Picture struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	} `json:"picture"`
}

func NewFacebookProvider(appID string, appSecret string) *FacebookProvider {
	p := &FacebookProvider{
		AppID:     appID,
		AppSecret: appSecret,
	}

	Register(p)

	return p
}

func (f *FacebookProvider) GetProviderName() string {
	return "facebook"
}

func (f *FacebookProvider) VerifyToken(ctx context.Context, accessToken string) (*OAuthUser, error) {
	if err := f.debugToken(ctx, accessToken); err != nil {
		return nil, err
	}

	userInfo, err := f.getUserInfo(ctx, accessToken)
	if err != nil {
		return nil, err
	}

	return userInfo, nil
}

func (f *FacebookProvider) debugToken(ctx context.Context, accessToken string) error {
	url := fmt.Sprintf("https://graph.facebook.com/debug_token?input_token=%s&access_token=%s|%s", accessToken, f.AppID, f.AppSecret)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)

	if err != nil {
		return err
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)

	if err != nil {
		return fmt.Errorf("failed to debug facebook token: %w", err)
	}

	defer resp.Body.Close()

	var debugResp facebookDebugResponse
	if err := json.NewDecoder(resp.Body).Decode(&debugResp); err != nil {
		return fmt.Errorf("failed to decode facebook debug response: %w", err)
	}

	if !debugResp.Data.IsValid {
		return fmt.Errorf("invalid facebook access token")
	}

	if debugResp.Data.AppID != f.AppID {
		return fmt.Errorf("token is not for this app")
	}

	return nil
}

func (f *FacebookProvider) getUserInfo(ctx context.Context, accessToken string) (*OAuthUser, error) {
	url := fmt.Sprintf(
		"https://graph.facebook.com/me?fields=id,name,email,picture.type(large)&access_token=%s",
		accessToken,
	)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)

	if err != nil {
		return nil, err
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to get facebook user info: %w", err)
	}

	defer resp.Body.Close()

	var userResp facebookUserResponse

	if err := json.NewDecoder(resp.Body).Decode(&userResp); err != nil {
		return nil, fmt.Errorf("failed to decode facebook user response: %w", err)
	}

	if userResp.ID == "" {
		return nil, fmt.Errorf("missing user ID in facebook response")
	}

	return &OAuthUser{
		ProviderID: userResp.ID,
		Email:      userResp.Email,
		Name:       userResp.Name,
		AvatarURL:  userResp.Picture.Data.URL,
		Provider:   f.GetProviderName(),
		RawData: map[string]any{
			"id":      userResp.ID,
			"name":    userResp.Name,
			"email":   userResp.Email,
			"picture": userResp.Picture.Data.URL,
		},
	}, nil
}
