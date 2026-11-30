package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const defaultTurnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

type turnstileRequest struct {
	Secret   string `json:"secret"`
	Response string `json:"response"`
	RemoteIP string `json:"remoteip,omitempty"`
}

type turnstileResponse struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
}

// VerifyTurnstile validates a client cf-turnstile-response token against Cloudflare's siteverify API.
func VerifyTurnstile(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	secret string,
	token string,
	remoteIP string,
) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("missing Turnstile verification token")
	}
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("Turnstile secret key is not configured")
	}
	if endpoint == "" {
		endpoint = defaultTurnstileVerifyURL
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	reqBody, err := json.Marshal(turnstileRequest{
		Secret:   secret,
		Response: strings.TrimSpace(token),
		RemoteIP: strings.TrimSpace(remoteIP),
	})
	if err != nil {
		return fmt.Errorf("encode Turnstile request: %w", err)
	}

	vCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(vCtx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("build Turnstile request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("contact Turnstile verification service: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("read Turnstile response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Turnstile service returned HTTP %d", resp.StatusCode)
	}

	var parsed turnstileResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("decode Turnstile response: %w", err)
	}
	if !parsed.Success {
		if len(parsed.ErrorCodes) > 0 {
			return fmt.Errorf("Turnstile check failed (%s)", strings.Join(parsed.ErrorCodes, ", "))
		}
		return fmt.Errorf("Turnstile verification failed")
	}
	return nil
}
