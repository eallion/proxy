package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

const (
	sessionCookieName  = "hub_proxy_session"
	cfOptOutCookieName = "hub_proxy_cf_optout"
	sessionDuration    = 7 * 24 * time.Hour
)

type sessionClaims struct {
	Username string `json:"u"`
	Exp      int64  `json:"exp"`
}

type authResult struct {
	Authenticated   bool
	User            config.PanelUser
	AuthVia         string // "session" | "cf_access"
	DetectedCFEmail string
	CFAccessUnbound bool
}

func (a *APIHandler) authenticateRequest(r *http.Request, info middleware.ClientInfo, snap *config.CompiledSnapshot) authResult {
	var detectedEmail string
	if snap.Config.Panel.CFAccess.Enabled {
		if email, err := a.cfAccess.VerifyRequest(r, info, snap); err == nil && email != "" {
			detectedEmail = email
		}
	}

	// 1. Check valid signed session cookie first.
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if user, ok := verifySessionCookieValue(c.Value, snap); ok {
			return authResult{
				Authenticated:   true,
				User:            user,
				AuthVia:         "session",
				DetectedCFEmail: detectedEmail,
			}
		}
	}

	// 2. Check Cloudflare Access automatic login against bound user accounts unless user opted out.
	if detectedEmail != "" {
		if boundUser, ok := snap.UsersByCFEmail[detectedEmail]; ok {
			optOut := false
			if c, err := r.Cookie(cfOptOutCookieName); err == nil && c.Value == "1" {
				optOut = true
			}
			if !optOut {
				return authResult{
					Authenticated:   true,
					User:            boundUser,
					AuthVia:         "cf_access",
					DetectedCFEmail: detectedEmail,
				}
			}
			return authResult{
				Authenticated:   false,
				DetectedCFEmail: detectedEmail,
			}
		}
		return authResult{
			Authenticated:   false,
			DetectedCFEmail: detectedEmail,
			CFAccessUnbound: true,
		}
	}

	return authResult{}
}

func issueSessionCookieValue(username, secret string, now time.Time) (string, error) {
	payload, err := json.Marshal(sessionClaims{
		Username: username,
		Exp:      now.Add(sessionDuration).Unix(),
	})
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := signSessionPayload(body, secret)
	return body + "." + sig, nil
}

func verifySessionCookieValue(raw string, snap *config.CompiledSnapshot) (config.PanelUser, bool) {
	secret := snap.Config.Panel.SessionSecret
	if secret == "" {
		return config.PanelUser{}, false
	}
	body, sigHex, ok := strings.Cut(raw, ".")
	if !ok || body == "" || sigHex == "" {
		return config.PanelUser{}, false
	}
	wantSig, err := base64.RawURLEncoding.DecodeString(sigHex)
	if err != nil {
		return config.PanelUser{}, false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	if !hmac.Equal(mac.Sum(nil), wantSig) {
		return config.PanelUser{}, false
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return config.PanelUser{}, false
	}
	var claims sessionClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return config.PanelUser{}, false
	}
	if claims.Exp <= time.Now().Unix() {
		return config.PanelUser{}, false
	}
	user, exists := snap.UsersByName[strings.ToLower(claims.Username)]
	if !exists {
		return config.PanelUser{}, false
	}
	return user, true
}

func signSessionPayload(body, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func setCookieHTTPSAware(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isRequestHTTPS(r),
	})
}

func isRequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	if strings.Contains(r.Header.Get("CF-Visitor"), `"https"`) {
		return true
	}
	return false
}

type ephemeralTokenClaims struct {
	Username string `json:"u"`
	Purpose  string `json:"p"`
	Secret   string `json:"s,omitempty"`
	Exp      int64  `json:"exp"`
}

func issueEphemeralToken(username, purpose, secretField, signingSecret string, ttl time.Duration) (string, error) {
	payload, err := json.Marshal(ephemeralTokenClaims{
		Username: username,
		Purpose:  purpose,
		Secret:   secretField,
		Exp:      time.Now().Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := signSessionPayload(body, signingSecret)
	return body + "." + sig, nil
}

func verifyEphemeralToken(raw, expectedPurpose, signingSecret string) (ephemeralTokenClaims, bool) {
	if signingSecret == "" {
		return ephemeralTokenClaims{}, false
	}
	body, sigHex, ok := strings.Cut(raw, ".")
	if !ok || body == "" || sigHex == "" {
		return ephemeralTokenClaims{}, false
	}
	wantSig, err := base64.RawURLEncoding.DecodeString(sigHex)
	if err != nil {
		return ephemeralTokenClaims{}, false
	}
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte(body))
	if !hmac.Equal(mac.Sum(nil), wantSig) {
		return ephemeralTokenClaims{}, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return ephemeralTokenClaims{}, false
	}
	var claims ephemeralTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return ephemeralTokenClaims{}, false
	}
	if claims.Purpose != expectedPurpose || claims.Exp <= time.Now().Unix() {
		return ephemeralTokenClaims{}, false
	}
	return claims, true
}

// totpReplayGuard blocks reusing the same TOTP step twice for the same user.
type totpReplayGuard struct {
	mu       sync.Mutex
	lastStep map[string]int64
}

func newTOTPReplayGuard() *totpReplayGuard {
	return &totpReplayGuard{lastStep: make(map[string]int64)}
}

func (g *totpReplayGuard) VerifyAndConsume(username, secret, code string, now time.Time) bool {
	step, ok := config.ValidateTOTP(secret, code, now)
	if !ok {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if prev, used := g.lastStep[username]; used && step <= prev {
		return false
	}
	g.lastStep[username] = step
	return true
}
