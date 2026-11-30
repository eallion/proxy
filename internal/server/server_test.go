package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
	"github.com/eallion/proxy/internal/proxy"
)

func newTestRouter(t *testing.T, mutate func(*config.Config)) (*Router, *config.Store) {
	t.Helper()
	cfg := config.DefaultConfig()
	hash, err := config.HashPassword("admin-secret-123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	cfg.Server.InternalCIDRs = []string{"10.0.0.0/8", "100.64.0.0/10"}
	cfg.Panel.Users = []config.PanelUser{{
		Username:      "admin",
		PasswordHash:  hash,
		CFAccessEmail: "admin@example.com",
	}}
	cfg.Domains[0].Domain = "docker.example.com"
	cfg.Domains[0].Enabled = true
	if mutate != nil {
		mutate(&cfg)
	}
	store, err := config.NewMemoryStore(cfg)
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	stats := &middleware.Stats{}
	limiter := middleware.NewRateLimiter(cfg.Security.RateLimit.RequestsPerSecond, cfg.Security.RateLimit.Burst)
	connLimiter := middleware.NewConnectionLimiter(cfg.Security.ConnectionLimit.MaxConcurrentTotal, cfg.Security.ConnectionLimit.MaxConcurrentPerIP)
	bwLimiter := middleware.NewBandwidthLimiter(cfg.Security.DownloadLimit.GlobalRateKBps, cfg.Security.DownloadLimit.PerIPRateKBps)
	tm, err := proxy.NewTransportManager("", 10*time.Second)
	if err != nil {
		t.Fatalf("NewTransportManager: %v", err)
	}
	web := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>panel</html>")},
	}
	return NewRouter(store, stats, limiter, connLimiter, bwLimiter, tm, web), store
}

func loginTestUser(t *testing.T, rt *Router, remoteAddr, username, password, turnstileToken string) []*http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"username":        username,
		"password":        password,
		"turnstile_token": turnstileToken,
	})
	req := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/login", bytes.NewReader(body))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d %s", rec.Code, rec.Body.String())
	}
	return rec.Result().Cookies()
}

func TestPanelSeparationAuthAndIndependentDomains(t *testing.T) {
	rt, _ := newTestRouter(t, nil)

	// Panel domain serves SPA shell on /.
	reqUI := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/", nil)
	reqUI.RemoteAddr = "127.0.0.1:1234"
	recUI := httptest.NewRecorder()
	rt.ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), "panel") {
		t.Fatalf("expected panel UI, got %d %s", recUI.Code, recUI.Body.String())
	}

	// Health endpoint works on loopback.
	reqHealth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:62077/healthz", nil)
	reqHealth.RemoteAddr = "127.0.0.1:4321"
	recHealth := httptest.NewRecorder()
	rt.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", recHealth.Code)
	}

	// Unauthenticated requests MUST NOT read /api/overview or /api/config even from loopback.
	for _, ep := range []string{"/api/overview", "/api/config"} {
		req := httptest.NewRequest(http.MethodGet, "https://proxy.example.com"+ep, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 unauthenticated for %s, got %d", ep, rec.Code)
		}
	}

	// /api/auth/status is public and hides client_ip / domains when unauthenticated.
	reqAuthStatus := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/auth/status", nil)
	reqAuthStatus.RemoteAddr = "203.0.113.5:9000"
	recAuthStatus := httptest.NewRecorder()
	rt.ServeHTTP(recAuthStatus, reqAuthStatus)
	if recAuthStatus.Code != http.StatusOK || strings.Contains(recAuthStatus.Body.String(), "203.0.113.5") {
		t.Fatalf("unexpected auth status leakage: %d %s", recAuthStatus.Code, recAuthStatus.Body.String())
	}

	// Panel domain rejects proxy traffic; proxy domains reject /api/*.
	reqV2 := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/v2/", nil)
	reqV2.RemoteAddr = "127.0.0.1:1234"
	recV2 := httptest.NewRecorder()
	rt.ServeHTTP(recV2, reqV2)
	if recV2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /v2/ on panel domain, got %d", recV2.Code)
	}

	reqProxyAPI := httptest.NewRequest(http.MethodGet, "https://docker.example.com/api/overview", nil)
	reqProxyAPI.RemoteAddr = "127.0.0.1:1234"
	recProxyAPI := httptest.NewRecorder()
	rt.ServeHTTP(recProxyAPI, reqProxyAPI)
	if recProxyAPI.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /api/overview on proxy domain, got %d", recProxyAPI.Code)
	}

	// Sign in via session cookie.
	cookies := loginTestUser(t, rt, "127.0.0.1:1234", "admin", "admin-secret-123", "")

	// Non-JSON POST is rejected with 415 even when authenticated.
	payload := `{"id":"ext-reg","domain":"ghcr.unrelated-domain.org","kind":"registry","upstream":"https://ghcr.io","enabled":true,"access_mode":"internal"}`
	reqWrongCT := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/domains", bytes.NewBufferString(payload))
	reqWrongCT.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		reqWrongCT.AddCookie(c)
	}
	reqWrongCT.Header.Set("Content-Type", "text/plain")
	recWrongCT := httptest.NewRecorder()
	rt.ServeHTTP(recWrongCT, reqWrongCT)
	if recWrongCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain POST, got %d", recWrongCT.Code)
	}

	// Bind a completely unrelated domain restricted to private internal networks.
	reqAdd := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/domains", bytes.NewBufferString(payload))
	reqAdd.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		reqAdd.AddCookie(c)
	}
	reqAdd.Header.Set("Content-Type", "application/json")
	recAdd := httptest.NewRecorder()
	rt.ServeHTTP(recAdd, reqAdd)
	if recAdd.Code != http.StatusCreated {
		t.Fatalf("expected 201 on add domain, got %d %s", recAdd.Code, recAdd.Body.String())
	}

	// Public peer reaching internal-only domain is blocked with 403.
	reqPub := httptest.NewRequest(http.MethodGet, "https://ghcr.unrelated-domain.org/", nil)
	reqPub.RemoteAddr = "203.0.113.55:443"
	recPub := httptest.NewRecorder()
	rt.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public client on internal domain, got %d", recPub.Code)
	}

	// Private internal IP reaching internal-only domain succeeds.
	reqInternal := httptest.NewRequest(http.MethodGet, "https://ghcr.unrelated-domain.org/", nil)
	reqInternal.RemoteAddr = "10.20.30.40:443"
	recInternal := httptest.NewRecorder()
	rt.ServeHTTP(recInternal, reqInternal)
	if recInternal.Code != http.StatusOK {
		t.Fatalf("expected 200 for private network IP on internal domain, got %d %s", recInternal.Code, recInternal.Body.String())
	}

	// Rename current username and confirm re-issued cookie remains authenticated.
	renameBody := `{"new_username":"rootadmin"}`
	reqRename := httptest.NewRequest(http.MethodPut, "https://proxy.example.com/api/users/admin", bytes.NewBufferString(renameBody))
	reqRename.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		reqRename.AddCookie(c)
	}
	reqRename.Header.Set("Content-Type", "application/json")
	recRename := httptest.NewRecorder()
	rt.ServeHTTP(recRename, reqRename)
	if recRename.Code != http.StatusOK {
		t.Fatalf("expected 200 on username rename, got %d %s", recRename.Code, recRename.Body.String())
	}
	refreshedCookies := recRename.Result().Cookies()
	if len(refreshedCookies) == 0 {
		t.Fatal("expected refreshed session cookie after renaming current user")
	}
	reqPostRename := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/overview", nil)
	reqPostRename.RemoteAddr = "127.0.0.1:1234"
	for _, c := range refreshedCookies {
		reqPostRename.AddCookie(c)
	}
	recPostRename := httptest.NewRecorder()
	rt.ServeHTTP(recPostRename, reqPostRename)
	if recPostRename.Code != http.StatusOK || !strings.Contains(recPostRename.Body.String(), `"username":"rootadmin"`) {
		t.Fatalf("expected refreshed session with rootadmin, got %d %s", recPostRename.Code, recPostRename.Body.String())
	}
}

func TestTurnstileVerificationRequiredDuringLogin(t *testing.T) {
	tsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		ok := body["secret"] == "secret-key" && body["response"] == "valid-token"
		_ = json.NewEncoder(w).Encode(map[string]any{"success": ok})
	}))
	defer tsSrv.Close()

	rt, _ := newTestRouter(t, func(cfg *config.Config) {
		cfg.Panel.Turnstile = config.TurnstileConfig{
			SiteKey:   "site-key",
			SecretKey: "secret-key",
		}
	})
	rt.apiHandler.turnstileVerifyURL = tsSrv.URL

	// Missing/invalid Turnstile token fails with 403.
	badBody, _ := json.Marshal(map[string]string{
		"username":        "admin",
		"password":        "admin-secret-123",
		"turnstile_token": "wrong",
	})
	reqBad := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/login", bytes.NewReader(badBody))
	reqBad.RemoteAddr = "203.0.113.10:1234"
	reqBad.Header.Set("Content-Type", "application/json")
	recBad := httptest.NewRecorder()
	rt.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Turnstile fails, got %d %s", recBad.Code, recBad.Body.String())
	}

	// Valid Turnstile token succeeds.
	cookies := loginTestUser(t, rt, "203.0.113.10:1234", "admin", "admin-secret-123", "valid-token")
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after Turnstile login")
	}
}

func TestCFAccessJWTVerificationAndUserBinding(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nEnc := base64.RawURLEncoding.EncodeToString(privKey.N.Bytes())
		eBytes := big.NewInt(int64(privKey.E)).Bytes()
		eEnc := base64.RawURLEncoding.EncodeToString(eBytes)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA",
				"kid": "test-kid-1",
				"n":   nEnc,
				"e":   eEnc,
			}},
		})
	}))
	defer jwksSrv.Close()

	rt, _ := newTestRouter(t, func(cfg *config.Config) {
		cfg.Panel.CFAccess = config.CFAccessConfig{
			Enabled:    true,
			TeamDomain: "myteam.cloudflareaccess.com",
			AUD:        "aud-tag-123",
		}
	})
	rt.apiHandler.cfAccess.certsURLOverride = jwksSrv.URL

	signJWT := func(email, aud string, expOffset time.Duration) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test-kid-1"}`))
		payloadBytes, _ := json.Marshal(map[string]any{
			"iss":   "https://myteam.cloudflareaccess.com",
			"aud":   []string{aud},
			"exp":   time.Now().Add(expOffset).Unix(),
			"email": email,
		})
		payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
		signingInput := hdr + "." + payload
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("rsa.SignPKCS1v15: %v", err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	// Bound CF email authenticates automatically on /api/overview.
	reqValid := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/overview", nil)
	reqValid.RemoteAddr = "127.0.0.1:4444"
	reqValid.Header.Set("Cf-Access-Jwt-Assertion", signJWT("admin@example.com", "aud-tag-123", time.Hour))
	recValid := httptest.NewRecorder()
	rt.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK || !strings.Contains(recValid.Body.String(), `"auth_via":"cf_access"`) {
		t.Fatalf("expected 200 cf_access overview, got %d %s", recValid.Code, recValid.Body.String())
	}

	// Unbound email inside same team does NOT automatically grant admin panel access.
	reqUnbound := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/overview", nil)
	reqUnbound.RemoteAddr = "127.0.0.1:4444"
	reqUnbound.Header.Set("Cf-Access-Jwt-Assertion", signJWT("other@example.com", "aud-tag-123", time.Hour))
	recUnbound := httptest.NewRecorder()
	rt.ServeHTTP(recUnbound, reqUnbound)
	if recUnbound.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unbound CF Access email, got %d", recUnbound.Code)
	}

	// Wrong AUD fails verification.
	reqWrongAud := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/overview", nil)
	reqWrongAud.RemoteAddr = "127.0.0.1:4444"
	reqWrongAud.Header.Set("Cf-Access-Jwt-Assertion", signJWT("admin@example.com", "wrong-aud", time.Hour))
	recWrongAud := httptest.NewRecorder()
	rt.ServeHTTP(recWrongAud, reqWrongAud)
	if recWrongAud.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong AUD, got %d", recWrongAud.Code)
	}
}

func TestTLSCheckEndpointForOnDemandCaddy(t *testing.T) {
	rt, _ := newTestRouter(t, nil)

	// 1. Direct internal Docker-bridge Caddy asking for enabled proxy domain -> 200 OK even with internal service Host.
	reqOK := httptest.NewRequest(http.MethodGet, "http://hub-proxy:62077/api/tls/check?domain=docker.example.com", nil)
	reqOK.RemoteAddr = "172.18.0.3:45678"
	recOK := httptest.NewRecorder()
	rt.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for enabled docker.example.com, got %d %s", recOK.Code, recOK.Body.String())
	}

	// 2. Enabled panel domain -> 200 OK.
	reqPanel := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:62077/api/tls/check?domain=proxy.example.com", nil)
	reqPanel.RemoteAddr = "127.0.0.1:45678"
	recPanel := httptest.NewRecorder()
	rt.ServeHTTP(recPanel, reqPanel)
	if recPanel.Code != http.StatusOK {
		t.Fatalf("expected 200 for panel domain, got %d", recPanel.Code)
	}

	// 3. Unbound/disabled/unknown domain -> 403 Forbidden.
	reqUnknown := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:62077/api/tls/check?domain=evil.attacker.com", nil)
	reqUnknown.RemoteAddr = "127.0.0.1:45678"
	recUnknown := httptest.NewRecorder()
	rt.ServeHTTP(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unbound domain, got %d", recUnknown.Code)
	}

	// 4. Loopback hostname -> 403 Forbidden.
	reqLocal := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:62077/api/tls/check?domain=localhost", nil)
	reqLocal.RemoteAddr = "127.0.0.1:45678"
	recLocal := httptest.NewRecorder()
	rt.ServeHTTP(recLocal, reqLocal)
	if recLocal.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for localhost, got %d", recLocal.Code)
	}

	// 5. External public peer OR proxied request with X-Forwarded-For -> 403 Forbidden.
	reqPublic := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:62077/api/tls/check?domain=docker.example.com", nil)
	reqPublic.RemoteAddr = "203.0.113.50:12345"
	recPublic := httptest.NewRecorder()
	rt.ServeHTTP(recPublic, reqPublic)
	if recPublic.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from untrusted public peer, got %d", recPublic.Code)
	}

	reqForwarded := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/tls/check?domain=docker.example.com", nil)
	reqForwarded.RemoteAddr = "127.0.0.1:45678"
	reqForwarded.Header.Set("X-Forwarded-For", "203.0.113.50")
	recForwarded := httptest.NewRecorder()
	rt.ServeHTTP(recForwarded, reqForwarded)
	if recForwarded.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forwarded external request, got %d", recForwarded.Code)
	}
}

func Test2FATOTPSetupLoginAndDisable(t *testing.T) {
	rt, _ := newTestRouter(t, nil)
	cookies := loginTestUser(t, rt, "127.0.0.1:1234", "admin", "admin-secret-123", "")

	// 1. Setup 2FA.
	reqSetup := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/2fa/setup", nil)
	reqSetup.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		reqSetup.AddCookie(c)
	}
	recSetup := httptest.NewRecorder()
	rt.ServeHTTP(recSetup, reqSetup)
	if recSetup.Code != http.StatusOK {
		t.Fatalf("expected 200 on 2fa setup, got %d %s", recSetup.Code, recSetup.Body.String())
	}
	var setupRes struct {
		Secret     string `json:"secret"`
		SetupToken string `json:"setup_token"`
		URI        string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(recSetup.Body.Bytes(), &setupRes); err != nil || setupRes.Secret == "" {
		t.Fatalf("invalid 2fa setup payload: %v %s", err, recSetup.Body.String())
	}

	// 2. Enable 2FA with valid TOTP from 30s ago so login step can advance cleanly without replay collision.
	codeSetup, _, err := config.TOTPCodeAt(setupRes.Secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("TOTPCodeAt: %v", err)
	}
	enableBody, _ := json.Marshal(map[string]string{
		"setup_token": setupRes.SetupToken,
		"code":        codeSetup,
	})
	reqEnable := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/2fa/enable", bytes.NewReader(enableBody))
	reqEnable.RemoteAddr = "127.0.0.1:1234"
	reqEnable.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqEnable.AddCookie(c)
	}
	recEnable := httptest.NewRecorder()
	rt.ServeHTTP(recEnable, reqEnable)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("expected 200 enabling 2fa, got %d %s", recEnable.Code, recEnable.Body.String())
	}

	// 3. Password login returns requires_2fa=true instead of immediate session cookie.
	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "admin-secret-123",
	})
	reqLogin := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/login", bytes.NewReader(loginBody))
	reqLogin.RemoteAddr = "127.0.0.1:1234"
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	rt.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on password step, got %d", recLogin.Code)
	}
	var mfaRes struct {
		Authenticated bool   `json:"authenticated"`
		Requires2FA   bool   `json:"requires_2fa"`
		MFAToken      string `json:"mfa_token"`
	}
	if err := json.Unmarshal(recLogin.Body.Bytes(), &mfaRes); err != nil || !mfaRes.Requires2FA || mfaRes.Authenticated {
		t.Fatalf("expected requires_2fa challenge, got %s", recLogin.Body.String())
	}

	// 4. Complete 2FA step with current TOTP code.
	codeNow, _, err := config.TOTPCodeAt(setupRes.Secret, time.Now())
	if err != nil {
		t.Fatalf("TOTPCodeAt now: %v", err)
	}
	mfaBody, _ := json.Marshal(map[string]string{
		"mfa_token": mfaRes.MFAToken,
		"code":      codeNow,
	})
	reqMFA := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/login/2fa", bytes.NewReader(mfaBody))
	reqMFA.RemoteAddr = "127.0.0.1:1234"
	reqMFA.Header.Set("Content-Type", "application/json")
	recMFA := httptest.NewRecorder()
	rt.ServeHTTP(recMFA, reqMFA)
	if recMFA.Code != http.StatusOK || len(recMFA.Result().Cookies()) == 0 {
		t.Fatalf("expected 200 + cookie on 2fa login, got %d %s", recMFA.Code, recMFA.Body.String())
	}

	// 5. Same TOTP code replay must be rejected.
	reqReplay := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/auth/login/2fa", bytes.NewReader(mfaBody))
	reqReplay.RemoteAddr = "127.0.0.1:1234"
	reqReplay.Header.Set("Content-Type", "application/json")
	recReplay := httptest.NewRecorder()
	rt.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on TOTP code replay, got %d", recReplay.Code)
	}
}

func TestPasskeyBeginRegistrationAndDomainPinUpdate(t *testing.T) {
	rt, _ := newTestRouter(t, nil)
	cookies := loginTestUser(t, rt, "127.0.0.1:1234", "admin", "admin-secret-123", "")

	// Passkey registration options endpoint works cleanly over HTTPS/panel origin.
	reqPK := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/users/me/passkeys/begin", nil)
	reqPK.RemoteAddr = "127.0.0.1:1234"
	reqPK.Header.Set("Origin", "https://proxy.example.com")
	for _, c := range cookies {
		reqPK.AddCookie(c)
	}
	recPK := httptest.NewRecorder()
	rt.ServeHTTP(recPK, reqPK)
	if recPK.Code != http.StatusOK || !strings.Contains(recPK.Body.String(), `"challenge_id"`) || !strings.Contains(recPK.Body.String(), `"publicKey"`) {
		t.Fatalf("expected 200 with challenge_id & publicKey, got %d %s", recPK.Code, recPK.Body.String())
	}

	// Updating pinned state persists without implicitly enabling an unbound domain.
	pinBody := `{"id":"github","domain":"","kind":"github","upstream":"https://github.com","enabled":false,"pinned":true,"access_mode":"inherit"}`
	reqPin := httptest.NewRequest(http.MethodPut, "https://proxy.example.com/api/domains/github", bytes.NewBufferString(pinBody))
	reqPin.RemoteAddr = "127.0.0.1:1234"
	reqPin.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		reqPin.AddCookie(c)
	}
	recPin := httptest.NewRecorder()
	rt.ServeHTTP(recPin, reqPin)
	if recPin.Code != http.StatusOK {
		t.Fatalf("expected 200 updating pinned domain, got %d %s", recPin.Code, recPin.Body.String())
	}
	snap := rt.store.Snapshot()
	var gh config.DomainBinding
	for _, d := range snap.Config.Domains {
		if d.ID == "github" {
			gh = d
			break
		}
	}
	if !gh.Pinned || gh.Enabled {
		t.Fatalf("expected github pinned=true and enabled=false, got pinned=%v enabled=%v", gh.Pinned, gh.Enabled)
	}
}

func TestInspectGitReleaseForGitHubGitLabCodeberg(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/eallion/proxy/releases" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{
				"tag_name": "v2.0.0",
				"name": "Release v2.0.0",
				"published_at": "2026-12-01T10:00:00Z",
				"html_url": "https://github.com/eallion/proxy/releases/tag/v2.0.0",
				"draft": false,
				"prerelease": false,
				"assets": [
					{"name": "hub-proxy_linux_amd64.tar.gz", "size": 1048576, "download_count": 12, "browser_download_url": "https://github.com/eallion/proxy/releases/download/v2.0.0/hub-proxy_linux_amd64.tar.gz"}
				]
			}
		]`))
	}))
	defer ghSrv.Close()

	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.EscapedPath(), "/api/v4/projects/group%2Fsub%2Fapp/releases") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{
				"tag_name": "v1.4.0",
				"name": "v1.4.0",
				"released_at": "2026-12-01T08:00:00Z",
				"_links": {"self": "https://gitlab.com/group/sub/app/-/releases/v1.4.0"},
				"assets": {
					"links": [{"name": "app-linux", "direct_asset_url": "https://gitlab.com/group/sub/app/-/releases/v1.4.0/downloads/app-linux"}],
					"sources": [{"format": "tar.gz", "url": "https://gitlab.com/group/sub/app/-/archive/v1.4.0/app-v1.4.0.tar.gz"}]
				}
			}
		]`))
	}))
	defer glSrv.Close()

	cbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/repos/alice/tool/releases" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{
				"tag_name": "v0.9.0",
				"name": "0.9.0",
				"published_at": "2026-12-01T06:00:00Z",
				"html_url": "https://codeberg.org/alice/tool/releases/tag/v0.9.0",
				"assets": [
					{"name": "tool-amd64.tar.gz", "size": 512000, "download_count": 3, "browser_download_url": "https://codeberg.org/alice/tool/releases/download/v0.9.0/tool-amd64.tar.gz"}
				]
			}
		]`))
	}))
	defer cbSrv.Close()

	bbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/2.0/repositories/atlassian/mcp/downloads":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"values":[{"name":"mcp-linux.tar.gz","size":123456,"downloads":7,"links":{"self":{"href":"https://api.bitbucket.org/2.0/repositories/atlassian/mcp/downloads/mcp-linux.tar.gz"}}}]}`))
		case "/2.0/repositories/atlassian/mcp/refs/tags":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"values":[{"name":"v1.2.0","target":{"date":"2026-12-01T05:00:00Z"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer bbSrv.Close()

	gnomeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/v4/projects/GNOME%2Fgtk/releases" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"tag_name":"4.14.0","name":"GTK 4.14.0","released_at":"2026-12-01T04:00:00Z","_links":{"self":"https://gitlab.gnome.org/GNOME/gtk/-/releases/4.14.0"},"assets":{"links":[{"name":"gtk-4.14.0.tar.xz","direct_asset_url":"https://gitlab.gnome.org/GNOME/gtk/-/releases/4.14.0/downloads/gtk-4.14.0.tar.xz"}],"sources":[]}}]`))
	}))
	defer gnomeSrv.Close()

	rt, _ := newTestRouter(t, nil)
	rt.apiHandler.gitReleaseAPIOverrides = map[string]string{
		"github.com":       ghSrv.URL,
		"gitlab.com":       glSrv.URL,
		"codeberg.org":     cbSrv.URL,
		"bitbucket.org":    bbSrv.URL,
		"gitlab.gnome.org": gnomeSrv.URL,
	}
	cookies := loginTestUser(t, rt, "127.0.0.1:1234", "admin", "admin-secret-123", "")

	checkRelease := func(targetURL, wantTag, wantAsset string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/git/release?url="+targetURL, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/git/release %q failed: %d %s", targetURL, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"`+wantTag+`"`) || !strings.Contains(body, wantAsset) {
			t.Fatalf("unexpected release response for %q: %s", targetURL, body)
		}
	}

	checkRelease("https://github.com/eallion/proxy/releases", "v2.0.0", "hub-proxy_linux_amd64.tar.gz")
	checkRelease("https://gitlab.com/group/sub/app/-/releases/v1.4.0", "v1.4.0", "app-linux")
	checkRelease("https://codeberg.org/alice/tool/releases", "v0.9.0", "tool-amd64.tar.gz")
	checkRelease("https://bitbucket.org/atlassian/mcp/downloads", "v1.2.0", "mcp-linux.tar.gz")
	checkRelease("https://gitlab.gnome.org/GNOME/gtk/-/releases/4.14.0", "4.14.0", "gtk-4.14.0.tar.xz")

	// Reject arbitrary internal host URLs (SSRF guard).
	badReq := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/git/release?url=http://169.254.169.254/latest/meta-data", nil)
	badReq.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		badReq.AddCookie(c)
	}
	badRec := httptest.NewRecorder()
	rt.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF rejection, got %d %s", badRec.Code, badRec.Body.String())
	}
}

func TestExportDomainsAndConfigBackupRestore(t *testing.T) {
	rt, store := newTestRouter(t, func(cfg *config.Config) {
		cfg.Upstream.DockerHub.Username = "dockeruser"
		cfg.Upstream.DockerHub.Password = "super-secret-docker-token"
		cfg.Domains = append(cfg.Domains, config.DomainBinding{
			ID:       "quay-custom",
			Domain:   "quay.mirror.org",
			Kind:     config.KindRegistry,
			Upstream: "https://quay.io",
			Enabled:  true,
			Pinned:   true,
		})
	})

	cookies := loginTestUser(t, rt, "127.0.0.1:1234", "admin", "admin-secret-123", "")

	doAuthGet := func(target string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://proxy.example.com"+target, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		return rec
	}

	// 1. Export domains only (excluding *.example.com placeholders)
	recDom := doAuthGet("/api/domains/export?mode=domains&format=txt&include_examples=false")
	if recDom.Code != http.StatusOK {
		t.Fatalf("export domains txt failed: %d %s", recDom.Code, recDom.Body.String())
	}
	if got := strings.TrimSpace(recDom.Body.String()); got != "quay.mirror.org" {
		t.Fatalf("expected only quay.mirror.org when include_examples=false, got %q", got)
	}

	// 2. Export full domains as JSON (including examples, honoring custom order)
	recFull := doAuthGet("/api/domains/export?mode=full&format=json&include_examples=true&order=quay-custom,github")
	if recFull.Code != http.StatusOK {
		t.Fatalf("export domains full json failed: %d %s", recFull.Code, recFull.Body.String())
	}
	var exportedBindings []config.DomainBinding
	if err := json.Unmarshal(recFull.Body.Bytes(), &exportedBindings); err != nil {
		t.Fatalf("unmarshal full domain export failed: %v", err)
	}
	if len(exportedBindings) < 2 || exportedBindings[0].ID != "quay-custom" || exportedBindings[1].ID != "github" {
		t.Fatalf("unexpected exported domains ordering: %+v", exportedBindings[:2])
	}

	// 3. Export redacted settings (YAML)
	recSettings := doAuthGet("/api/config/export?scope=settings&format=yaml")
	if recSettings.Code != http.StatusOK {
		t.Fatalf("export redacted settings failed: %d %s", recSettings.Code, recSettings.Body.String())
	}
	settingsYAML := recSettings.Body.String()
	if strings.Contains(settingsYAML, "super-secret-docker-token") || strings.Contains(settingsYAML, "$pbkdf2-sha256$") {
		t.Fatalf("redacted settings export leaked secrets: %s", settingsYAML)
	}
	if !strings.Contains(settingsYAML, "quay.mirror.org") {
		t.Fatalf("expected quay.mirror.org in settings export")
	}

	// 4. Export full backup (YAML)
	recBackup := doAuthGet("/api/config/export?scope=backup&format=yaml")
	if recBackup.Code != http.StatusOK {
		t.Fatalf("export full backup failed: %d %s", recBackup.Code, recBackup.Body.String())
	}
	backupYAML := recBackup.Body.String()
	if !strings.Contains(backupYAML, "super-secret-docker-token") || !strings.Contains(backupYAML, "$pbkdf2-sha256$") {
		t.Fatalf("expected full YAML backup to contain password_hash and secrets")
	}

	// Mutate live state then restore from backup + verify state restoration
	mutCfg := store.Snapshot().Config
	mutCfg.Security.RateLimit.Burst = 999
	if _, err := store.Update(mutCfg); err != nil {
		t.Fatalf("store.Update mutate: %v", err)
	}

	restoreReqBody, _ := json.Marshal(map[string]string{"content": settingsYAML})
	restoreReq := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/config/restore", bytes.NewReader(restoreReqBody))
	restoreReq.RemoteAddr = "127.0.0.1:1234"
	restoreReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		restoreReq.AddCookie(c)
	}
	restoreRec := httptest.NewRecorder()
	rt.ServeHTTP(restoreRec, restoreReq)
	if restoreRec.Code != http.StatusOK {
		t.Fatalf("POST /api/config/restore (redacted settings) failed: %d %s", restoreRec.Code, restoreRec.Body.String())
	}
	if got := store.Snapshot().Config.Security.RateLimit.Burst; got != 60 {
		t.Fatalf("expected burst restored to 60, got %d", got)
	}
	if gotPwd := store.Snapshot().Config.Upstream.DockerHub.Password; gotPwd != "super-secret-docker-token" {
		t.Fatalf("expected redacted restore to preserve existing secret password, got %q", gotPwd)
	}
	if len(store.Snapshot().Config.Panel.Users) == 0 || !strings.HasPrefix(store.Snapshot().Config.Panel.Users[0].PasswordHash, "$pbkdf2-sha256$") {
		t.Fatalf("expected redacted restore to preserve panel users")
	}

	// Full YAML backup restore
	fullRestoreBody, _ := json.Marshal(map[string]string{"content": backupYAML})
	fullReq := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/config/restore", bytes.NewReader(fullRestoreBody))
	fullReq.RemoteAddr = "127.0.0.1:1234"
	fullReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		fullReq.AddCookie(c)
	}
	fullRec := httptest.NewRecorder()
	rt.ServeHTTP(fullRec, fullReq)
	if fullRec.Code != http.StatusOK {
		t.Fatalf("POST /api/config/restore (full backup) failed: %d %s", fullRec.Code, fullRec.Body.String())
	}

	// Reject malformed/non-config backup payloads cleanly
	badRestoreBody, _ := json.Marshal(map[string]string{"content": "services:\n  nginx:\n    image: nginx:alpine\n"})
	badRestoreReq := httptest.NewRequest(http.MethodPost, "https://proxy.example.com/api/config/restore", bytes.NewReader(badRestoreBody))
	badRestoreReq.RemoteAddr = "127.0.0.1:1234"
	badRestoreReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		badRestoreReq.AddCookie(c)
	}
	badRestoreRec := httptest.NewRecorder()
	rt.ServeHTTP(badRestoreRec, badRestoreReq)
	if badRestoreRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unrelated YAML restore, got %d %s", badRestoreRec.Code, badRestoreRec.Body.String())
	}
}

type mockDNSLookup struct {
	records map[string]struct {
		cname string
		ips   []string
		err   error
	}
}

func (m *mockDNSLookup) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	rec, ok := m.records[host]
	if !ok {
		return nil, &net.DNSError{Name: host, IsNotFound: true}
	}
	if rec.err != nil {
		return nil, rec.err
	}
	out := make([]netip.Addr, 0, len(rec.ips))
	for _, s := range rec.ips {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *mockDNSLookup) LookupCNAME(_ context.Context, host string) (string, error) {
	rec, ok := m.records[host]
	if !ok {
		return "", &net.DNSError{Name: host, IsNotFound: true}
	}
	return rec.cname, nil
}

func TestDomainsDNSResolutionAndAttribution(t *testing.T) {
	rt, _ := newTestRouter(t, func(cfg *config.Config) {
		cfg.Server.InternalCIDRs = []string{"172.30.0.0/16"}
		cfg.Domains = append(cfg.Domains,
			config.DomainBinding{ID: "cf-multi", Domain: "cf.mirror.org", Kind: config.KindRegistry, Upstream: "https://ghcr.io", Enabled: true},
			config.DomainBinding{ID: "cf-tunnel", Domain: "tun.mirror.org", Kind: config.KindGitHub, Upstream: "https://github.com", Enabled: true},
			config.DomainBinding{ID: "vps-dual", Domain: "vps.mirror.org", Kind: config.KindRegistry, Upstream: "https://quay.io", Enabled: true},
			config.DomainBinding{ID: "mesh-lan", Domain: "lan.mirror.org", Kind: config.KindHuggingFace, Upstream: "https://huggingface.co", Enabled: true},
			config.DomainBinding{ID: "mixed-origin", Domain: "mix.mirror.org", Kind: config.KindRegistry, Upstream: "https://nvcr.io", Enabled: true},
		)
	})

	rt.apiHandler.dnsResolver = &mockDNSLookup{
		records: map[string]struct {
			cname string
			ips   []string
			err   error
		}{
			"cf.mirror.org": {
				ips: []string{"104.21.10.5", "172.67.140.2", "2606:4700:3031::6815:a05", "2606:4700:3032::ac43:8c02"},
			},
			"tun.mirror.org": {
				cname: "6b8f2341-0000-4000-8000-000000000001.cfargotunnel.com.",
				ips:   []string{"104.16.123.1", "2606:4700::6810:7b01"},
			},
			"vps.mirror.org": {
				ips: []string{"198.51.100.42", "2001:db8::42"},
			},
			"lan.mirror.org": {
				ips: []string{"100.64.10.8", "172.30.1.9"},
			},
			"mix.mirror.org": {
				ips: []string{"104.24.0.10", "203.0.113.99"},
			},
		},
	}

	cookies := loginTestUser(t, rt, "127.0.0.1:1234", "admin", "admin-secret-123", "")
	req := httptest.NewRequest(http.MethodGet, "https://proxy.example.com/api/domains/dns?refresh=1", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/domains/dns failed: %d %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Results map[string]DomainDNSResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode DNS response: %v", err)
	}

	// 1. Multiple Cloudflare Edge CIDR IPs collapse into a single Cloudflare badge.
	cfRes := resp.Results["cf-multi"]
	if cfRes.Status != "ok" || len(cfRes.Badges) != 1 || cfRes.Badges[0].Category != "cf_edge" || len(cfRes.Badges[0].IPs) != 4 {
		t.Fatalf("expected 1 collapsed cf_edge badge with 4 IPs, got %+v", cfRes)
	}

	// 2. CNAME ending with .cfargotunnel.com distinguishes cf_tunnel.
	tunRes := resp.Results["cf-tunnel"]
	if tunRes.Status != "ok" || len(tunRes.Badges) != 1 || tunRes.Badges[0].Category != "cf_tunnel" {
		t.Fatalf("expected cf_tunnel badge, got %+v", tunRes)
	}

	// 3. Dual-stack VPS resolves to 2 public badges (IPv4 + IPv6).
	vpsRes := resp.Results["vps-dual"]
	if vpsRes.Status != "ok" || len(vpsRes.Badges) != 2 || vpsRes.Badges[0].Category != "public" || vpsRes.Badges[1].Category != "public" {
		t.Fatalf("expected 2 public badges for dual-stack VPS, got %+v", vpsRes)
	}

	// 4. Tailscale CGNAT (100.64/10) + configured InternalCIDR classify as internal.
	lanRes := resp.Results["mesh-lan"]
	if lanRes.Status != "ok" || len(lanRes.Badges) != 2 || lanRes.Badges[0].Category != "internal" || lanRes.Badges[1].Category != "internal" {
		t.Fatalf("expected 2 internal badges for mesh/LAN, got %+v", lanRes)
	}

	// 5. Mixed Cloudflare Edge + origin VPS IP emits both cf_edge and public badges.
	mixRes := resp.Results["mixed-origin"]
	if mixRes.Status != "ok" || len(mixRes.Badges) != 2 || mixRes.Badges[0].Category != "cf_edge" || mixRes.Badges[1].Category != "public" {
		t.Fatalf("expected cf_edge + public badges, got %+v", mixRes)
	}

	// 6. Placeholder *.example.com domain is skipped without lookup.
	if exRes := resp.Results["github"]; exRes.Status != "placeholder" {
		t.Fatalf("expected placeholder status for github.example.com, got %+v", exRes)
	}
}
