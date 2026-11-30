package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
	"github.com/eallion/proxy/internal/proxy"
)

const secretPlaceholder = "********"

type contextKey string

const authContextKey contextKey = "hub_proxy_auth"

type APIHandler struct {
	store                  *config.Store
	stats                  *middleware.Stats
	tm                     *proxy.TransportManager
	cfAccess               *CFAccessVerifier
	loginLimiter           *middleware.RateLimiter
	totpGuard              *totpReplayGuard
	passkeys               *passkeyChallengeStore
	turnstileVerifyURL     string
	gitReleaseAPIOverrides map[string]string
	dnsResolver            dnsLookupClient
	dnsCacheMu             sync.Mutex
	dnsCache               map[string]dnsCacheEntry
}

func NewAPIHandler(store *config.Store, stats *middleware.Stats, tm *proxy.TransportManager) *APIHandler {
	getClient := func() *http.Client {
		if tm != nil {
			return tm.MetaClient()
		}
		return &http.Client{Timeout: 10 * time.Second}
	}
	return &APIHandler{
		store:        store,
		stats:        stats,
		tm:           tm,
		cfAccess:     NewCFAccessVerifier(getClient),
		loginLimiter: middleware.NewRateLimiter(0.25, 10),
		totpGuard:    newTOTPReplayGuard(),
		passkeys:     newPasskeyChallengeStore(),
		dnsResolver:  net.DefaultResolver,
	}
}

func (a *APIHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/health", a.handleHealth)
	mux.HandleFunc("GET /api/auth/status", a.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", a.requireJSON(a.handleLogin))
	mux.HandleFunc("POST /api/auth/login/2fa", a.requireJSON(a.handleLogin2FA))
	mux.HandleFunc("POST /api/auth/cf-login", a.handleCFLogin)
	mux.HandleFunc("POST /api/auth/passkey/begin", a.handleBeginPasskeyLogin)
	mux.HandleFunc("POST /api/auth/passkey/finish", a.requireJSON(a.handleFinishPasskeyLogin))
	mux.HandleFunc("POST /api/auth/logout", a.handleLogout)

	mux.HandleFunc("GET /api/overview", a.requireAuth(a.handleOverview))
	mux.HandleFunc("GET /api/config", a.requireAuth(a.handleGetConfig))
	mux.HandleFunc("GET /api/config/export", a.requireAuth(a.handleExportConfig))
	mux.HandleFunc("POST /api/config/restore", a.requireAuth(a.handleRestoreConfig))
	mux.HandleFunc("PUT /api/config", a.requireAuth(a.handlePutConfig))
	mux.HandleFunc("PUT /api/panel", a.requireAuth(a.handleUpdatePanel))
	mux.HandleFunc("GET /api/domains/export", a.requireAuth(a.handleExportDomains))
	mux.HandleFunc("GET /api/domains/dns", a.requireAuth(a.handleDomainsDNS))
	mux.HandleFunc("POST /api/domains", a.requireAuth(a.handleAddDomain))
	mux.HandleFunc("PUT /api/domains/{id}", a.requireAuth(a.handleUpdateDomain))
	mux.HandleFunc("DELETE /api/domains/{id}", a.requireAuth(a.handleDeleteDomain))
	mux.HandleFunc("GET /api/git/release", a.requireAuth(a.handleInspectGitRelease))
	mux.HandleFunc("PUT /api/security", a.requireAuth(a.handleUpdateSecurity))
	mux.HandleFunc("POST /api/auth/password", a.requireAuth(a.handleChangePassword))
	mux.HandleFunc("POST /api/auth/2fa/setup", a.requireAuth(a.handle2FASetup))
	mux.HandleFunc("POST /api/auth/2fa/enable", a.requireAuth(a.handle2FAEnable))
	mux.HandleFunc("POST /api/auth/2fa/disable", a.requireAuth(a.handle2FADisable))
	mux.HandleFunc("POST /api/users/me/passkeys/begin", a.requireAuth(a.handleBeginPasskeyReg))
	mux.HandleFunc("POST /api/users/me/passkeys/finish", a.requireAuth(a.handleFinishPasskeyReg))
	mux.HandleFunc("DELETE /api/users/me/passkeys/{id}", a.requireAuth(a.handleDeletePasskey))
	mux.HandleFunc("POST /api/users", a.requireAuth(a.handleAddUser))
	mux.HandleFunc("PUT /api/users/{username}", a.requireAuth(a.handleUpdateUser))
	mux.HandleFunc("DELETE /api/users/{username}", a.requireAuth(a.handleDeleteUser))
}

func (a *APIHandler) requireJSON(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.ContentLength != 0 {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.HasPrefix(ct, "application/json") {
				writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
		}
		next(w, r)
	}
}

func (a *APIHandler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return a.requireJSON(func(w http.ResponseWriter, r *http.Request) {
		snap := a.store.Snapshot()
		info := middleware.ExtractClientInfo(r, snap)
		res := a.authenticateRequest(r, info, snap)
		if !res.Authenticated {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized: authentication required")
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey, res)
		next(w, r.WithContext(ctx))
	})
}

func authFromContext(r *http.Request) authResult {
	if val, ok := r.Context().Value(authContextKey).(authResult); ok {
		return val
	}
	return authResult{}
}

func (a *APIHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"auth_required": true,
	})
}

func (a *APIHandler) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)
	res := a.authenticateRequest(r, info, snap)

	passkeyAvailable := false
	for _, u := range snap.Config.Panel.Users {
		if len(u.Passkeys) > 0 {
			passkeyAvailable = true
			break
		}
	}

	payload := map[string]any{
		"authenticated":     res.Authenticated,
		"panel_domain":      snap.Config.Panel.Domain,
		"turnstile_enabled": snap.Config.Panel.Turnstile.Active(),
		"cf_access_enabled": snap.Config.Panel.CFAccess.Enabled,
		"passkey_available": passkeyAvailable,
	}
	if snap.Config.Panel.Turnstile.Active() {
		payload["turnstile_site_key"] = snap.Config.Panel.Turnstile.SiteKey
	}
	if res.Authenticated {
		payload["username"] = res.User.Username
		payload["cf_access_email"] = res.User.CFAccessEmail
		payload["totp_enabled"] = res.User.TOTPEnabled
		payload["auth_via"] = res.AuthVia
		payload["detected_cf_email"] = res.DetectedCFEmail
	} else {
		payload["cf_access_ready"] = res.DetectedCFEmail != ""
		payload["cf_access_unbound"] = res.CFAccessUnbound
	}
	writeJSON(w, http.StatusOK, payload)
}

func (a *APIHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)

	if !a.loginLimiter.AllowKey(middleware.RateLimitKey(info.IP)) {
		w.Header().Set("Retry-After", "5")
		writeJSONError(w, http.StatusTooManyRequests, "too many login attempts, please try again shortly")
		return
	}

	var body struct {
		Username       string `json:"username"`
		Password       string `json:"password"`
		TOTPCode       string `json:"totp_code"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	if snap.Config.Panel.Turnstile.Active() {
		var client *http.Client
		if a.tm != nil {
			client = a.tm.MetaClient()
		}
		remoteIP := ""
		if info.HasIP {
			remoteIP = info.IP.String()
		}
		if err := VerifyTurnstile(
			r.Context(),
			client,
			a.turnstileVerifyURL,
			snap.Config.Panel.Turnstile.SecretKey,
			body.TurnstileToken,
			remoteIP,
		); err != nil {
			writeJSONError(w, http.StatusForbidden, "Turnstile 人机验证失败: "+err.Error())
			return
		}
	}

	username := strings.TrimSpace(strings.ToLower(body.Username))
	user, exists := snap.UsersByName[username]
	if !exists || !config.VerifyPassword(body.Password, user.PasswordHash) {
		writeJSONError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	if user.TOTPEnabled {
		if strings.TrimSpace(body.TOTPCode) == "" {
			mfaToken, err := issueEphemeralToken(user.Username, "2fa_login", "", snap.Config.Panel.SessionSecret, 5*time.Minute)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "failed to create 2FA challenge")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"authenticated": false,
				"requires_2fa":  true,
				"mfa_token":     mfaToken,
			})
			return
		}
		if !a.totpGuard.VerifyAndConsume(user.Username, user.TOTPSecret, body.TOTPCode, time.Now()) {
			writeJSONError(w, http.StatusUnauthorized, "两步验证码无效或已使用")
			return
		}
	}

	cookieVal, err := issueSessionCookieValue(user.Username, snap.Config.Panel.SessionSecret, time.Now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	setCookieHTTPSAware(w, r, sessionCookieName, cookieVal, int(sessionDuration.Seconds()))
	setCookieHTTPSAware(w, r, cfOptOutCookieName, "", -1)

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":   true,
		"username":        user.Username,
		"cf_access_email": user.CFAccessEmail,
	})
}

func (a *APIHandler) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)
	if !a.loginLimiter.AllowKey(middleware.RateLimitKey(info.IP)) {
		w.Header().Set("Retry-After", "5")
		writeJSONError(w, http.StatusTooManyRequests, "验证尝试过于频繁，请稍后重试")
		return
	}

	var body struct {
		MFAToken string `json:"mfa_token"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	claims, ok := verifyEphemeralToken(body.MFAToken, "2fa_login", snap.Config.Panel.SessionSecret)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
		return
	}

	user, exists := snap.UsersByName[claims.Username]
	if !exists || !user.TOTPEnabled {
		writeJSONError(w, http.StatusUnauthorized, "两步验证状态异常，请重新登录")
		return
	}
	if !a.totpGuard.VerifyAndConsume(user.Username, user.TOTPSecret, body.Code, time.Now()) {
		writeJSONError(w, http.StatusUnauthorized, "两步验证码错误或已使用")
		return
	}

	cookieVal, err := issueSessionCookieValue(user.Username, snap.Config.Panel.SessionSecret, time.Now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	setCookieHTTPSAware(w, r, sessionCookieName, cookieVal, int(sessionDuration.Seconds()))
	setCookieHTTPSAware(w, r, cfOptOutCookieName, "", -1)

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":   true,
		"username":        user.Username,
		"cf_access_email": user.CFAccessEmail,
	})
}

func (a *APIHandler) handleCFLogin(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	if !snap.Config.Panel.CFAccess.Enabled {
		writeJSONError(w, http.StatusBadRequest, "Cloudflare Access authentication is not enabled")
		return
	}
	info := middleware.ExtractClientInfo(r, snap)
	email, err := a.cfAccess.VerifyRequest(r, info, snap)
	if err != nil || email == "" {
		msg := "未检测到有效的 Cloudflare Access 登录凭据"
		if err != nil {
			msg += ": " + err.Error()
		}
		writeJSONError(w, http.StatusUnauthorized, msg)
		return
	}

	user, bound := snap.UsersByCFEmail[email]
	if !bound {
		writeJSONError(w, http.StatusForbidden, "当前 Cloudflare Access 邮箱尚未绑定到任何面板账号，请先使用密码登录后在账号设置中绑定")
		return
	}

	setCookieHTTPSAware(w, r, cfOptOutCookieName, "", -1)
	cookieVal, err := issueSessionCookieValue(user.Username, snap.Config.Panel.SessionSecret, time.Now())
	if err == nil {
		setCookieHTTPSAware(w, r, sessionCookieName, cookieVal, int(sessionDuration.Seconds()))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":   true,
		"username":        user.Username,
		"cf_access_email": user.CFAccessEmail,
	})
}

func (a *APIHandler) handleLogout(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)
	res := a.authenticateRequest(r, info, snap)

	setCookieHTTPSAware(w, r, sessionCookieName, "", -1)
	if res.DetectedCFEmail != "" {
		setCookieHTTPSAware(w, r, cfOptOutCookieName, "1", int(sessionDuration.Seconds()))
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIHandler) handleOverview(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)
	auth := authFromContext(r)

	type domainSummary struct {
		ID               string            `json:"id"`
		Domain           string            `json:"domain"`
		Kind             config.DomainKind `json:"kind"`
		Upstream         string            `json:"upstream"`
		AuthRealm        string            `json:"auth_realm,omitempty"`
		AuthService      string            `json:"auth_service,omitempty"`
		DefaultNamespace string            `json:"default_namespace,omitempty"`
		Enabled          bool              `json:"enabled"`
		Pinned           bool              `json:"pinned,omitempty"`
		AccessMode       config.AccessMode `json:"access_mode"`
		RewriteScripts   bool              `json:"rewrite_scripts,omitempty"`
		RewriteLFS       bool              `json:"rewrite_lfs,omitempty"`
		RewriteXet       bool              `json:"rewrite_xet,omitempty"`
		Notes            string            `json:"notes,omitempty"`
	}

	domains := make([]domainSummary, 0, len(snap.Config.Domains))
	for _, d := range snap.Config.Domains {
		domains = append(domains, domainSummary{
			ID:               d.ID,
			Domain:           d.Domain,
			Kind:             d.Kind,
			Upstream:         d.Upstream,
			AuthRealm:        d.AuthRealm,
			AuthService:      d.AuthService,
			DefaultNamespace: d.DefaultNamespace,
			Enabled:          d.Enabled,
			Pinned:           d.Pinned,
			AccessMode:       d.AccessMode,
			RewriteScripts:   d.RewriteScripts,
			RewriteLFS:       d.RewriteLFS,
			RewriteXet:       d.RewriteXet,
			Notes:            d.Notes,
		})
	}

	passkeys := auth.User.Passkeys
	if passkeys == nil {
		passkeys = []config.PasskeyRecord{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"panel_domain":       snap.Config.Panel.Domain,
		"client_ip":          info.IP.String(),
		"ingress_channel":    info.Channel,
		"authenticated":      true,
		"username":           auth.User.Username,
		"cf_access_email":    auth.User.CFAccessEmail,
		"totp_enabled":       auth.User.TOTPEnabled,
		"passkeys":           passkeys,
		"auth_via":           auth.AuthVia,
		"detected_cf_email":  auth.DetectedCFEmail,
		"stats":              a.stats.Snapshot(),
		"domains":            domains,
		"global_access_mode": snap.Config.Security.AccessMode,
		"rate_limit":         snap.Config.Security.RateLimit.Enabled,
		"connection_limit":   snap.Config.Security.ConnectionLimit.Enabled,
		"download_limit":     snap.Config.Security.DownloadLimit.Enabled,
		"ip_acl_mode":        snap.Config.Security.IPACL.Mode,
		"repo_acl_mode":      snap.Config.Security.RepoACL.Mode,
		"config_persisted":   a.store.Path() != "",
	})
}

func (a *APIHandler) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	sanitized := sanitizeConfigForOutput(snap.Config)
	writeJSON(w, http.StatusOK, map[string]any{
		"config":               sanitized,
		"has_docker_hub_pwd":   snap.Config.Upstream.DockerHub.Password != "",
		"has_turnstile_secret": snap.Config.Panel.Turnstile.SecretKey != "",
		"turnstile_active":     snap.Config.Panel.Turnstile.Active(),
		"config_path":          a.store.Path(),
	})
}

type configUpdatePayload struct {
	Config            config.Config `json:"config"`
	ClearDockerHubPwd bool          `json:"clear_docker_hub_pwd,omitempty"`
}

func (a *APIHandler) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var payload configUpdatePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	cur := a.store.Snapshot().Config
	next := payload.Config

	// Always preserve session secret and stored user credentials (users are managed via /api/users).
	next.Panel.SessionSecret = cur.Panel.SessionSecret
	next.Panel.Users = cur.Panel.Users

	if next.Panel.Turnstile.SiteKey == "" && next.Panel.Turnstile.SecretKey == "" {
		next.Panel.Turnstile = cur.Panel.Turnstile
	} else if next.Panel.Turnstile.SecretKey == "" || next.Panel.Turnstile.SecretKey == secretPlaceholder {
		next.Panel.Turnstile.SecretKey = cur.Panel.Turnstile.SecretKey
	}

	if payload.ClearDockerHubPwd {
		next.Upstream.DockerHub.Password = ""
	} else if next.Upstream.DockerHub.Password == "" || next.Upstream.DockerHub.Password == secretPlaceholder {
		next.Upstream.DockerHub.Password = cur.Upstream.DockerHub.Password
	}

	snap, err := a.store.Update(next)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": sanitizeConfigForOutput(snap.Config),
	})
}

func (a *APIHandler) handleUpdatePanel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain       *string                `json:"domain"`
		ExtraDomains *[]string              `json:"extra_domains"`
		CFAccess     *config.CFAccessConfig `json:"cf_access"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	cfg := a.store.Snapshot().Config
	if body.Domain != nil {
		cfg.Panel.Domain = *body.Domain
	}
	if body.ExtraDomains != nil {
		cfg.Panel.ExtraDomains = *body.ExtraDomains
	}
	if body.CFAccess != nil {
		cfg.Panel.CFAccess = *body.CFAccess
	}

	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"panel": sanitizeConfigForOutput(snap.Config).Panel,
	})
}

func (a *APIHandler) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	var binding config.DomainBinding
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&binding); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	cfg := a.store.Snapshot().Config
	cfg.Domains = append(cfg.Domains, binding)
	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"domains": snap.Config.Domains,
	})
}

func (a *APIHandler) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var binding config.DomainBinding
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&binding); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	if binding.ID == "" {
		binding.ID = id
	}

	cfg := a.store.Snapshot().Config
	found := false
	updated := make([]config.DomainBinding, len(cfg.Domains))
	copy(updated, cfg.Domains)
	for i, d := range updated {
		if d.ID == id {
			updated[i] = binding
			found = true
			break
		}
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "domain binding not found")
		return
	}
	cfg.Domains = updated

	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains": snap.Config.Domains,
	})
}

func (a *APIHandler) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := a.store.Snapshot().Config
	filtered := make([]config.DomainBinding, 0, len(cfg.Domains))
	found := false
	for _, d := range cfg.Domains {
		if d.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, d)
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "domain binding not found")
		return
	}
	cfg.Domains = filtered
	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains": snap.Config.Domains,
	})
}

func (a *APIHandler) handleUpdateSecurity(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Security       config.SecurityConfig `json:"security"`
		TrustedProxies []string              `json:"trusted_proxies,omitempty"`
		InternalCIDRs  []string              `json:"internal_cidrs,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	cfg := a.store.Snapshot().Config
	cfg.Security = payload.Security
	if payload.TrustedProxies != nil {
		cfg.Server.TrustedProxies = payload.TrustedProxies
	}
	if payload.InternalCIDRs != nil {
		cfg.Server.InternalCIDRs = payload.InternalCIDRs
	}

	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"security":        snap.Config.Security,
		"trusted_proxies": snap.Config.Server.TrustedProxies,
		"internal_cidrs":  snap.Config.Server.InternalCIDRs,
	})
}

func (a *APIHandler) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r)
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	// Only require current_password verification when not authenticated solely via Cloudflare Access.
	if auth.AuthVia != "cf_access" && !config.VerifyPassword(body.CurrentPassword, auth.User.PasswordHash) {
		writeJSONError(w, http.StatusUnauthorized, "当前密码不正确")
		return
	}
	newHash, err := config.HashPassword(body.NewPassword)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := a.store.Snapshot().Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	for i := range users {
		if users[i].Username == auth.User.Username {
			users[i].PasswordHash = newHash
			break
		}
	}
	cfg.Panel.Users = users

	if _, err := a.store.Update(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIHandler) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	auth := authFromContext(r)

	secret, err := config.GenerateTOTPSecret()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	uri := config.BuildOTPAuthURI("Hub Proxy", auth.User.Username, secret)
	setupToken, err := issueEphemeralToken(auth.User.Username, "2fa_setup", secret, snap.Config.Panel.SessionSecret, 10*time.Minute)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
		"setup_token": setupToken,
	})
}

func (a *APIHandler) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	auth := authFromContext(r)

	var body struct {
		SetupToken string `json:"setup_token"`
		Code       string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	claims, ok := verifyEphemeralToken(body.SetupToken, "2fa_setup", snap.Config.Panel.SessionSecret)
	if !ok || claims.Username != auth.User.Username || claims.Secret == "" {
		writeJSONError(w, http.StatusBadRequest, "2FA 绑定会话已失效，请重新生成二维码")
		return
	}
	if !a.totpGuard.VerifyAndConsume(auth.User.Username, claims.Secret, body.Code, time.Now()) {
		writeJSONError(w, http.StatusBadRequest, "验证码不正确，请确认手机时间准确后重试")
		return
	}

	cfg := snap.Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	for i := range users {
		if users[i].Username == auth.User.Username {
			users[i].TOTPEnabled = true
			users[i].TOTPSecret = claims.Secret
			break
		}
	}
	cfg.Panel.Users = users

	if _, err := a.store.Update(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": true})
}

func (a *APIHandler) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	auth := authFromContext(r)
	if !auth.User.TOTPEnabled {
		writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
		return
	}

	var body struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	if auth.AuthVia == "session" && !config.VerifyPassword(body.CurrentPassword, auth.User.PasswordHash) {
		writeJSONError(w, http.StatusUnauthorized, "当前密码不正确")
		return
	}
	if !a.totpGuard.VerifyAndConsume(auth.User.Username, auth.User.TOTPSecret, body.Code, time.Now()) {
		writeJSONError(w, http.StatusUnauthorized, "两步验证码无效")
		return
	}

	cfg := snap.Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	for i := range users {
		if users[i].Username == auth.User.Username {
			users[i].TOTPEnabled = false
			users[i].TOTPSecret = ""
			break
		}
	}
	cfg.Panel.Users = users

	if _, err := a.store.Update(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
}

func (a *APIHandler) handleAddUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		CFAccessEmail string `json:"cf_access_email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	hash, err := config.HashPassword(body.Password)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := a.store.Snapshot().Config
	cfg.Panel.Users = append(cfg.Panel.Users, config.PanelUser{
		Username:      body.Username,
		PasswordHash:  hash,
		CFAccessEmail: body.CFAccessEmail,
	})
	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"users": snap.Config.Panel.Users,
	})
}

func (a *APIHandler) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(strings.ToLower(r.PathValue("username")))
	auth := authFromContext(r)
	var body struct {
		NewUsername        string  `json:"new_username"`
		NewPassword        string  `json:"new_password"`
		CFAccessEmail      *string `json:"cf_access_email"`
		ClearCFAccessEmail bool    `json:"clear_cf_access_email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	cfg := a.store.Snapshot().Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	found := false
	nextUsername := target
	for i := range users {
		if users[i].Username != target {
			continue
		}
		found = true
		if nu := strings.TrimSpace(strings.ToLower(body.NewUsername)); nu != "" {
			nextUsername = nu
			users[i].Username = nu
		}
		if body.NewPassword != "" {
			hash, err := config.HashPassword(body.NewPassword)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			users[i].PasswordHash = hash
		}
		if body.ClearCFAccessEmail {
			users[i].CFAccessEmail = ""
		} else if body.CFAccessEmail != nil {
			users[i].CFAccessEmail = strings.TrimSpace(strings.ToLower(*body.CFAccessEmail))
		}
		break
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "user not found")
		return
	}
	cfg.Panel.Users = users

	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if target == auth.User.Username && nextUsername != target && auth.AuthVia == "session" {
		if cookieVal, err := issueSessionCookieValue(nextUsername, snap.Config.Panel.SessionSecret, time.Now()); err == nil {
			setCookieHTTPSAware(w, r, sessionCookieName, cookieVal, int(sessionDuration.Seconds()))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users": snap.Config.Panel.Users,
	})
}

func (a *APIHandler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(strings.ToLower(r.PathValue("username")))
	auth := authFromContext(r)
	if target == auth.User.Username {
		writeJSONError(w, http.StatusBadRequest, "不能删除当前已登录用户")
		return
	}

	cfg := a.store.Snapshot().Config
	filtered := make([]config.PanelUser, 0, len(cfg.Panel.Users))
	found := false
	for _, u := range cfg.Panel.Users {
		if u.Username == target {
			found = true
			continue
		}
		filtered = append(filtered, u)
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "user not found")
		return
	}
	cfg.Panel.Users = filtered

	snap, err := a.store.Update(cfg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users": snap.Config.Panel.Users,
	})
}

func sanitizeConfigForOutput(cfg config.Config) config.Config {
	out := cfg
	if out.Panel.Turnstile.SecretKey != "" {
		out.Panel.Turnstile.SecretKey = secretPlaceholder
	}
	if out.Upstream.DockerHub.Password != "" {
		out.Upstream.DockerHub.Password = secretPlaceholder
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{
		"error": message,
	})
}
