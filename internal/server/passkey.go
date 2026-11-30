package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type passkeyChallenge struct {
	session   webauthn.SessionData
	username  string
	expiresAt time.Time
}

type passkeyChallengeStore struct {
	mu    sync.Mutex
	items map[string]passkeyChallenge
}

func newPasskeyChallengeStore() *passkeyChallengeStore {
	return &passkeyChallengeStore{
		items: make(map[string]passkeyChallenge),
	}
}

func (s *passkeyChallengeStore) Put(username string, session webauthn.SessionData) (string, error) {
	id, err := config.RandomHex(24)
	if err != nil {
		return "", err
	}
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.items {
		if now.After(v.expiresAt) {
			delete(s.items, k)
		}
	}
	s.items[id] = passkeyChallenge{
		session:   session,
		username:  username,
		expiresAt: now.Add(5 * time.Minute),
	}
	s.mu.Unlock()
	return id, nil
}

func (s *passkeyChallengeStore) Consume(id string) (passkeyChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.items[id]
	if !ok {
		return passkeyChallenge{}, false
	}
	delete(s.items, id)
	if time.Now().After(ch.expiresAt) {
		return passkeyChallenge{}, false
	}
	return ch, true
}

type webAuthnUser struct {
	id          []byte
	name        string
	credentials []webauthn.Credential
}

func (u webAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u webAuthnUser) WebAuthnName() string                       { return u.name }
func (u webAuthnUser) WebAuthnDisplayName() string                { return u.name }
func (u webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func toWebAuthnUser(u config.PanelUser) (webAuthnUser, error) {
	idBytes := []byte(u.WebAuthnID)
	if len(idBytes) == 0 {
		idBytes = []byte(u.Username)
	}
	creds := make([]webauthn.Credential, 0, len(u.Passkeys))
	for _, rec := range u.Passkeys {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(rec.CredentialJSON), &c); err == nil {
			creds = append(creds, c)
		}
	}
	return webAuthnUser{
		id:          idBytes,
		name:        u.Username,
		credentials: creds,
	}, nil
}

func webAuthnForRequest(r *http.Request, snap *config.CompiledSnapshot) (*webauthn.WebAuthn, error) {
	hostHeader := r.Host
	if hostHeader == "" {
		hostHeader = r.Header.Get("X-Forwarded-Host")
	}
	rpID := config.NormalizeHost(hostHeader)
	origins := make([]string, 0, 2)

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if u, err := url.Parse(origin); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
			originHost := config.NormalizeHost(u.Host)
			if _, ok := snap.PanelHosts[originHost]; ok {
				rpID = originHost
				origins = append(origins, u.Scheme+"://"+u.Host)
			}
		}
	}

	if _, ok := snap.PanelHosts[rpID]; !ok {
		rpID = snap.Config.Panel.Domain
	}

	if len(origins) == 0 {
		scheme := "https"
		if !isRequestHTTPS(r) {
			scheme = "http"
		}
		if hostHeader != "" && strings.EqualFold(config.NormalizeHost(hostHeader), rpID) {
			origins = append(origins, scheme+"://"+strings.TrimSpace(hostHeader))
		} else {
			origins = append(origins, scheme+"://"+rpID)
		}
	}

	return webauthn.New(&webauthn.Config{
		RPDisplayName: "Hub Proxy",
		RPID:          rpID,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func (a *APIHandler) handleBeginPasskeyReg(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	auth := authFromContext(r)
	wn, err := webAuthnForRequest(r, snap)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "WebAuthn 初始化失败: "+err.Error())
		return
	}

	wu, err := toWebAuthnUser(auth.User)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	exclude := make([]protocol.CredentialDescriptor, 0, len(wu.credentials))
	for _, c := range wu.credentials {
		exclude = append(exclude, c.Descriptor())
	}

	options, session, err := wn.BeginRegistration(
		wu,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "生成 Passkey 注册参数失败: "+err.Error())
		return
	}

	challengeID, err := a.passkeys.Put(auth.User.Username, *session)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"publicKey":    options.Response,
	})
}

func (a *APIHandler) handleFinishPasskeyReg(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	auth := authFromContext(r)
	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge_id"))
	label := strings.TrimSpace(r.URL.Query().Get("name"))
	if label == "" {
		label = "Passkey " + time.Now().Format("2006-01-02 15:04")
	}

	ch, ok := a.passkeys.Consume(challengeID)
	if !ok || ch.username != auth.User.Username {
		writeJSONError(w, http.StatusBadRequest, "Passkey 注册会话已过期或无效")
		return
	}

	wn, err := webAuthnForRequest(r, snap)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	wu, err := toWebAuthnUser(auth.User)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	cred, err := wn.FinishRegistration(wu, ch.session, r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Passkey 注册校验失败: "+err.Error())
		return
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rec := config.PasskeyRecord{
		ID:             base64.RawURLEncoding.EncodeToString(cred.ID),
		Name:           label,
		CreatedAt:      time.Now().Unix(),
		CredentialJSON: string(credJSON),
	}

	cfg := a.store.Snapshot().Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	var updatedPasskeys []config.PasskeyRecord
	for i := range users {
		if users[i].Username == auth.User.Username {
			pks := append([]config.PasskeyRecord{}, users[i].Passkeys...)
			pks = append(pks, rec)
			users[i].Passkeys = pks
			updatedPasskeys = pks
			break
		}
	}
	cfg.Panel.Users = users

	if _, err := a.store.Update(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"passkey":  rec,
		"passkeys": updatedPasskeys,
	})
}

func (a *APIHandler) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	auth := authFromContext(r)

	cfg := a.store.Snapshot().Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	found := false
	var remaining []config.PasskeyRecord
	for i := range users {
		if users[i].Username != auth.User.Username {
			continue
		}
		filtered := make([]config.PasskeyRecord, 0, len(users[i].Passkeys))
		for _, pk := range users[i].Passkeys {
			if pk.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, pk)
		}
		users[i].Passkeys = filtered
		remaining = filtered
		break
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "Passkey 不存在")
		return
	}
	cfg.Panel.Users = users

	if _, err := a.store.Update(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"passkeys": remaining,
	})
}

func (a *APIHandler) handleBeginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)
	if !a.loginLimiter.AllowKey(middleware.RateLimitKey(info.IP)) {
		w.Header().Set("Retry-After", "5")
		writeJSONError(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后重试")
		return
	}

	wn, err := webAuthnForRequest(r, snap)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	options, session, err := wn.BeginDiscoverableLogin()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "初始化 Passkey 登录失败: "+err.Error())
		return
	}

	challengeID, err := a.passkeys.Put("", *session)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"publicKey":    options.Response,
	})
}

func (a *APIHandler) handleFinishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)
	if !a.loginLimiter.AllowKey(middleware.RateLimitKey(info.IP)) {
		w.Header().Set("Retry-After", "5")
		writeJSONError(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后重试")
		return
	}

	challengeID := strings.TrimSpace(r.URL.Query().Get("challenge_id"))
	ch, ok := a.passkeys.Consume(challengeID)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Passkey 登录请求已过期，请重试")
		return
	}

	wn, err := webAuthnForRequest(r, snap)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var matchedPanelUser config.PanelUser
	cred, err := wn.FinishDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		for _, u := range snap.Config.Panel.Users {
			wu, wErr := toWebAuthnUser(u)
			if wErr != nil {
				continue
			}
			if len(userHandle) > 0 && bytes.Equal(wu.id, userHandle) {
				matchedPanelUser = u
				return wu, nil
			}
			for _, uc := range wu.credentials {
				if bytes.Equal(uc.ID, rawID) {
					matchedPanelUser = u
					return wu, nil
				}
			}
		}
		return nil, fmt.Errorf("passkey user not found")
	}, ch.session, r)
	if err != nil || matchedPanelUser.Username == "" {
		writeJSONError(w, http.StatusUnauthorized, "Passkey 验证失败")
		return
	}

	// Persist updated credential sign counter / backup flags when changed.
	if cred != nil {
		a.updatePasskeyCounter(matchedPanelUser.Username, *cred)
	}

	cookieVal, err := issueSessionCookieValue(matchedPanelUser.Username, snap.Config.Panel.SessionSecret, time.Now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	setCookieHTTPSAware(w, r, sessionCookieName, cookieVal, int(sessionDuration.Seconds()))
	setCookieHTTPSAware(w, r, cfOptOutCookieName, "", -1)

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      matchedPanelUser.Username,
	})
}

func (a *APIHandler) updatePasskeyCounter(username string, updatedCred webauthn.Credential) {
	cfg := a.store.Snapshot().Config
	users := make([]config.PanelUser, len(cfg.Panel.Users))
	copy(users, cfg.Panel.Users)
	targetID := base64.RawURLEncoding.EncodeToString(updatedCred.ID)
	changed := false
	for i := range users {
		if users[i].Username != username {
			continue
		}
		pks := make([]config.PasskeyRecord, len(users[i].Passkeys))
		copy(pks, users[i].Passkeys)
		for j := range pks {
			if pks[j].ID == targetID {
				if raw, err := json.Marshal(updatedCred); err == nil {
					pks[j].CredentialJSON = string(raw)
					changed = true
				}
				break
			}
		}
		users[i].Passkeys = pks
		break
	}
	if changed {
		cfg.Panel.Users = users
		_, _ = a.store.Update(cfg)
	}
}
