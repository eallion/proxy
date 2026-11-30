package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/eallion/proxy/internal/config"
)

func isExamplePlaceholderDomain(domain string) bool {
	h := config.NormalizeHost(domain)
	return h == "example.com" || strings.HasSuffix(h, ".example.com")
}

func parseBoolQuery(v string) bool {
	s := strings.TrimSpace(strings.ToLower(v))
	return s == "1" || s == "true" || s == "yes"
}

func orderDomainsByIDs(domains []config.DomainBinding, rawOrder string) []config.DomainBinding {
	if strings.TrimSpace(rawOrder) == "" {
		out := make([]config.DomainBinding, len(domains))
		copy(out, domains)
		return out
	}

	byID := make(map[string]config.DomainBinding, len(domains))
	for _, d := range domains {
		byID[d.ID] = d
	}

	seen := make(map[string]struct{}, len(domains))
	out := make([]config.DomainBinding, 0, len(domains))
	for _, part := range strings.Split(rawOrder, ",") {
		id := strings.TrimSpace(part)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		if d, ok := byID[id]; ok {
			out = append(out, d)
			seen[id] = struct{}{}
		}
	}
	for _, d := range domains {
		if _, ok := seen[d.ID]; !ok {
			out = append(out, d)
		}
	}
	return out
}

func (a *APIHandler) handleExportDomains(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	mode := strings.TrimSpace(strings.ToLower(q.Get("mode")))
	if mode == "" {
		mode = "full"
	}
	if mode != "domains" && mode != "full" {
		writeJSONError(w, http.StatusBadRequest, "mode must be 'domains' or 'full'")
		return
	}

	format := strings.TrimSpace(strings.ToLower(q.Get("format")))
	if format == "" {
		if mode == "domains" {
			format = "txt"
		} else {
			format = "yaml"
		}
	}
	includeExamples := parseBoolQuery(q.Get("include_examples"))
	onlyEnabled := parseBoolQuery(q.Get("only_enabled"))

	snap := a.store.Snapshot()
	ordered := orderDomainsByIDs(snap.Config.Domains, q.Get("order"))
	filtered := make([]config.DomainBinding, 0, len(ordered))
	for _, d := range ordered {
		host := config.NormalizeHost(d.Domain)
		if host == "" {
			continue
		}
		if !includeExamples && isExamplePlaceholderDomain(host) {
			continue
		}
		if onlyEnabled && !d.Enabled {
			continue
		}
		d.Domain = host
		filtered = append(filtered, d)
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	var payload []byte
	var contentType string
	var filename string

	if mode == "domains" {
		names := make([]string, 0, len(filtered))
		for _, d := range filtered {
			names = append(names, d.Domain)
		}
		switch format {
		case "txt":
			if len(names) > 0 {
				payload = []byte(strings.Join(names, "\n") + "\n")
			} else {
				payload = []byte{}
			}
			contentType = "text/plain; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-domains-only-%s.txt", stamp)
		case "json":
			var err error
			payload, err = json.MarshalIndent(names, "", "  ")
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			payload = append(payload, '\n')
			contentType = "application/json; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-domains-only-%s.json", stamp)
		case "yaml":
			var err error
			payload, err = yaml.Marshal(map[string][]string{"domains": names})
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			contentType = "application/yaml; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-domains-only-%s.yaml", stamp)
		default:
			writeJSONError(w, http.StatusBadRequest, "format must be 'txt', 'json', or 'yaml'")
			return
		}
	} else {
		switch format {
		case "yaml":
			var err error
			payload, err = yaml.Marshal(map[string][]config.DomainBinding{"domains": filtered})
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			contentType = "application/yaml; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-domains-full-%s.yaml", stamp)
		case "json":
			var err error
			payload, err = json.MarshalIndent(filtered, "", "  ")
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			payload = append(payload, '\n')
			contentType = "application/json; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-domains-full-%s.json", stamp)
		default:
			writeJSONError(w, http.StatusBadRequest, "full domain export supports 'yaml' or 'json' format")
			return
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func redactedConfigForExport(cfg config.Config) config.Config {
	out := sanitizeConfigForOutput(cfg)
	out.Panel.SessionSecret = ""
	users := make([]config.PanelUser, 0, len(out.Panel.Users))
	for _, u := range out.Panel.Users {
		u.PasswordHash = ""
		u.TOTPSecret = ""
		u.WebAuthnID = ""
		if len(u.Passkeys) > 0 {
			pks := make([]config.PasskeyRecord, 0, len(u.Passkeys))
			for _, pk := range u.Passkeys {
				pk.CredentialJSON = ""
				pks = append(pks, pk)
			}
			u.Passkeys = pks
		}
		users = append(users, u)
	}
	out.Panel.Users = users
	return out
}

func (a *APIHandler) handleExportConfig(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := strings.TrimSpace(strings.ToLower(q.Get("scope")))
	if scope == "" {
		scope = "settings"
	}
	if scope != "settings" && scope != "backup" {
		writeJSONError(w, http.StatusBadRequest, "scope must be 'settings' or 'backup'")
		return
	}

	format := strings.TrimSpace(strings.ToLower(q.Get("format")))
	if format == "" {
		format = "yaml"
	}
	if scope == "backup" && format != "yaml" {
		writeJSONError(w, http.StatusBadRequest, "full system backup requires 'yaml' format so credentials and keys are preserved")
		return
	}
	if format != "yaml" && format != "json" {
		writeJSONError(w, http.StatusBadRequest, "format must be 'yaml' or 'json'")
		return
	}

	cfg := a.store.Snapshot().Config
	stamp := time.Now().UTC().Format("20060102-150405")
	var payload []byte
	var err error
	var contentType string
	var filename string

	if scope == "backup" {
		payload, err = yaml.Marshal(&cfg)
		contentType = "application/yaml; charset=utf-8"
		filename = fmt.Sprintf("hub-proxy-backup-%s.yaml", stamp)
	} else {
		redacted := redactedConfigForExport(cfg)
		if format == "json" {
			payload, err = json.MarshalIndent(&redacted, "", "  ")
			if err == nil {
				payload = append(payload, '\n')
			}
			contentType = "application/json; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-settings-%s.json", stamp)
		} else {
			payload, err = yaml.Marshal(&redacted)
			contentType = "application/yaml; charset=utf-8"
			filename = fmt.Sprintf("hub-proxy-settings-%s.yaml", stamp)
		}
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func parseImportedConfig(raw string) (config.Config, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 {
		return config.Config{}, errors.New("备份文件内容为空")
	}

	var cfg config.Config
	if trimmed[0] == '{' {
		var wrapper struct {
			Config *config.Config `json:"config"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err == nil && wrapper.Config != nil {
			cfg = *wrapper.Config
		} else if err := json.Unmarshal(trimmed, &cfg); err != nil {
			return config.Config{}, fmt.Errorf("JSON 解析失败: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(trimmed, &cfg); err != nil {
			return config.Config{}, fmt.Errorf("YAML 解析失败: %w", err)
		}
	}

	if strings.TrimSpace(cfg.Panel.Domain) == "" {
		return config.Config{}, errors.New("配置文件缺少有效的主结构（未找到 panel.domain）")
	}
	return cfg, nil
}

func (a *APIHandler) handleRestoreConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	next, err := parseImportedConfig(body.Content)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	cur := a.store.Snapshot().Config
	auth := authFromContext(r)

	// If restoring a redacted settings export (no password_hash on users), preserve existing accounts & credentials.
	usersPreserved := false
	if len(next.Panel.Users) == 0 {
		next.Panel.Users = cur.Panel.Users
		usersPreserved = true
	} else {
		hasAnyHash := false
		for _, u := range next.Panel.Users {
			if strings.HasPrefix(u.PasswordHash, "$pbkdf2-sha256$") {
				hasAnyHash = true
				break
			}
		}
		if !hasAnyHash {
			next.Panel.Users = cur.Panel.Users
			usersPreserved = true
		}
	}

	if strings.TrimSpace(next.Panel.SessionSecret) == "" {
		next.Panel.SessionSecret = cur.Panel.SessionSecret
	}
	if next.Panel.Turnstile.SiteKey == "" && next.Panel.Turnstile.SecretKey == "" {
		next.Panel.Turnstile = cur.Panel.Turnstile
	} else if (next.Panel.Turnstile.SecretKey == "" || next.Panel.Turnstile.SecretKey == secretPlaceholder) &&
		next.Panel.Turnstile.SiteKey == cur.Panel.Turnstile.SiteKey {
		next.Panel.Turnstile.SecretKey = cur.Panel.Turnstile.SecretKey
	}
	if next.Upstream.DockerHub.Password == secretPlaceholder {
		next.Upstream.DockerHub.Password = cur.Upstream.DockerHub.Password
	}

	snap, err := a.store.Update(next)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Keep the active browser session working if session_secret changed during full backup restore.
	if auth.AuthVia == "session" {
		if _, exists := snap.UsersByName[auth.User.Username]; exists {
			if cookieVal, err := issueSessionCookieValue(auth.User.Username, snap.Config.Panel.SessionSecret, time.Now()); err == nil {
				setCookieHTTPSAware(w, r, sessionCookieName, cookieVal, int(sessionDuration.Seconds()))
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"config":          sanitizeConfigForOutput(snap.Config),
		"users_preserved": usersPreserved,
		"domains_count":   len(snap.Config.Domains),
	})
}
