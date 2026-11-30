package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

type cachedToken struct {
	body      []byte
	ctype     string
	expiresAt time.Time
}

// RegistryHandler proxies OCI Distribution / Docker Registry v2 requests.
type RegistryHandler struct {
	tm *TransportManager

	mu               sync.RWMutex
	discoveredRealms map[string]string
	tokenCache       map[string]cachedToken
}

func NewRegistryHandler(tm *TransportManager) *RegistryHandler {
	return &RegistryHandler{
		tm:               tm,
		discoveredRealms: make(map[string]string),
		tokenCache:       make(map[string]cachedToken),
	}
}

func (h *RegistryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot, stats *middleware.Stats) {
	if r.URL.Path == "/" {
		writeRegistryLanding(w, r, binding, snap)
		return
	}

	if r.URL.Path == "/v2/auth" {
		h.handleAuth(w, r, binding, snap, stats)
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/v2") {
		http.Error(w, "Not found: OCI registry proxy expects /v2/ endpoints", http.StatusNotFound)
		return
	}

	targetPath := normalizeRegistryPath(r.URL.Path, binding.DefaultNamespace)
	if repo := extractRegistryRepo(targetPath); repo != "" {
		if ok, reason := middleware.CheckRepoACL(repo, snap); !ok {
			stats.BlockedACL.Add(1)
			writeRegistryError(w, http.StatusForbidden, "DENIED", reason)
			return
		}
	}

	upstreamBase := strings.TrimRight(binding.Upstream, "/")
	targetURL := upstreamBase + targetPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	reqHeaders := make(http.Header)
	stripRequestForwardHeaders(reqHeaders, r.Header)

	var resp *http.Response
	var err error

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		// Follow CDN/S3/R2 blob redirects server-side so blocked clients don't hit upstream storage directly.
		resp, err = doFollowingRedirects(r.Context(), h.tm.StreamClient(), r.Method, targetURL, reqHeaders, 8, nil)
	} else {
		var body io.ReadCloser
		if r.Body != nil {
			body = r.Body
		}
		upReq, reqErr := http.NewRequestWithContext(r.Context(), r.Method, targetURL, body)
		if reqErr != nil {
			stats.UpstreamError.Add(1)
			writeRegistryError(w, http.StatusBadGateway, "UPSTREAM_ERROR", reqErr.Error())
			return
		}
		upReq.Header = reqHeaders
		if r.ContentLength >= 0 {
			upReq.ContentLength = r.ContentLength
		}
		resp, err = h.tm.StreamClient().Do(upReq)
	}

	if err != nil {
		stats.UpstreamError.Add(1)
		writeRegistryError(w, http.StatusBadGateway, "UPSTREAM_ERROR", err.Error())
		return
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)

	// Rewrite WWW-Authenticate Bearer realm to route token exchange through this proxy's /v2/auth.
	if wwwAuth := resp.Header.Get("WWW-Authenticate"); wwwAuth != "" {
		rewritten, upstreamRealm := h.rewriteWWWAuthenticate(wwwAuth, r, binding)
		if upstreamRealm != "" {
			h.rememberRealm(binding.ID, upstreamRealm)
		}
		w.Header().Set("WWW-Authenticate", rewritten)
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

func (h *RegistryHandler) handleAuth(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot, stats *middleware.Stats) {
	q := r.URL.Query()

	// Normalize scope=repository:nginx:pull -> scope=repository:library/nginx:pull when default_namespace is configured.
	if binding.DefaultNamespace != "" {
		scopes := q["scope"]
		for i, sc := range scopes {
			scopes[i] = normalizeScope(sc, binding.DefaultNamespace)
		}
		if len(scopes) > 0 {
			q["scope"] = scopes
		}
	}

	// Enforce Repo ACL on token requests too.
	for _, sc := range q["scope"] {
		if repo := extractRepoFromScope(sc); repo != "" {
			if ok, reason := middleware.CheckRepoACL(repo, snap); !ok {
				stats.BlockedACL.Add(1)
				writeRegistryError(w, http.StatusForbidden, "DENIED", reason)
				return
			}
		}
	}

	realm := h.resolveAuthRealm(binding)
	if realm == "" {
		stats.UpstreamError.Add(1)
		writeRegistryError(w, http.StatusBadGateway, "AUTH_REALM_MISSING", "unable to determine upstream auth realm")
		return
	}

	if q.Get("service") == "" && binding.AuthService != "" {
		q.Set("service", binding.AuthService)
	}

	authHeader := r.Header.Get("Authorization")
	useCreds := authHeader == "" &&
		strings.Contains(strings.ToLower(binding.Upstream), "docker.io") &&
		snap.Config.Upstream.DockerHub.Username != "" &&
		snap.Config.Upstream.DockerHub.Password != ""

	cacheKey := buildTokenCacheKey(binding.ID, realm, q.Encode(), authHeader, useCreds)
	if cached, ok := h.getCachedToken(cacheKey); ok {
		if cached.ctype != "" {
			w.Header().Set("Content-Type", cached.ctype)
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cached.body)
		return
	}

	targetURL := realm
	if encoded := q.Encode(); encoded != "" {
		if strings.Contains(targetURL, "?") {
			targetURL += "&" + encoded
		} else {
			targetURL += "?" + encoded
		}
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		stats.UpstreamError.Add(1)
		writeRegistryError(w, http.StatusBadGateway, "AUTH_REQUEST_ERROR", err.Error())
		return
	}
	if authHeader != "" {
		upReq.Header.Set("Authorization", authHeader)
	} else if useCreds {
		upReq.SetBasicAuth(snap.Config.Upstream.DockerHub.Username, snap.Config.Upstream.DockerHub.Password)
	}
	if ua := r.Header.Get("User-Agent"); ua != "" {
		upReq.Header.Set("User-Agent", ua)
	}
	upReq.Header.Set("Accept", "application/json")

	resp, err := h.tm.MetaClient().Do(upReq)
	if err != nil {
		stats.UpstreamError.Add(1)
		writeRegistryError(w, http.StatusBadGateway, "AUTH_UPSTREAM_ERROR", err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		stats.UpstreamError.Add(1)
		writeRegistryError(w, http.StatusBadGateway, "AUTH_READ_ERROR", err.Error())
		return
	}

	if resp.StatusCode == http.StatusOK && snap.TokenCacheTTL > 0 {
		ttl := snap.TokenCacheTTL
		var tok struct {
			ExpiresIn int `json:"expires_in"`
		}
		if json.Unmarshal(body, &tok) == nil && tok.ExpiresIn > 30 {
			candidate := time.Duration(tok.ExpiresIn-15) * time.Second
			if candidate < ttl {
				ttl = candidate
			}
		}
		h.putCachedToken(cacheKey, body, resp.Header.Get("Content-Type"), ttl)
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func (h *RegistryHandler) rememberRealm(bindingID, realm string) {
	h.mu.Lock()
	h.discoveredRealms[bindingID] = realm
	h.mu.Unlock()
}

func (h *RegistryHandler) resolveAuthRealm(binding config.DomainBinding) string {
	h.mu.RLock()
	discovered := h.discoveredRealms[binding.ID]
	h.mu.RUnlock()
	if discovered != "" {
		return discovered
	}
	if binding.AuthRealm != "" {
		return binding.AuthRealm
	}
	return strings.TrimRight(binding.Upstream, "/") + "/v2/token"
}

func (h *RegistryHandler) getCachedToken(key string) (cachedToken, bool) {
	now := time.Now()
	h.mu.RLock()
	entry, ok := h.tokenCache[key]
	h.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return cachedToken{}, false
	}
	return entry, true
}

func (h *RegistryHandler) putCachedToken(key string, body []byte, ctype string, ttl time.Duration) {
	now := time.Now()
	h.mu.Lock()
	if len(h.tokenCache) > 1024 {
		for k, v := range h.tokenCache {
			if now.After(v.expiresAt) {
				delete(h.tokenCache, k)
			}
		}
	}
	h.tokenCache[key] = cachedToken{
		body:      body,
		ctype:     ctype,
		expiresAt: now.Add(ttl),
	}
	h.mu.Unlock()
}

var bearerRealmPattern = regexp.MustCompile(`(?i)\brealm="([^"]+)"`)

func (h *RegistryHandler) rewriteWWWAuthenticate(header string, r *http.Request, binding config.DomainBinding) (string, string) {
	m := bearerRealmPattern.FindStringSubmatch(header)
	if len(m) < 2 {
		return header, ""
	}
	upstreamRealm := m[1]
	scheme, host := requestSchemeHost(r)
	proxyRealm := fmt.Sprintf("%s://%s/v2/auth", scheme, host)
	rewritten := bearerRealmPattern.ReplaceAllString(header, fmt.Sprintf(`realm="%s"`, proxyRealm))
	return rewritten, upstreamRealm
}

func normalizeRegistryPath(p, defaultNS string) string {
	if defaultNS == "" || p == "/v2" || p == "/v2/" || !strings.HasPrefix(p, "/v2/") {
		return p
	}
	rest := strings.TrimPrefix(p, "/v2/")
	markers := []string{"/manifests/", "/blobs/", "/tags/", "/referrers/"}
	for _, marker := range markers {
		if idx := strings.Index(rest, marker); idx > 0 {
			repo := rest[:idx]
			if !strings.Contains(repo, "/") {
				return "/v2/" + defaultNS + "/" + rest
			}
			return p
		}
	}
	return p
}

func extractRegistryRepo(p string) string {
	if !strings.HasPrefix(p, "/v2/") {
		return ""
	}
	rest := strings.TrimPrefix(p, "/v2/")
	markers := []string{"/manifests/", "/blobs/", "/tags/", "/referrers/"}
	for _, marker := range markers {
		if idx := strings.Index(rest, marker); idx > 0 {
			return rest[:idx]
		}
	}
	return ""
}

func normalizeScope(scope, defaultNS string) string {
	parts := strings.SplitN(scope, ":", 3)
	if len(parts) != 3 || parts[0] != "repository" {
		return scope
	}
	if !strings.Contains(parts[1], "/") && parts[1] != "" {
		parts[1] = defaultNS + "/" + parts[1]
	}
	return strings.Join(parts, ":")
}

func extractRepoFromScope(scope string) string {
	parts := strings.SplitN(scope, ":", 3)
	if len(parts) >= 2 && parts[0] == "repository" {
		return parts[1]
	}
	return ""
}

func buildTokenCacheKey(bindingID, realm, rawQuery, authHeader string, useCreds bool) string {
	h := sha256.New()
	h.Write([]byte(bindingID))
	h.Write([]byte("|"))
	h.Write([]byte(realm))
	h.Write([]byte("|"))
	h.Write([]byte(rawQuery))
	h.Write([]byte("|"))
	h.Write([]byte(authHeader))
	if useCreds {
		h.Write([]byte("|cfgcreds"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeRegistryError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{
			{
				"code":    code,
				"message": message,
			},
		},
	})
}

func writeRegistryLanding(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot) {
	scheme, host := requestSchemeHost(r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	example := fmt.Sprintf("docker pull %s/owner/image:tag", host)
	if binding.DefaultNamespace != "" {
		example = fmt.Sprintf("docker pull %s/nginx:latest", host)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"service":  "oci-registry-proxy",
		"domain":   host,
		"upstream": binding.Upstream,
		"example":  example,
		"panel":    fmt.Sprintf("%s://%s", scheme, snap.Config.Panel.Domain),
		"hint":     url.PathEscape(binding.ID),
	})
}
