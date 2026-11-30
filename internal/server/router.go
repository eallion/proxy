package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
	"github.com/eallion/proxy/internal/proxy"
)

// Router dispatches incoming requests strictly by Host header:
// panel domains only serve UI and /api/*, while bound proxy domains only serve their proxy handlers.
type Router struct {
	store       *config.Store
	stats       *middleware.Stats
	limiter     *middleware.RateLimiter
	connLimiter *middleware.ConnectionLimiter
	bwLimiter   *middleware.BandwidthLimiter
	tm          *proxy.TransportManager
	registry    *proxy.RegistryHandler
	github      *proxy.GitHubHandler
	hf          *proxy.HuggingFaceHandler
	apiHandler  *APIHandler
	apiMux      *http.ServeMux
	webDist     fs.FS
}

func NewRouter(
	store *config.Store,
	stats *middleware.Stats,
	limiter *middleware.RateLimiter,
	connLimiter *middleware.ConnectionLimiter,
	bwLimiter *middleware.BandwidthLimiter,
	tm *proxy.TransportManager,
	webDist fs.FS,
) *Router {
	api := NewAPIHandler(store, stats, tm)
	mux := http.NewServeMux()
	api.Register(mux)

	return &Router{
		store:       store,
		stats:       stats,
		limiter:     limiter,
		connLimiter: connLimiter,
		bwLimiter:   bwLimiter,
		tm:          tm,
		registry:    proxy.NewRegistryHandler(tm),
		github:      proxy.NewGitHubHandler(tm),
		hf:          proxy.NewHuggingFaceHandler(tm),
		apiHandler:  api,
		apiMux:      mux,
		webDist:     webDist,
	}
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	snap := rt.store.Snapshot()
	info := middleware.ExtractClientInfo(r, snap)

	if r.URL.Path == "/api/tls/check" {
		rt.serveTLSCheck(w, r, info, snap)
		return
	}

	host := config.NormalizeHost(r.Host)
	if host == "" && info.FromTrusted {
		host = config.NormalizeHost(r.Header.Get("X-Forwarded-Host"))
	}

	// 1. Panel domain: never handles proxy traffic.
	if _, isPanel := snap.PanelHosts[host]; isPanel {
		rt.servePanel(w, r, snap)
		return
	}

	// 2. Proxy domains: strictly separated from panel UI/API.
	binding, ok := snap.DomainByHost[host]
	if !ok || !binding.Enabled {
		writeJSONError(w, http.StatusNotFound, "unknown or disabled proxy host: "+host)
		return
	}

	rt.stats.TotalRequests.Add(1)

	if allowed, reason := middleware.CheckIPACL(info, snap); !allowed {
		rt.stats.BlockedACL.Add(1)
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	if allowed, reason := middleware.CheckAccessMode(info, snap, binding); !allowed {
		rt.stats.BlockedACL.Add(1)
		writeJSONError(w, http.StatusForbidden, reason)
		return
	}

	if !rt.limiter.Allow(info, snap) {
		rt.stats.RateLimited.Add(1)
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	releaseConn, acquired := rt.connLimiter.Acquire(info, snap)
	if !acquired {
		rt.stats.RateLimited.Add(1)
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "concurrent connection limit exceeded")
		return
	}
	rt.stats.ActiveConnections.Add(1)
	defer func() {
		rt.stats.ActiveConnections.Add(-1)
		releaseConn()
	}()

	rt.stats.ProxyRequests.Add(1)

	pw := rt.bwLimiter.WrapResponseWriter(w, r.Context(), info, snap)

	switch binding.Kind {
	case config.KindRegistry:
		rt.registry.ServeHTTP(pw, r, binding, snap, rt.stats)
	case config.KindGitHub:
		rt.github.ServeHTTP(pw, r, binding, snap, rt.stats)
	case config.KindHuggingFace:
		rt.hf.ServeHTTP(pw, r, binding, snap, rt.stats)
	default:
		writeJSONError(w, http.StatusNotFound, "unsupported domain handler")
	}
}

func (rt *Router) servePanel(w http.ResponseWriter, r *http.Request, snap *config.CompiledSnapshot) {
	p := r.URL.Path
	if p == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	// Explicitly refuse proxy traffic on the panel domain.
	if strings.HasPrefix(p, "/v2") || strings.HasPrefix(p, "/https:") || strings.HasPrefix(p, "/http:") {
		writeJSONError(w, http.StatusNotFound, "panel domain does not serve proxy traffic; use a bound proxy domain instead")
		return
	}

	if strings.HasPrefix(p, "/api/") {
		rt.apiMux.ServeHTTP(w, r)
		return
	}

	if rt.webDist == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "hub-proxy-panel",
			"domain":  snap.Config.Panel.Domain,
			"message": "Frontend assets not embedded in this build.",
		})
		return
	}

	cleaned := strings.TrimPrefix(path.Clean(p), "/")
	if cleaned == "" || cleaned == "." {
		cleaned = "index.html"
	}

	if f, err := rt.webDist.Open(cleaned); err == nil {
		stat, statErr := f.Stat()
		_ = f.Close()
		if statErr == nil && !stat.IsDir() {
			if strings.HasPrefix(cleaned, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			http.FileServer(http.FS(rt.webDist)).ServeHTTP(w, r)
			return
		}
	}

	// SPA fallback for client-side routes.
	indexBytes, err := fs.ReadFile(rt.webDist, "index.html")
	if err != nil {
		http.Error(w, "Panel UI index.html missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexBytes)
}

func (rt *Router) serveTLSCheck(
	w http.ResponseWriter,
	r *http.Request,
	info middleware.ClientInfo,
	snap *config.CompiledSnapshot,
) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Only trust direct calls from local / Docker-bridge reverse proxy gateways without external forwarding headers.
	hasForwardedHeaders := r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Real-IP") != "" ||
		r.Header.Get("CF-Connecting-IP") != ""
	if hasForwardedHeaders || (!info.FromTrusted && !info.IP.IsLoopback() && info.Channel != config.AccessInternal) {
		writeJSONError(w, http.StatusForbidden, "tls check is restricted to direct local gateways")
		return
	}

	domain := config.NormalizeHost(r.URL.Query().Get("domain"))
	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "missing domain query parameter")
		return
	}

	if domain == "localhost" || domain == "127.0.0.1" || domain == "::1" {
		writeJSONError(w, http.StatusForbidden, "loopback host is not eligible for ACME certificates")
		return
	}

	if _, isPanel := snap.PanelHosts[domain]; isPanel {
		writeJSON(w, http.StatusOK, map[string]any{"allowed": true, "domain": domain})
		return
	}

	if binding, ok := snap.DomainByHost[domain]; ok && binding.Enabled && binding.Domain != "" {
		writeJSON(w, http.StatusOK, map[string]any{"allowed": true, "domain": domain})
		return
	}

	writeJSONError(w, http.StatusForbidden, "domain is not bound or enabled")
}
