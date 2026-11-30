package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

func isAllowedHFHost(host string) bool {
	h := config.NormalizeHost(host)
	return h == "huggingface.co" ||
		h == "hf.co" ||
		strings.HasSuffix(h, ".hf.co") ||
		strings.HasSuffix(h, ".huggingface.co")
}

func isAllowedHFRedirectHost(u *url.URL) bool {
	h := config.NormalizeHost(u.Host)
	return isAllowedHFHost(h) ||
		strings.HasSuffix(h, ".amazonaws.com") ||
		strings.HasSuffix(h, ".cloudfront.net") ||
		strings.HasSuffix(h, ".r2.cloudflarestorage.com") ||
		strings.HasSuffix(h, ".storage.googleapis.com")
}

// HuggingFaceHandler proxies HF_ENDPOINT mirror traffic, /resolve/ CDN redirects, LFS, and Xet metadata.
type HuggingFaceHandler struct {
	tm *TransportManager
}

func NewHuggingFaceHandler(tm *TransportManager) *HuggingFaceHandler {
	return &HuggingFaceHandler{tm: tm}
}

func (h *HuggingFaceHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot, stats *middleware.Stats) {
	if r.URL.Path == "/" {
		writeHFLanding(w, r, binding, snap)
		return
	}

	targetURL, err := resolveHFTarget(r, binding)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if repo := extractHFRepo(targetURL); repo != "" {
		if ok, reason := middleware.CheckRepoACL(repo, snap); !ok {
			stats.BlockedACL.Add(1)
			http.Error(w, "Forbidden: "+reason, http.StatusForbidden)
			return
		}
	}

	reqHeaders := make(http.Header)
	stripRequestForwardHeaders(reqHeaders, r.Header)

	isXetJSONCandidate := binding.RewriteXet &&
		(r.Method == http.MethodGet || r.Method == http.MethodPost) &&
		(strings.Contains(targetURL.Path, "/xet-read-token/") ||
			(strings.HasPrefix(targetURL.Path, "/api/") && strings.Contains(targetURL.Path, "/tree/")))

	if isXetJSONCandidate {
		reqHeaders.Set("Accept-Encoding", "identity")
	}

	var resp *http.Response
	var preservedHFHeaders http.Header

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		resp, preservedHFHeaders, err = h.doHFWithMetadataHeaders(r, targetURL.String(), reqHeaders)
	} else {
		var body io.ReadCloser
		if r.Body != nil {
			body = r.Body
		}
		upReq, reqErr := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), body)
		if reqErr != nil {
			stats.UpstreamError.Add(1)
			http.Error(w, "Bad Gateway: "+reqErr.Error(), http.StatusBadGateway)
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
		http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)

	// Restore HF metadata headers from intermediate 302 hops if the CDN 200 response omitted them.
	for _, k := range []string{"X-Repo-Commit", "X-Linked-Etag", "X-Linked-Size", "X-Xet-Hash"} {
		if w.Header().Get(k) == "" && preservedHFHeaders != nil {
			if val := preservedHFHeaders.Get(k); val != "" {
				w.Header().Set(k, val)
			}
		}
	}

	if isXetJSONCandidate && resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Encoding") == "" &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		if handled := h.serveRewrittenHFJSON(w, r, resp); handled {
			return
		}
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

// doHFWithMetadataHeaders follows HF CDN/LFS redirects server-side while capturing
// X-Repo-Commit / X-Linked-Etag / X-Linked-Size from the initial redirect response.
func (h *HuggingFaceHandler) doHFWithMetadataHeaders(r *http.Request, targetURL string, headers http.Header) (*http.Response, http.Header, error) {
	preserved := make(http.Header)
	curURL := targetURL
	curHeaders := headers.Clone()
	method := r.Method

	for hop := 0; hop <= 8; hop++ {
		parsedCur, err := url.Parse(curURL)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(r.Context(), method, curURL, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header = curHeaders.Clone()

		resp, err := h.tm.StreamClient().Do(req)
		if err != nil {
			return nil, nil, err
		}

		for _, k := range []string{"X-Repo-Commit", "X-Linked-Etag", "X-Linked-Size", "X-Xet-Hash"} {
			if val := resp.Header.Get(k); val != "" && preserved.Get(k) == "" {
				preserved.Set(k, val)
			}
		}

		if !isRedirectStatus(resp.StatusCode) {
			return resp, preserved, nil
		}

		loc := resp.Header.Get("Location")
		if loc == "" {
			return resp, preserved, nil
		}
		nextParsed, err := parsedCur.Parse(loc)
		if err != nil || !isAllowedHFRedirectHost(nextParsed) {
			return resp, preserved, nil
		}
		_ = resp.Body.Close()

		if !strings.EqualFold(nextParsed.Host, parsedCur.Host) {
			curHeaders.Del("Authorization")
			curHeaders.Del("Cookie")
		}
		if resp.StatusCode == http.StatusSeeOther && method != http.MethodHead {
			method = http.MethodGet
		}
		curURL = nextParsed.String()
	}

	return nil, nil, fmt.Errorf("too many Hugging Face upstream redirects")
}

func (h *HuggingFaceHandler) serveRewrittenHFJSON(w http.ResponseWriter, r *http.Request, resp *http.Response) bool {
	const maxJSON = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSON))
	if err != nil {
		return false
	}

	scheme, host := requestSchemeHost(r)
	proxyRoot := fmt.Sprintf("%s://%s", scheme, host)

	body := string(raw)
	body = strings.ReplaceAll(body, "https://huggingface.co", proxyRoot)
	for _, xetHost := range []string{
		"cas-server.xethub.hf.co",
		"cas-server.xethub-eu.hf.co",
		"cas-bridge.xethub.hf.co",
		"cas-bridge-direct.xethub.hf.co",
		"transfer.xethub.hf.co",
		"transfer.xethub-eu.hf.co",
	} {
		body = strings.ReplaceAll(body, "https://"+xetHost, proxyRoot+"/_hf_host/"+xetHost)
	}

	out := []byte(body)
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
	return true
}

func resolveHFTarget(r *http.Request, binding config.DomainBinding) (*url.URL, error) {
	reqURI := r.URL.RequestURI()
	trimmed := strings.TrimPrefix(reqURI, "/")

	// Handle /_hf_host/<host>/<rest>
	if strings.HasPrefix(trimmed, "_hf_host/") {
		rest := strings.TrimPrefix(trimmed, "_hf_host/")
		host, pathPart, hasSlash := strings.Cut(rest, "/")
		if !isAllowedHFHost(host) {
			return nil, fmt.Errorf("disallowed Hugging Face host %q", host)
		}
		target := "https://" + host + "/"
		if hasSlash {
			target += pathPart
		}
		return url.Parse(target)
	}

	// Normalize Nginx merge_slashes collapsed https:/ prefix if client prefixed full URL.
	switch {
	case strings.HasPrefix(trimmed, "https:/") && !strings.HasPrefix(trimmed, "https://"):
		trimmed = "https://" + strings.TrimPrefix(trimmed, "https:/")
	case strings.HasPrefix(trimmed, "http:/") && !strings.HasPrefix(trimmed, "http://"):
		trimmed = "https://" + strings.TrimPrefix(trimmed, "http:/")
	case strings.HasPrefix(trimmed, "http://"):
		trimmed = "https://" + strings.TrimPrefix(trimmed, "http://")
	}

	if strings.HasPrefix(trimmed, "https://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid Hugging Face URL")
		}
		if !isAllowedHFHost(u.Host) {
			return nil, fmt.Errorf("disallowed Hugging Face host %q", u.Host)
		}
		return u, nil
	}

	upstreamBase := strings.TrimRight(binding.Upstream, "/")
	if upstreamBase == "" {
		upstreamBase = "https://huggingface.co"
	}
	return url.Parse(upstreamBase + reqURI)
}

func extractHFRepo(u *url.URL) string {
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 {
		return ""
	}
	// /api/models/<owner>/<repo>/... or /api/datasets/<owner>/<repo>/...
	if parts[0] == "api" && len(parts) >= 4 && (parts[1] == "models" || parts[1] == "datasets" || parts[1] == "spaces") {
		return parts[2] + "/" + parts[3]
	}
	// /datasets/<owner>/<repo>/resolve/... or /spaces/<owner>/<repo>/resolve/...
	if (parts[0] == "datasets" || parts[0] == "spaces") && len(parts) >= 3 {
		return parts[1] + "/" + parts[2]
	}
	// /<owner>/<repo>/resolve/...
	if len(parts) >= 3 && parts[2] == "resolve" {
		return parts[0] + "/" + parts[1]
	}
	return ""
}

func writeHFLanding(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot) {
	scheme, host := requestSchemeHost(r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"service":  "huggingface-proxy",
		"domain":   host,
		"upstream": binding.Upstream,
		"env_usage": map[string]string{
			"HF_ENDPOINT":         fmt.Sprintf("%s://%s", scheme, host),
			"HF_HUB_DISABLE_XET":  "1 (recommended fallback if client Xet fails)",
		},
		"panel": fmt.Sprintf("%s://%s", scheme, snap.Config.Panel.Domain),
	})
}
