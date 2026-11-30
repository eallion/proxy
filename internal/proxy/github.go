package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

var allowedGitHubExactHosts = map[string]struct{}{
	"github.com":                         {},
	"www.github.com":                     {},
	"raw.githubusercontent.com":          {},
	"gist.github.com":                    {},
	"gist.githubusercontent.com":         {},
	"api.github.com":                     {},
	"codeload.github.com":                {},
	"objects.githubusercontent.com":      {},
	"release-assets.githubusercontent.com": {},
	"media.githubusercontent.com":        {},
	"github.githubassets.com":            {},
	"avatars.githubusercontent.com":      {},
	"github-releases.githubusercontent.com": {},
	"github-cloud.githubusercontent.com": {},
	"github-cloud.s3.amazonaws.com":      {},
}

var allowedGitLabExactHosts = map[string]struct{}{
	"gitlab.com":                      {},
	"www.gitlab.com":                  {},
	"gitlab-assets.gitlab-static.net": {},
}

var allowedBitbucketExactHosts = map[string]struct{}{
	"bitbucket.org":     {},
	"www.bitbucket.org": {},
	"api.bitbucket.org": {},
}

func isGitHubBaseHost(host string) bool {
	h := config.NormalizeHost(host)
	return h == "" || h == "github.com" || h == "www.github.com"
}

func isGitLabBaseHost(host string) bool {
	h := config.NormalizeHost(host)
	return h == "gitlab.com" || h == "www.gitlab.com"
}

func isBitbucketBaseHost(host string) bool {
	h := config.NormalizeHost(host)
	return h == "bitbucket.org" || h == "www.bitbucket.org"
}

func bindingBaseUpstream(binding config.DomainBinding) *url.URL {
	raw := strings.TrimSpace(binding.Upstream)
	if raw == "" {
		raw = "https://github.com"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return &url.URL{Scheme: "https", Host: "github.com"}
	}
	return u
}

func isAllowedGitHostForBinding(host string, binding config.DomainBinding) bool {
	h := config.NormalizeHost(host)
	if h == "" {
		return false
	}
	baseHost := config.NormalizeHost(bindingBaseUpstream(binding).Host)
	if isGitHubBaseHost(baseHost) {
		if _, ok := allowedGitHubExactHosts[h]; ok {
			return true
		}
		return strings.HasSuffix(h, ".githubusercontent.com") ||
			strings.HasSuffix(h, ".githubassets.com")
	}
	if isGitLabBaseHost(baseHost) {
		_, ok := allowedGitLabExactHosts[h]
		return ok
	}
	if isBitbucketBaseHost(baseHost) {
		_, ok := allowedBitbucketExactHosts[h]
		return ok
	}
	return h == baseHost || h == "www."+baseHost
}

func isAllowedGitRedirectHost(host string, binding config.DomainBinding) bool {
	if isAllowedGitHostForBinding(host, binding) {
		return true
	}
	h := config.NormalizeHost(host)
	return strings.HasSuffix(h, ".amazonaws.com") ||
		strings.HasSuffix(h, ".core.windows.net") ||
		strings.HasSuffix(h, ".storage.googleapis.com") ||
		strings.HasSuffix(h, ".cloudflarestorage.com")
}

// GitHubHandler proxies Git forges (GitHub, GitLab, Codeberg, Gitea, etc.):
// web assets, releases, raw files, gists, APIs, Git Smart HTTP, and Git LFS.
type GitHubHandler struct {
	tm *TransportManager
}

func NewGitHubHandler(tm *TransportManager) *GitHubHandler {
	return &GitHubHandler{tm: tm}
}

func (h *GitHubHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot, stats *middleware.Stats) {
	if r.URL.Path == "/" {
		writeGitLanding(w, r, binding, snap)
		return
	}

	targetURL, err := resolveGitTarget(r, binding)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if repo := extractGitRepo(targetURL); repo != "" {
		if ok, reason := middleware.CheckRepoACL(repo, snap); !ok {
			stats.BlockedACL.Add(1)
			http.Error(w, "Forbidden: "+reason, http.StatusForbidden)
			return
		}
	}

	reqHeaders := make(http.Header)
	stripRequestForwardHeaders(reqHeaders, r.Header)

	isLFSBatch := r.Method == http.MethodPost && binding.RewriteLFS && strings.HasSuffix(targetURL.Path, "/info/lfs/objects/batch")
	isScriptCandidate := r.Method == http.MethodGet &&
		binding.RewriteScripts &&
		r.URL.Query().Get("raw") != "1" &&
		r.Header.Get("Range") == "" &&
		isScriptExtension(targetURL.Path)

	// Force identity encoding only when we intend to inspect/rewrite the response body.
	if isLFSBatch || isScriptCandidate {
		reqHeaders.Set("Accept-Encoding", "identity")
	}

	var resp *http.Response
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		resp, err = doFollowingRedirects(r.Context(), h.tm.StreamClient(), r.Method, targetURL.String(), reqHeaders, 8, func(u *url.URL) bool {
			return isAllowedGitRedirectHost(u.Host, binding)
		})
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

	// Rewrite Location header if upstream returned an unfollowed redirect to an allowed forge host.
	if loc := resp.Header.Get("Location"); loc != "" {
		if parsedLoc, parseErr := targetURL.Parse(loc); parseErr == nil && isAllowedGitHostForBinding(parsedLoc.Host, binding) {
			scheme, host := requestSchemeHost(r)
			w.Header().Set("Location", fmt.Sprintf("%s://%s/%s", scheme, host, parsedLoc.String()))
		}
	}

	// Rewrite API pagination Link headers for api.github.com and forge API routes.
	targetHostLower := strings.ToLower(targetURL.Hostname())
	if targetHostLower == "api.github.com" || strings.HasPrefix(targetURL.Path, "/api/") {
		if link := resp.Header.Get("Link"); link != "" {
			scheme, host := requestSchemeHost(r)
			proxyBase := fmt.Sprintf("%s://%s/", scheme, host)
			prefix := fmt.Sprintf("<https://%s/", targetURL.Host)
			rewrittenLink := strings.ReplaceAll(link, prefix, "<"+proxyBase+"https://"+targetURL.Host+"/")
			w.Header().Set("Link", rewrittenLink)
		}
	}

	if isLFSBatch && resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Encoding") == "" {
		if handled := h.serveRewrittenLFSBatch(w, r, resp); handled {
			return
		}
	}

	if isScriptCandidate && resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Encoding") == "" {
		if handled := h.serveRewrittenScript(w, r, binding, resp); handled {
			return
		}
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

func (h *GitHubHandler) serveRewrittenLFSBatch(w http.ResponseWriter, r *http.Request, resp *http.Response) bool {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false
	}

	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		return true
	}

	scheme, host := requestSchemeHost(r)
	proxyBase := fmt.Sprintf("%s://%s/", scheme, host)

	if objs, ok := payload["objects"].([]any); ok {
		for _, item := range objs {
			objMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			actions, ok := objMap["actions"].(map[string]any)
			if !ok {
				continue
			}
			for _, actionKey := range []string{"download", "upload", "verify"} {
				act, ok := actions[actionKey].(map[string]any)
				if !ok {
					continue
				}
				if href, ok := act["href"].(string); ok && strings.HasPrefix(href, "http") && !strings.HasPrefix(href, proxyBase) {
					act["href"] = proxyBase + href
				}
			}
		}
	}

	out, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		return true
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
	return true
}

var scriptGitHubURLPattern = regexp.MustCompile(`https?://(?:github\.com|raw\.githubusercontent\.com|gist\.githubusercontent\.com|gist\.github\.com|api\.github\.com|codeload\.github\.com)/[^\s"'` + "`" + `<>)\]}]+`)
var scriptBitbucketURLPattern = regexp.MustCompile(`https?://(?:(?:www\.)?bitbucket\.org|api\.bitbucket\.org)/[^\s"'` + "`" + `<>)\]}]+`)

func scriptPatternForBinding(binding config.DomainBinding) *regexp.Regexp {
	baseHost := config.NormalizeHost(bindingBaseUpstream(binding).Host)
	if isGitHubBaseHost(baseHost) {
		return scriptGitHubURLPattern
	}
	if isGitLabBaseHost(baseHost) {
		return regexp.MustCompile(`https?://(?:www\.)?gitlab\.com/[^\s"'` + "`" + `<>)\]}]+`)
	}
	if isBitbucketBaseHost(baseHost) {
		return scriptBitbucketURLPattern
	}
	escaped := regexp.QuoteMeta(baseHost)
	return regexp.MustCompile(`https?://(?:www\.)?` + escaped + `/[^\s"'` + "`" + `<>)\]}]+`)
}

func (h *GitHubHandler) serveRewrittenScript(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, resp *http.Response) bool {
	const maxScriptBytes = 2 << 20
	if resp.ContentLength > maxScriptBytes {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxScriptBytes+1))
	if err != nil || len(raw) > maxScriptBytes || bytes.IndexByte(raw, 0) != -1 {
		// Binary or oversized payload: stream without rewriting.
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		_, _ = io.Copy(w, resp.Body)
		return true
	}

	scheme, host := requestSchemeHost(r)
	proxyBase := fmt.Sprintf("%s://%s/", scheme, host)

	pattern := scriptPatternForBinding(binding)
	rewritten := pattern.ReplaceAllStringFunc(string(raw), func(match string) string {
		if strings.HasPrefix(match, proxyBase) {
			return match
		}
		return proxyBase + match
	})

	out := []byte(rewritten)
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
	return true
}

func resolveGitTarget(r *http.Request, binding config.DomainBinding) (*url.URL, error) {
	trimmed := strings.TrimPrefix(r.URL.RequestURI(), "/")
	if trimmed == "" {
		return nil, fmt.Errorf("missing Git target path")
	}

	baseURL := bindingBaseUpstream(binding)

	// Handle Nginx merge_slashes collapsing "https://" -> "https:/" or "http://" -> "http:/".
	switch {
	case strings.HasPrefix(trimmed, "https:/") && !strings.HasPrefix(trimmed, "https://"):
		trimmed = "https://" + strings.TrimPrefix(trimmed, "https:/")
	case strings.HasPrefix(trimmed, "http:/") && !strings.HasPrefix(trimmed, "http://"):
		trimmed = baseURL.Scheme + "://" + strings.TrimPrefix(trimmed, "http:/")
	case strings.HasPrefix(trimmed, "http://"):
		if baseURL.Scheme == "https" {
			trimmed = "https://" + strings.TrimPrefix(trimmed, "http://")
		}
	}

	if strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid target URL")
		}
		if !isAllowedGitHostForBinding(u.Host, binding) {
			return nil, fmt.Errorf("target host %q is not allowed for upstream %s", u.Host, baseURL.Host)
		}
		return u, nil
	}

	// Check if first path segment is an explicit allowed upstream hostname.
	firstSeg, rest, hasSlash := strings.Cut(trimmed, "/")
	if hasSlash && isAllowedGitHostForBinding(firstSeg, binding) {
		u, err := url.Parse(baseURL.Scheme + "://" + firstSeg + "/" + rest)
		if err != nil {
			return nil, fmt.Errorf("invalid target path")
		}
		return u, nil
	}

	// Shorthand path: /owner/repo/... -> <binding.Upstream>/owner/repo/...
	u, err := url.Parse(strings.TrimRight(baseURL.String(), "/") + "/" + trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid shorthand Git path")
	}
	return u, nil
}

func extractGitRepo(u *url.URL) string {
	host := config.NormalizeHost(u.Host)
	cleanPath := strings.Trim(u.Path, "/")
	if cleanPath == "" {
		return ""
	}
	parts := strings.Split(cleanPath, "/")

	switch host {
	case "github.com", "www.github.com", "raw.githubusercontent.com", "codeload.github.com":
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			if host == "github.com" && (parts[0] == "orgs" || parts[0] == "users" || parts[0] == "topics") {
				return parts[1] + "/*"
			}
			return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
		}
	case "api.github.com":
		if len(parts) >= 3 && parts[0] == "repos" {
			return parts[1] + "/" + parts[2]
		}
		if len(parts) >= 2 && (parts[0] == "users" || parts[0] == "orgs") {
			return parts[1] + "/*"
		}
	case "gist.github.com", "gist.githubusercontent.com":
		if len(parts) >= 1 && parts[0] != "" {
			return parts[0] + "/*"
		}
	case "gitlab.com", "www.gitlab.com", "gitlab.gnome.org", "invent.kde.org", "salsa.debian.org":
		if len(parts) >= 2 && parts[0] == "api" && parts[1] == "v4" {
			return ""
		}
		if idx := strings.Index(cleanPath, "/-/"); idx != -1 {
			return strings.TrimSuffix(cleanPath[:idx], ".git")
		}
		if idx := strings.Index(cleanPath, ".git/"); idx != -1 {
			return cleanPath[:idx]
		}
		if strings.HasSuffix(cleanPath, ".git") {
			return strings.TrimSuffix(cleanPath, ".git")
		}
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	case "bitbucket.org", "www.bitbucket.org":
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
		}
	case "api.bitbucket.org":
		if len(parts) >= 4 && parts[0] == "2.0" && parts[1] == "repositories" {
			return parts[2] + "/" + strings.TrimSuffix(parts[3], ".git")
		}
	case "git.sr.ht":
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
		}
	case "git.savannah.gnu.org":
		if len(parts) >= 2 && (parts[0] == "git" || parts[0] == "cgit") {
			rest := strings.Join(parts[1:], "/")
			if idx := strings.Index(rest, ".git/"); idx != -1 {
				return rest[:idx]
			}
			if strings.HasSuffix(rest, ".git") {
				return strings.TrimSuffix(rest, ".git")
			}
			return strings.TrimSuffix(parts[1], ".git")
		}
	case "git.code.sf.net":
		if len(parts) >= 3 && parts[0] == "p" {
			return parts[1] + "/" + strings.TrimSuffix(parts[2], ".git")
		}
		if len(parts) >= 2 {
			return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
		}
	case "git.kernel.org":
		rest := strings.TrimPrefix(cleanPath, "pub/scm/")
		if idx := strings.Index(rest, ".git/"); idx != -1 {
			return rest[:idx]
		}
		if strings.HasSuffix(rest, ".git") {
			return strings.TrimSuffix(rest, ".git")
		}
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	case "git.launchpad.net":
		if len(parts) >= 3 && (parts[1] == "+git" || parts[1] == "+source") {
			return parts[0] + "/" + parts[1] + "/" + strings.TrimSuffix(parts[2], ".git")
		}
		if len(parts) >= 1 && parts[0] != "info" {
			return strings.TrimSuffix(parts[0], ".git")
		}
	default:
		if len(parts) >= 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "repos" {
			return parts[3] + "/" + parts[4]
		}
		if len(parts) >= 2 && parts[0] != "api" {
			return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
		}
	}
	return ""
}

func isScriptExtension(p string) bool {
	lower := strings.ToLower(p)
	return strings.HasSuffix(lower, ".sh") ||
		strings.HasSuffix(lower, ".bash") ||
		strings.HasSuffix(lower, ".ps1") ||
		strings.HasSuffix(lower, ".psm1")
}

func writeGitLanding(w http.ResponseWriter, r *http.Request, binding config.DomainBinding, snap *config.CompiledSnapshot) {
	scheme, host := requestSchemeHost(r)
	base := strings.TrimRight(bindingBaseUpstream(binding).String(), "/")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"service":  "git-proxy",
		"domain":   host,
		"upstream": base,
		"examples": map[string]string{
			"git_clone": fmt.Sprintf("git clone %s://%s/%s/owner/repo.git", scheme, host, base),
			"shorthand": fmt.Sprintf("git clone %s://%s/owner/repo.git", scheme, host),
		},
		"panel": fmt.Sprintf("%s://%s", scheme, snap.Config.Panel.Domain),
	})
}
