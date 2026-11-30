package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

func TestRegistryEndToEndAuthNormalizationAndRedirect(t *testing.T) {
	var cdnSrv *httptest.Server
	cdnSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// S3/R2 should NOT receive upstream registry Authorization header after cross-host redirect.
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected auth header on CDN", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "11")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("layer-bytes"))
	}))
	defer cdnSrv.Close()

	authHits := 0
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHits++
		if scope := r.URL.Query().Get("scope"); scope != "repository:library/nginx:pull" {
			t.Fatalf("expected normalized scope repository:library/nginx:pull, got %q", scope)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "mock-jwt-token",
			"expires_in": 300,
		})
	}))
	defer authSrv.Close()

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/library/nginx/manifests/latest":
			if r.Header.Get("Authorization") != "Bearer mock-jwt-token" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+authSrv.URL+`",service="registry.docker.io",scope="repository:library/nginx:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write([]byte(`{"schemaVersion":2}`))
		case "/v2/library/nginx/blobs/sha256:abc":
			http.Redirect(w, r, cdnSrv.URL+"/blob/abc", http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer regSrv.Close()

	tm, err := NewTransportManager("", 10*time.Second)
	if err != nil {
		t.Fatalf("NewTransportManager failed: %v", err)
	}
	handler := NewRegistryHandler(tm)

	cfg := config.DefaultConfig()
	hash, _ := config.HashPassword("secret123")
	cfg.Panel.Users = []config.PanelUser{{Username: "admin", PasswordHash: hash}}
	snap, err := config.Compile(cfg)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	binding := config.DomainBinding{
		ID:               "docker",
		Domain:           "docker.example.com",
		Kind:             config.KindRegistry,
		Upstream:         regSrv.URL,
		AuthRealm:        authSrv.URL,
		AuthService:      "registry.docker.io",
		DefaultNamespace: "library",
		Enabled:          true,
		AccessMode:       config.AccessAny,
	}
	stats := &middleware.Stats{}

	// 1. Challenge check & WWW-Authenticate rewrite.
	req1 := httptest.NewRequest(http.MethodGet, "https://docker.example.com/v2/nginx/manifests/latest", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1, binding, snap, stats)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec1.Code)
	}
	wwwAuth := rec1.Header().Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, `realm="https://docker.example.com/v2/auth"`) {
		t.Fatalf("expected rewritten realm in WWW-Authenticate, got %q", wwwAuth)
	}

	// 2. Auth token proxy + cache check.
	for i := 0; i < 2; i++ {
		authReq := httptest.NewRequest(http.MethodGet, "https://docker.example.com/v2/auth?service=registry.docker.io&scope=repository:nginx:pull", nil)
		authRec := httptest.NewRecorder()
		handler.ServeHTTP(authRec, authReq, binding, snap, stats)
		if authRec.Code != http.StatusOK {
			t.Fatalf("auth request failed with %d", authRec.Code)
		}
	}
	if authHits != 1 {
		t.Fatalf("expected second auth call to be served from cache (hits=1), got %d", authHits)
	}

	// 3. Manifest fetch with token.
	req2 := httptest.NewRequest(http.MethodGet, "https://docker.example.com/v2/nginx/manifests/latest", nil)
	req2.Header.Set("Authorization", "Bearer mock-jwt-token")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2, binding, snap, stats)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"schemaVersion":2`) {
		t.Fatalf("unexpected manifest response: %d %s", rec2.Code, rec2.Body.String())
	}

	// 4. Blob redirect followed server-side with Authorization stripped on CDN.
	blobReq := httptest.NewRequest(http.MethodGet, "https://docker.example.com/v2/nginx/blobs/sha256:abc", nil)
	blobReq.Header.Set("Authorization", "Bearer mock-jwt-token")
	blobRec := httptest.NewRecorder()
	handler.ServeHTTP(blobRec, blobReq, binding, snap, stats)
	if blobRec.Code != http.StatusOK || blobRec.Body.String() != "layer-bytes" {
		t.Fatalf("unexpected blob response: %d %q", blobRec.Code, blobRec.Body.String())
	}
}

func TestGitHubResolveTargetAndRewrites(t *testing.T) {
	// Test nginx merge_slashes collapsed https:/ prefix and shorthand paths.
	ghBinding := config.DomainBinding{
		ID:             "github",
		Domain:         "github.example.com",
		Kind:           config.KindGitHub,
		Upstream:       "https://github.com",
		Enabled:        true,
		RewriteScripts: true,
		RewriteLFS:     true,
	}
	glBinding := config.DomainBinding{
		ID:             "gitlab",
		Domain:         "gitlab.example.com",
		Kind:           config.KindGitHub,
		Upstream:       "https://gitlab.com",
		Enabled:        true,
		RewriteScripts: true,
	}
	cbBinding := config.DomainBinding{
		ID:       "codeberg",
		Domain:   "codeberg.example.com",
		Kind:     config.KindGitHub,
		Upstream: "https://codeberg.org",
		Enabled:  true,
	}
	bbBinding := config.DomainBinding{
		ID:       "bitbucket",
		Domain:   "bitbucket.example.com",
		Kind:     config.KindGitHub,
		Upstream: "https://bitbucket.org",
		Enabled:  true,
	}
	srhtBinding := config.DomainBinding{
		ID:       "sourcehut",
		Domain:   "srht.example.com",
		Kind:     config.KindGitHub,
		Upstream: "https://git.sr.ht",
		Enabled:  true,
	}
	gnomeBinding := config.DomainBinding{
		ID:       "gnome",
		Domain:   "gnome.example.com",
		Kind:     config.KindGitHub,
		Upstream: "https://gitlab.gnome.org",
		Enabled:  true,
	}
	sfBinding := config.DomainBinding{
		ID:       "sourceforge",
		Domain:   "sf.example.com",
		Kind:     config.KindGitHub,
		Upstream: "https://git.code.sf.net",
		Enabled:  true,
	}
	fedoraBinding := config.DomainBinding{
		ID:       "fedora",
		Domain:   "fedora.example.com",
		Kind:     config.KindGitHub,
		Upstream: "https://forge.fedoraproject.org",
		Enabled:  true,
	}

	cases := []struct {
		rawURI   string
		binding  config.DomainBinding
		wantHost string
		wantPath string
		wantRepo string
	}{
		{
			rawURI:   "/https://github.com/owner/app/releases/download/v1.0/app.tgz",
			binding:  ghBinding,
			wantHost: "github.com",
			wantPath: "/owner/app/releases/download/v1.0/app.tgz",
			wantRepo: "owner/app",
		},
		{
			rawURI:   "/https:/raw.githubusercontent.com/owner/app/main/install.sh",
			binding:  ghBinding,
			wantHost: "raw.githubusercontent.com",
			wantPath: "/owner/app/main/install.sh",
			wantRepo: "owner/app",
		},
		{
			rawURI:   "/owner/app.git/info/refs?service=git-upload-pack",
			binding:  ghBinding,
			wantHost: "github.com",
			wantPath: "/owner/app.git/info/refs",
			wantRepo: "owner/app",
		},
		{
			rawURI:   "/group/sub/project.git/info/refs?service=git-upload-pack",
			binding:  glBinding,
			wantHost: "gitlab.com",
			wantPath: "/group/sub/project.git/info/refs",
			wantRepo: "group/sub/project",
		},
		{
			rawURI:   "/https://gitlab.com/group/project/-/releases/v1.0/downloads/app.tar.gz",
			binding:  glBinding,
			wantHost: "gitlab.com",
			wantPath: "/group/project/-/releases/v1.0/downloads/app.tar.gz",
			wantRepo: "group/project",
		},
		{
			rawURI:   "/owner/repo/releases/download/v1.0/app.zip",
			binding:  cbBinding,
			wantHost: "codeberg.org",
			wantPath: "/owner/repo/releases/download/v1.0/app.zip",
			wantRepo: "owner/repo",
		},
		{
			rawURI:   "/https://api.bitbucket.org/2.0/repositories/atlassian/atlassian-mcp-server/downloads/app.tgz",
			binding:  bbBinding,
			wantHost: "api.bitbucket.org",
			wantPath: "/2.0/repositories/atlassian/atlassian-mcp-server/downloads/app.tgz",
			wantRepo: "atlassian/atlassian-mcp-server",
		},
		{
			rawURI:   "/workspace/repo.git/info/refs?service=git-upload-pack",
			binding:  bbBinding,
			wantHost: "bitbucket.org",
			wantPath: "/workspace/repo.git/info/refs",
			wantRepo: "workspace/repo",
		},
		{
			rawURI:   "/~sircmpwn/scdoc/archive/1.11.3.tar.gz",
			binding:  srhtBinding,
			wantHost: "git.sr.ht",
			wantPath: "/~sircmpwn/scdoc/archive/1.11.3.tar.gz",
			wantRepo: "~sircmpwn/scdoc",
		},
		{
			rawURI:   "/GNOME/gtk/-/archive/4.14.0/gtk-4.14.0.tar.gz",
			binding:  gnomeBinding,
			wantHost: "gitlab.gnome.org",
			wantPath: "/GNOME/gtk/-/archive/4.14.0/gtk-4.14.0.tar.gz",
			wantRepo: "GNOME/gtk",
		},
		{
			rawURI:   "/p/tmux/code/info/refs?service=git-upload-pack",
			binding:  sfBinding,
			wantHost: "git.code.sf.net",
			wantPath: "/p/tmux/code/info/refs",
			wantRepo: "tmux/code",
		},
		{
			rawURI:   "/infra/ansible/releases/download/v1.0/pkg.rpm",
			binding:  fedoraBinding,
			wantHost: "forge.fedoraproject.org",
			wantPath: "/infra/ansible/releases/download/v1.0/pkg.rpm",
			wantRepo: "infra/ansible",
		},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "https://"+tc.binding.Domain+tc.rawURI, nil)
		u, err := resolveGitTarget(req, tc.binding)
		if err != nil {
			t.Fatalf("resolveGitTarget(%q) error: %v", tc.rawURI, err)
		}
		if u.Host != tc.wantHost || u.Path != tc.wantPath {
			t.Fatalf("resolveGitTarget(%q) = %s%s, want %s%s", tc.rawURI, u.Host, u.Path, tc.wantHost, tc.wantPath)
		}
		if gotRepo := extractGitRepo(u); gotRepo != tc.wantRepo {
			t.Fatalf("extractGitRepo(%q) = %q, want %q", tc.rawURI, gotRepo, tc.wantRepo)
		}
	}

	// Reject arbitrary S3 bucket entry URLs while still permitting official forge hosts.
	badReq := httptest.NewRequest(http.MethodGet, "https://github.example.com/https://evil-bucket.s3.amazonaws.com/payload", nil)
	if _, err := resolveGitTarget(badReq, ghBinding); err == nil {
		t.Fatal("expected arbitrary s3.amazonaws.com target to be rejected")
	}
	crossReq := httptest.NewRequest(http.MethodGet, "https://codeberg.example.com/https://github.com/owner/repo", nil)
	if _, err := resolveGitTarget(crossReq, cbBinding); err == nil {
		t.Fatal("expected mismatched upstream host on codeberg binding to be rejected")
	}

	// Verify script rewriting and LFS batch JSON href rewriting helpers directly.
	tm, err := NewTransportManager("", 10*time.Second)
	if err != nil {
		t.Fatalf("NewTransportManager: %v", err)
	}
	gh := NewGitHubHandler(tm)

	scriptBody := "#!/bin/sh\ncurl -fsSL https://raw.githubusercontent.com/a/b/main/x.sh | sh\n"
	fakeResp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/plain"}},
		ContentLength: int64(len(scriptBody)),
		Body:          io.NopCloser(strings.NewReader(scriptBody)),
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://github.example.com/https://raw.githubusercontent.com/a/b/main/install.sh", nil)
	if !gh.serveRewrittenScript(rec, req, ghBinding, fakeResp) {
		t.Fatal("expected serveRewrittenScript to rewrite")
	}
	if !strings.Contains(rec.Body.String(), "https://github.example.com/https://raw.githubusercontent.com/a/b/main/x.sh") {
		t.Fatalf("script URL was not rewritten: %s", rec.Body.String())
	}

	lfsJSON := `{"transfer":"basic","objects":[{"oid":"123","size":456,"actions":{"download":{"href":"https://objects.githubusercontent.com/obj/123"}}}]}`
	lfsResp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/vnd.git-lfs+json"}},
		Body:       io.NopCloser(strings.NewReader(lfsJSON)),
	}
	lfsRec := httptest.NewRecorder()
	lfsReq := httptest.NewRequest(http.MethodPost, "https://github.example.com/owner/repo.git/info/lfs/objects/batch", nil)
	if !gh.serveRewrittenLFSBatch(lfsRec, lfsReq, lfsResp) {
		t.Fatal("expected serveRewrittenLFSBatch to succeed")
	}
	if !strings.Contains(lfsRec.Body.String(), "https://github.example.com/https://objects.githubusercontent.com/obj/123") {
		t.Fatalf("LFS download href was not rewritten: %s", lfsRec.Body.String())
	}
}

func TestHuggingFaceHeadMetadataAndRedirect(t *testing.T) {
	hfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/models/meta-llama/Llama-3/xet-read-token/main" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"casUrl":"https://cas-server.xethub.hf.co","accessToken":"tok"}`))
			return
		}
		w.Header().Set("X-Repo-Commit", "deadbeef")
		w.Header().Set("X-Linked-Etag", `"etag123"`)
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusOK)
	}))
	defer hfSrv.Close()

	tm, err := NewTransportManager("", 10*time.Second)
	if err != nil {
		t.Fatalf("NewTransportManager: %v", err)
	}
	hf := NewHuggingFaceHandler(tm)

	cfg := config.DefaultConfig()
	hash, _ := config.HashPassword("secret123")
	cfg.Panel.Users = []config.PanelUser{{Username: "admin", PasswordHash: hash}}
	snap, _ := config.Compile(cfg)
	binding := config.DomainBinding{
		ID:         "huggingface",
		Domain:     "hf.example.com",
		Kind:       config.KindHuggingFace,
		Upstream:   hfSrv.URL,
		Enabled:    true,
		AccessMode: config.AccessAny,
		RewriteXet: true,
	}
	stats := &middleware.Stats{}

	req := httptest.NewRequest(http.MethodHead, "https://hf.example.com/meta-llama/Llama-3/resolve/main/model.safetensors", nil)
	rec := httptest.NewRecorder()
	hf.ServeHTTP(rec, req, binding, snap, stats)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != "4096" || rec.Header().Get("X-Repo-Commit") != "deadbeef" {
		t.Fatalf("unexpected HF HEAD response: code=%d headers=%v", rec.Code, rec.Header())
	}

	xetReq := httptest.NewRequest(http.MethodGet, "https://hf.example.com/api/models/meta-llama/Llama-3/xet-read-token/main", nil)
	xetRec := httptest.NewRecorder()
	hf.ServeHTTP(xetRec, xetReq, binding, snap, stats)
	if xetRec.Code != http.StatusOK || !strings.Contains(xetRec.Body.String(), "https://hf.example.com/_hf_host/cas-server.xethub.hf.co") {
		t.Fatalf("expected Xet casUrl rewrite, got: %s", xetRec.Body.String())
	}

	u, err := resolveHFTarget(httptest.NewRequest(http.MethodGet, "https://hf.example.com/_hf_host/cas-bridge.xethub.hf.co/v1/chunk", nil), binding)
	if err != nil || u.String() != "https://cas-bridge.xethub.hf.co/v1/chunk" {
		t.Fatalf("unexpected _hf_host resolution: %v %v", u, err)
	}
}
