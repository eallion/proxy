package middleware

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/eallion/proxy/internal/config"
)

func compiledTestConfig(t *testing.T, mutate func(*config.Config)) *config.CompiledSnapshot {
	t.Helper()
	cfg := config.DefaultConfig()
	hash, err := config.HashPassword("secret123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	cfg.Server.InternalCIDRs = []string{"127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10"}
	cfg.Panel.Users = []config.PanelUser{{Username: "admin", PasswordHash: hash}}
	if mutate != nil {
		mutate(&cfg)
	}
	snap, err := config.Compile(cfg)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	return snap
}

func TestExtractClientInfoAndCloudflareModes(t *testing.T) {
	snap := compiledTestConfig(t, nil)

	// Untrusted public peer attempting to spoof CF-Connecting-IP and X-Forwarded-For to internal IP.
	req := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	req.RemoteAddr = "203.0.113.99:54321"
	req.Header.Set("CF-Connecting-IP", "10.0.0.5")
	req.Header.Set("X-Forwarded-For", "100.64.0.10")

	info := ExtractClientInfo(req, snap)
	if info.IP.String() != "203.0.113.99" || info.Channel != config.AccessDirect {
		t.Fatalf("expected direct peer IP 203.0.113.99, got %+v", info)
	}

	// Private network peer directly hitting service cannot spoof forwarding headers.
	reqInternalSpoof := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqInternalSpoof.RemoteAddr = "100.64.0.10:54321"
	reqInternalSpoof.Header.Set("CF-Connecting-IP", "127.0.0.1")
	infoInternalSpoof := ExtractClientInfo(reqInternalSpoof, snap)
	if infoInternalSpoof.IP.String() != "100.64.0.10" || infoInternalSpoof.Channel != config.AccessInternal {
		t.Fatalf("expected internal peer IP 100.64.0.10 without header spoofing, got %+v", infoInternalSpoof)
	}

	// Direct connection from local cloudflared tunnel daemon (no public Cloudflare edge relay IP).
	reqTunnel := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqTunnel.RemoteAddr = "127.0.0.1:41234"
	reqTunnel.Header.Set("CF-Connecting-IP", "198.51.100.42")
	reqTunnel.Header.Set("CF-Ray", "8abc123456-SJC")

	infoTunnel := ExtractClientInfo(reqTunnel, snap)
	if infoTunnel.IP.String() != "198.51.100.42" || infoTunnel.Channel != config.AccessCFTunnel {
		t.Fatalf("expected cf_tunnel IP 198.51.100.42, got %+v", infoTunnel)
	}

	// Cloudflare DNS proxy -> Nginx ($remote_addr = CF Edge IP -> X-Real-IP) -> hub-proxy.
	reqCFDNS := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqCFDNS.RemoteAddr = "172.18.0.2:41234"
	reqCFDNS.Header.Set("CF-Connecting-IP", "198.51.100.42")
	reqCFDNS.Header.Set("CF-Ray", "8abc123456-SJC")
	reqCFDNS.Header.Set("X-Real-IP", "104.16.12.5")

	infoCFDNS := ExtractClientInfo(reqCFDNS, snap)
	if infoCFDNS.IP.String() != "198.51.100.42" || infoCFDNS.Channel != config.AccessCFDNS {
		t.Fatalf("expected cf_dns IP 198.51.100.42, got %+v", infoCFDNS)
	}

	// Private network client via local Nginx Docker bridge proxy_protocol -> X-Real-IP.
	reqInternalProxy := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqInternalProxy.RemoteAddr = "172.18.0.2:55000"
	reqInternalProxy.Header.Set("X-Real-IP", "10.10.10.10")

	infoInternalProxy := ExtractClientInfo(reqInternalProxy, snap)
	if infoInternalProxy.IP.String() != "10.10.10.10" || infoInternalProxy.Channel != config.AccessInternal {
		t.Fatalf("expected internal channel for 10.10.10.10, got %+v", infoInternalProxy)
	}
}

func TestIPRepoACLAndGlobalAccessModes(t *testing.T) {
	snap := compiledTestConfig(t, func(cfg *config.Config) {
		cfg.Security.AccessMode = config.AccessPublic
		cfg.Security.IPACL.Mode = config.ACLAllowlist
		cfg.Security.IPACL.AllowCIDRs = []string{"100.64.0.0/10", "203.0.113.0/24", "198.51.100.0/24"}
		cfg.Security.RepoACL.Mode = config.ACLAllowlist
		cfg.Security.RepoACL.AllowPatterns = []string{"library/*", "owner/*"}
	})

	reqInternal := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqInternal.RemoteAddr = "100.64.1.20:1234"
	infoInternal := ExtractClientInfo(reqInternal, snap)

	reqPublicDirect := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqPublicDirect.RemoteAddr = "203.0.113.5:1234"
	infoPublicDirect := ExtractClientInfo(reqPublicDirect, snap)

	reqTunnel := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	reqTunnel.RemoteAddr = "127.0.0.1:41234"
	reqTunnel.Header.Set("CF-Connecting-IP", "198.51.100.42")
	infoTunnel := ExtractClientInfo(reqTunnel, snap)

	// Inherit global AccessPublic: public direct & cf_tunnel pass, internal fails.
	inheritBinding := config.DomainBinding{AccessMode: config.AccessInherit}
	if ok, _ := CheckAccessMode(infoPublicDirect, snap, inheritBinding); !ok {
		t.Fatal("expected public IP to pass global AccessPublic")
	}
	if ok, _ := CheckAccessMode(infoTunnel, snap, inheritBinding); !ok {
		t.Fatal("expected cf_tunnel with public IP to pass global AccessPublic")
	}
	if ok, _ := CheckAccessMode(infoInternal, snap, inheritBinding); ok {
		t.Fatal("expected internal IP to be blocked by global AccessPublic")
	}

	// Domain override to AccessInternal overrides global AccessPublic.
	internalOverride := config.DomainBinding{AccessMode: config.AccessInternal}
	if ok, _ := CheckAccessMode(infoInternal, snap, internalOverride); !ok {
		t.Fatal("expected internal IP to pass per-domain AccessInternal override")
	}
	if ok, _ := CheckAccessMode(infoPublicDirect, snap, internalOverride); ok {
		t.Fatal("expected public IP to fail per-domain AccessInternal override")
	}

	if ok, _ := CheckRepoACL("library/nginx", snap); !ok {
		t.Fatal("expected library/nginx to pass repo allowlist")
	}
	if ok, _ := CheckRepoACL("owner/app/releases", snap); !ok {
		t.Fatal("expected nested owner/* to pass repo allowlist")
	}
	if ok, _ := CheckRepoACL("other/image", snap); ok {
		t.Fatal("expected other/image to be blocked by repo allowlist")
	}
}

func TestRateLimiterAndExemptCIDR(t *testing.T) {
	snap := compiledTestConfig(t, func(cfg *config.Config) {
		cfg.Security.RateLimit.Enabled = true
		cfg.Security.RateLimit.RequestsPerSecond = 1
		cfg.Security.RateLimit.Burst = 2
		cfg.Security.RateLimit.ExemptCIDRs = []string{"100.64.0.0/10"}
	})

	rl := NewRateLimiter(1, 2)

	pubReq := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	pubReq.RemoteAddr = "203.0.113.10:1234"
	pubInfo := ExtractClientInfo(pubReq, snap)

	if !rl.Allow(pubInfo, snap) || !rl.Allow(pubInfo, snap) {
		t.Fatal("expected first 2 burst requests to succeed")
	}
	if rl.Allow(pubInfo, snap) {
		t.Fatal("expected 3rd immediate request to be rate-limited")
	}

	internalReq := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	internalReq.RemoteAddr = "100.64.1.1:1234"
	internalInfo := ExtractClientInfo(internalReq, snap)
	for i := 0; i < 10; i++ {
		if !rl.Allow(internalInfo, snap) {
			t.Fatalf("expected exempt CIDR to bypass rate limit at iteration %d", i)
		}
	}
}

func TestConnectionLimiterAndRelease(t *testing.T) {
	snap := compiledTestConfig(t, func(cfg *config.Config) {
		cfg.Security.ConnectionLimit.Enabled = true
		cfg.Security.ConnectionLimit.MaxConcurrentTotal = 3
		cfg.Security.ConnectionLimit.MaxConcurrentPerIP = 2
	})
	cl := NewConnectionLimiter(3, 2)

	req1 := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	req1.RemoteAddr = "203.0.113.1:1001"
	info1 := ExtractClientInfo(req1, snap)

	rel1, ok := cl.Acquire(info1, snap)
	if !ok {
		t.Fatal("expected 1st acquire to succeed")
	}
	rel2, ok := cl.Acquire(info1, snap)
	if !ok {
		t.Fatal("expected 2nd acquire to succeed")
	}
	if _, ok := cl.Acquire(info1, snap); ok {
		t.Fatal("expected 3rd per-IP acquire to fail")
	}

	req2 := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	req2.RemoteAddr = "203.0.113.2:1002"
	info2 := ExtractClientInfo(req2, snap)
	rel3, ok := cl.Acquire(info2, snap)
	if !ok {
		t.Fatal("expected different IP 3rd total acquire to succeed")
	}

	req3 := httptest.NewRequest("GET", "http://docker.example.com/v2/", nil)
	req3.RemoteAddr = "203.0.113.3:1003"
	info3 := ExtractClientInfo(req3, snap)
	if _, ok := cl.Acquire(info3, snap); ok {
		t.Fatal("expected 4th total acquire to fail when maxTotal=3")
	}

	rel1()
	rel1()
	rel4, ok := cl.Acquire(info1, snap)
	if !ok {
		t.Fatal("expected slot available after release")
	}
	rel2()
	rel3()
	rel4()
}

func TestBandwidthLimiterThrottlesWritesAndRespectsCancel(t *testing.T) {
	snap := compiledTestConfig(t, func(cfg *config.Config) {
		cfg.Security.DownloadLimit.Enabled = true
		cfg.Security.DownloadLimit.GlobalRateKBps = 0
		cfg.Security.DownloadLimit.PerIPRateKBps = 64
	})
	bl := NewBandwidthLimiter(0, 64)

	req := httptest.NewRequest(http.MethodGet, "http://docker.example.com/v2/", nil)
	req.RemoteAddr = "203.0.113.77:5555"
	info := ExtractClientInfo(req, snap)

	rec := httptest.NewRecorder()
	tw := bl.WrapResponseWriter(rec, context.Background(), info, snap)

	payload := bytes.Repeat([]byte("a"), 32*1024)
	start := time.Now()
	n, err := tw.Write(payload)
	elapsed := time.Since(start)
	if err != nil || n != len(payload) {
		t.Fatalf("unexpected write error/length: n=%d err=%v", n, err)
	}
	if elapsed < 180*time.Millisecond {
		t.Fatalf("expected bandwidth throttle >= 180ms for 32KiB at 64KiB/s, elapsed=%v", elapsed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	twCancel := bl.WrapResponseWriter(httptest.NewRecorder(), ctx, info, snap)
	if _, err := twCancel.Write(make([]byte, 32*1024)); err == nil {
		t.Fatal("expected cancelled context error from throttled writer")
	}
}
