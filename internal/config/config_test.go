package config

import (
	"encoding/base32"
	"path/filepath"
	"testing"
	"time"
)

func testUser(t *testing.T, username, pass, cfEmail string) PanelUser {
	t.Helper()
	hash, err := HashPassword(pass)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	return PanelUser{
		Username:      username,
		PasswordHash:  hash,
		CFAccessEmail: cfEmail,
	}
}

func TestDefaultConfigCompilesDisabledUntilBoundAndMatchesOrder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Panel.Users = []PanelUser{testUser(t, "admin", "secret123", "")}
	snap, err := Compile(cfg)
	if err != nil {
		t.Fatalf("DefaultConfig failed to compile: %v", err)
	}
	if snap.Config.Server.Listen != "127.0.0.1:62077" {
		t.Fatalf("expected default port 62077, got %s", snap.Config.Server.Listen)
	}
	if snap.Config.Security.AccessMode != AccessAny {
		t.Fatalf("expected default global access mode any, got %s", snap.Config.Security.AccessMode)
	}
	if len(snap.Config.Server.InternalCIDRs) != 0 {
		t.Fatalf("expected default internal_cidrs empty, got %v", snap.Config.Server.InternalCIDRs)
	}
	if snap.Config.Security.IPACL.Mode != ACLDisabled || len(snap.Config.Security.IPACL.AllowCIDRs) != 0 || len(snap.Config.Security.IPACL.BlockCIDRs) != 0 {
		t.Fatalf("expected default IP ACL disabled and empty, got %+v", snap.Config.Security.IPACL)
	}
	for host, b := range snap.DomainByHost {
		if b.Enabled {
			t.Fatalf("expected default preset %q (%s) to be disabled by default", b.ID, host)
		}
	}
	for _, d := range snap.Config.Domains {
		if d.Domain == "" {
			t.Fatalf("expected default preset %q to carry an *.example.com placeholder domain", d.ID)
		}
		if d.Enabled {
			t.Fatalf("expected default preset %q to be disabled by default", d.ID)
		}
		if d.AccessMode != AccessInherit {
			t.Fatalf("expected preset %q access mode inherit, got %s", d.ID, d.AccessMode)
		}
	}
	// Verify requested command-generator domain priority order: docker, github, ghcr, nvcr, ..., huggingface last.
	n := len(snap.Config.Domains)
	if n < 5 {
		t.Fatalf("expected multiple starter domains, got %d", n)
	}
	if snap.Config.Domains[0].ID != "docker" ||
		snap.Config.Domains[1].ID != "github" ||
		snap.Config.Domains[2].ID != "ghcr" ||
		snap.Config.Domains[3].ID != "nvcr" ||
		snap.Config.Domains[n-1].ID != "huggingface" {
		t.Fatalf("unexpected starter domain order: first4=[%s %s %s %s], last=%s",
			snap.Config.Domains[0].ID,
			snap.Config.Domains[1].ID,
			snap.Config.Domains[2].ID,
			snap.Config.Domains[3].ID,
			snap.Config.Domains[n-1].ID,
		)
	}
}

func TestCompileRejectsUnboundEnabledOrPanelConflict(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Panel.Users = []PanelUser{testUser(t, "admin", "secret123", "")}
	cfg.Domains[0].Domain = ""
	cfg.Domains[0].Enabled = true
	if _, err := Compile(cfg); err == nil {
		t.Fatal("expected error when enabling a preset without a bound domain")
	}

	cfg2 := DefaultConfig()
	cfg2.Panel.Users = []PanelUser{testUser(t, "admin", "secret123", "")}
	cfg2.Domains = append(cfg2.Domains, DomainBinding{
		ID:       "bad",
		Domain:   "proxy.example.com",
		Kind:     KindRegistry,
		Upstream: "https://registry-1.docker.io",
		Enabled:  true,
	})
	if _, err := Compile(cfg2); err == nil {
		t.Fatal("expected conflict error when proxy domain matches panel domain")
	}
}

func TestCompileRejectsInvalidCIDRAndTurnstileMismatch(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Panel.Users = []PanelUser{testUser(t, "admin", "secret123", "")}
	cfg.Security.IPACL.BlockCIDRs = []string{"not-an-ip"}
	if _, err := Compile(cfg); err == nil {
		t.Fatal("expected CIDR parse error")
	}

	cfg2 := DefaultConfig()
	cfg2.Panel.Users = []PanelUser{testUser(t, "admin", "secret123", "")}
	cfg2.Panel.Turnstile.SiteKey = "only-site-key"
	if _, err := Compile(cfg2); err == nil {
		t.Fatal("expected error when Turnstile site_key is set without secret_key")
	}
}

func TestStoreBootstrapAndIndependentDomains(t *testing.T) {
	t.Setenv("PROXY_TURNSTILE_SITE_KEY", "1x00000000000000000000AA")
	t.Setenv("PROXY_TURNSTILE_SECRET_KEY", "1x0000000000000000000000000000000AA")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	store, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	user, pass := store.InitialAdminNotice()
	if user != "admin" || pass == "" {
		t.Fatalf("expected generated bootstrap credentials, got user=%q pass=%q", user, pass)
	}
	if !VerifyPassword(pass, store.Snapshot().UsersByName["admin"].PasswordHash) {
		t.Fatal("generated password failed verification")
	}
	if !store.Snapshot().Config.Panel.Turnstile.Active() {
		t.Fatal("expected Turnstile env vars to activate Turnstile")
	}

	cfg := store.Snapshot().Config
	cfg.Panel.Domain = "dash.example.org"
	cfg.Security.AccessMode = AccessInternal
	cfg.Domains = append(cfg.Domains, DomainBinding{
		ID:         "private-gh",
		Domain:     "github.internal-zone.net",
		Kind:       KindGitHub,
		Upstream:   "https://github.com",
		Enabled:    true,
		AccessMode: AccessInherit,
	})
	if _, err := store.Update(cfg); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	reloaded, err := Load(path, false)
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	b, ok := reloaded.Snapshot().DomainByHost["github.internal-zone.net"]
	if !ok || b.AccessMode != AccessInherit {
		t.Fatalf("expected reloaded github.internal-zone.net with inherit access mode, got %+v (ok=%v)", b, ok)
	}
	if reloaded.Snapshot().Config.Security.AccessMode != AccessInternal {
		t.Fatalf("expected reloaded global access mode internal, got %s", reloaded.Snapshot().Config.Security.AccessMode)
	}
	if reloaded.Snapshot().Config.Panel.Domain != "dash.example.org" {
		t.Fatalf("expected independent panel domain dash.example.org, got %s", reloaded.Snapshot().Config.Panel.Domain)
	}
}

func TestTOTPCodeRFC6238VectorAndValidation(t *testing.T) {
	// RFC 6238 Appendix B SHA1 test secret ("12345678901234567890").
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	code, step, err := TOTPCodeAt(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatalf("TOTPCodeAt: %v", err)
	}
	if step != 1 || code != "287082" {
		t.Fatalf("expected RFC 6238 vector code 287082 at step 1, got code=%s step=%d", code, step)
	}
	if matchedStep, ok := ValidateTOTP(secret, "287082", time.Unix(59, 0)); !ok || matchedStep != 1 {
		t.Fatalf("expected ValidateTOTP match at step 1, got ok=%v step=%d", ok, matchedStep)
	}
	if _, ok := ValidateTOTP(secret, "000000", time.Unix(59, 0)); ok {
		t.Fatal("expected invalid TOTP code to be rejected")
	}
}
