package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// DomainKind identifies the proxy handler type bound to a hostname.
type DomainKind string

const (
	KindRegistry    DomainKind = "registry"
	KindGitHub      DomainKind = "github"
	KindHuggingFace DomainKind = "huggingface"
)

// AccessMode controls which ingress channels may reach the proxy or a bound domain.
type AccessMode string

const (
	AccessInherit  AccessMode = "inherit"
	AccessAny      AccessMode = "any"
	AccessPublic   AccessMode = "public"
	AccessInternal AccessMode = "internal"
	AccessDirect   AccessMode = "direct"
	AccessCFDNS    AccessMode = "cf_dns"
	AccessCFTunnel AccessMode = "cf_tunnel"
)

// ACLMode defines allowlist / blocklist evaluation mode.
type ACLMode string

const (
	ACLDisabled  ACLMode = "disabled"
	ACLAllowlist ACLMode = "allowlist"
	ACLBlocklist ACLMode = "blocklist"
)

type ServerConfig struct {
	Listen         string   `yaml:"listen" json:"listen"`
	ReadTimeout    string   `yaml:"read_timeout" json:"read_timeout"`
	IdleTimeout    string   `yaml:"idle_timeout" json:"idle_timeout"`
	TrustedProxies []string `yaml:"trusted_proxies" json:"trusted_proxies"`
	InternalCIDRs  []string `yaml:"internal_cidrs" json:"internal_cidrs"`
}

type PasskeyRecord struct {
	ID             string `yaml:"id" json:"id"`
	Name           string `yaml:"name" json:"name"`
	CreatedAt      int64  `yaml:"created_at" json:"created_at"`
	CredentialJSON string `yaml:"credential_json" json:"-"`
}

type PanelUser struct {
	Username      string          `yaml:"username" json:"username"`
	PasswordHash  string          `yaml:"password_hash" json:"-"`
	CFAccessEmail string          `yaml:"cf_access_email,omitempty" json:"cf_access_email,omitempty"`
	TOTPEnabled   bool            `yaml:"totp_enabled,omitempty" json:"totp_enabled,omitempty"`
	TOTPSecret    string          `yaml:"totp_secret,omitempty" json:"-"`
	WebAuthnID    string          `yaml:"webauthn_id,omitempty" json:"-"`
	Passkeys      []PasskeyRecord `yaml:"passkeys,omitempty" json:"passkeys,omitempty"`
}

type TurnstileConfig struct {
	SiteKey   string `yaml:"site_key,omitempty" json:"site_key,omitempty"`
	SecretKey string `yaml:"secret_key,omitempty" json:"secret_key,omitempty"`
}

func (t TurnstileConfig) Active() bool {
	return t.SiteKey != "" && t.SecretKey != ""
}

type CFAccessConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	TeamDomain string `yaml:"team_domain,omitempty" json:"team_domain,omitempty"`
	AUD        string `yaml:"aud,omitempty" json:"aud,omitempty"`
}

type PanelConfig struct {
	Domain        string          `yaml:"domain" json:"domain"`
	ExtraDomains  []string        `yaml:"extra_domains" json:"extra_domains"`
	SessionSecret string          `yaml:"session_secret,omitempty" json:"-"`
	Users         []PanelUser     `yaml:"users" json:"users"`
	Turnstile     TurnstileConfig `yaml:"turnstile" json:"turnstile"`
	CFAccess      CFAccessConfig  `yaml:"cf_access" json:"cf_access"`
}

type DockerHubCreds struct {
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"password"`
}

type UpstreamConfig struct {
	Proxy         string         `yaml:"proxy" json:"proxy"`
	Timeout       string         `yaml:"timeout" json:"timeout"`
	TokenCacheTTL string         `yaml:"token_cache_ttl" json:"token_cache_ttl"`
	DockerHub     DockerHubCreds `yaml:"docker_hub" json:"docker_hub"`
}

type DomainBinding struct {
	ID               string     `yaml:"id" json:"id"`
	Domain           string     `yaml:"domain" json:"domain"`
	Kind             DomainKind `yaml:"kind" json:"kind"`
	Upstream         string     `yaml:"upstream,omitempty" json:"upstream,omitempty"`
	AuthRealm        string     `yaml:"auth_realm,omitempty" json:"auth_realm,omitempty"`
	AuthService      string     `yaml:"auth_service,omitempty" json:"auth_service,omitempty"`
	DefaultNamespace string     `yaml:"default_namespace,omitempty" json:"default_namespace,omitempty"`
	Enabled          bool       `yaml:"enabled" json:"enabled"`
	Pinned           bool       `yaml:"pinned,omitempty" json:"pinned,omitempty"`
	AccessMode       AccessMode `yaml:"access_mode" json:"access_mode"`
	RewriteScripts   bool       `yaml:"rewrite_scripts,omitempty" json:"rewrite_scripts,omitempty"`
	RewriteLFS       bool       `yaml:"rewrite_lfs,omitempty" json:"rewrite_lfs,omitempty"`
	RewriteXet       bool       `yaml:"rewrite_xet,omitempty" json:"rewrite_xet,omitempty"`
	Notes            string     `yaml:"notes,omitempty" json:"notes,omitempty"`
}

type RateLimitConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	RequestsPerSecond float64  `yaml:"requests_per_second" json:"requests_per_second"`
	Burst             int      `yaml:"burst" json:"burst"`
	ExemptCIDRs       []string `yaml:"exempt_cidrs" json:"exempt_cidrs"`
}

type ConnectionLimitConfig struct {
	Enabled            bool `yaml:"enabled" json:"enabled"`
	MaxConcurrentTotal int  `yaml:"max_concurrent_total" json:"max_concurrent_total"`
	MaxConcurrentPerIP int  `yaml:"max_concurrent_per_ip" json:"max_concurrent_per_ip"`
}

type DownloadLimitConfig struct {
	Enabled        bool  `yaml:"enabled" json:"enabled"`
	GlobalRateKBps int64 `yaml:"global_rate_kbps" json:"global_rate_kbps"`
	PerIPRateKBps  int64 `yaml:"per_ip_rate_kbps" json:"per_ip_rate_kbps"`
}

type IPACLConfig struct {
	Mode       ACLMode  `yaml:"mode" json:"mode"`
	AllowCIDRs []string `yaml:"allow_cidrs" json:"allow_cidrs"`
	BlockCIDRs []string `yaml:"block_cidrs" json:"block_cidrs"`
}

type RepoACLConfig struct {
	Mode          ACLMode  `yaml:"mode" json:"mode"`
	AllowPatterns []string `yaml:"allow_patterns" json:"allow_patterns"`
	BlockPatterns []string `yaml:"block_patterns" json:"block_patterns"`
}

type SecurityConfig struct {
	AccessMode      AccessMode            `yaml:"access_mode" json:"access_mode"`
	RateLimit       RateLimitConfig       `yaml:"rate_limit" json:"rate_limit"`
	ConnectionLimit ConnectionLimitConfig `yaml:"connection_limit" json:"connection_limit"`
	DownloadLimit   DownloadLimitConfig   `yaml:"download_limit" json:"download_limit"`
	IPACL           IPACLConfig           `yaml:"ip_acl" json:"ip_acl"`
	RepoACL         RepoACLConfig         `yaml:"repo_acl" json:"repo_acl"`
}

type Config struct {
	Server   ServerConfig    `yaml:"server" json:"server"`
	Panel    PanelConfig     `yaml:"panel" json:"panel"`
	Upstream UpstreamConfig  `yaml:"upstream" json:"upstream"`
	Domains  []DomainBinding `yaml:"domains" json:"domains"`
	Security SecurityConfig  `yaml:"security" json:"security"`
}

// CompiledSnapshot holds pre-parsed runtime lookup structures for fast request routing.
type CompiledSnapshot struct {
	Config          Config
	PanelHosts      map[string]struct{}
	DomainByHost    map[string]DomainBinding
	UsersByName     map[string]PanelUser
	UsersByCFEmail  map[string]PanelUser
	TrustedProxies  []netip.Prefix
	InternalCIDRs   []netip.Prefix
	ExemptCIDRs     []netip.Prefix
	AllowCIDRs      []netip.Prefix
	BlockCIDRs      []netip.Prefix
	ReadTimeout     time.Duration
	IdleTimeout     time.Duration
	UpstreamTimeout time.Duration
	TokenCacheTTL   time.Duration
}

// DefaultConfig returns a starter configuration ordered for common registry, GitHub, and HF targets.
func DefaultConfig() Config {
	return Config{
		Server: ServerConfig{
			Listen:      "127.0.0.1:62077",
			ReadTimeout: "30s",
			IdleTimeout: "120s",
			// Only trust local reverse proxies / Docker bridge networks by default.
			TrustedProxies: []string{
				"127.0.0.0/8",
				"::1/128",
				"172.16.0.0/12",
			},
			// Internal private network CIDRs (empty by default; user explicitly enables subnets in panel/config).
			InternalCIDRs: nil,
		},
		Panel: PanelConfig{
			Domain:       "proxy.example.com",
			ExtraDomains: []string{"localhost", "127.0.0.1"},
		},
		Upstream: UpstreamConfig{
			Timeout:       "600s",
			TokenCacheTTL: "4m",
		},
		Domains: []DomainBinding{
			{
				ID:               "docker",
				Domain:           "docker.example.com",
				Kind:             KindRegistry,
				Upstream:         "https://registry-1.docker.io",
				AuthRealm:        "https://auth.docker.io/token",
				AuthService:      "registry.docker.io",
				DefaultNamespace: "library",
				Enabled:          false,
				AccessMode:       AccessInherit,
			},
			{
				ID:             "github",
				Domain:         "github.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://github.com",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:          "ghcr",
				Domain:      "ghcr.example.com",
				Kind:        KindRegistry,
				Upstream:    "https://ghcr.io",
				AuthRealm:   "https://ghcr.io/token",
				AuthService: "ghcr.io",
				Enabled:     false,
				AccessMode:  AccessInherit,
			},
			{
				ID:         "nvcr",
				Domain:     "nvcr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://nvcr.io",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "k8s",
				Domain:     "k8s.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://registry.k8s.io",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "quay",
				Domain:     "quay.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://quay.io",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "mcr",
				Domain:     "mcr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://mcr.microsoft.com",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "ecr",
				Domain:     "ecr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://public.ecr.aws",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "gcr",
				Domain:     "gcr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://gcr.io",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "pkg-us",
				Domain:     "pkg-us.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://us-docker.pkg.dev",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:               "ollama",
				Domain:           "ollama.example.com",
				Kind:             KindRegistry,
				Upstream:         "https://registry.ollama.ai",
				DefaultNamespace: "library",
				Enabled:          false,
				AccessMode:       AccessInherit,
			},
			{
				ID:         "glcr",
				Domain:     "glcr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://registry.gitlab.com",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "lscr",
				Domain:     "lscr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://lscr.io",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "elastic",
				Domain:     "elastic.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://docker.elastic.co",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "cgr",
				Domain:     "cgr.example.com",
				Kind:       KindRegistry,
				Upstream:   "https://cgr.dev",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:             "gitlab",
				Domain:         "gitlab.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://gitlab.com",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "bitbucket",
				Domain:         "bitbucket.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://bitbucket.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "codeberg",
				Domain:         "codeberg.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://codeberg.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "gitea",
				Domain:         "gitea.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://gitea.com",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "forgejo",
				Domain:         "forgejo.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://code.forgejo.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "sourcehut",
				Domain:         "srht.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://git.sr.ht",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "gnome",
				Domain:         "gnome.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://gitlab.gnome.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "kde",
				Domain:         "kde.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://invent.kde.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "debian",
				Domain:         "salsa.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://salsa.debian.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:             "fedora",
				Domain:         "fedora.example.com",
				Kind:           KindGitHub,
				Upstream:       "https://forge.fedoraproject.org",
				Enabled:        false,
				AccessMode:     AccessInherit,
				RewriteScripts: true,
				RewriteLFS:     true,
			},
			{
				ID:         "kernel",
				Domain:     "kernel.example.com",
				Kind:       KindGitHub,
				Upstream:   "https://git.kernel.org",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "gnu",
				Domain:     "savannah.example.com",
				Kind:       KindGitHub,
				Upstream:   "https://git.savannah.gnu.org",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "launchpad",
				Domain:     "launchpad.example.com",
				Kind:       KindGitHub,
				Upstream:   "https://git.launchpad.net",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "sourceforge",
				Domain:     "sf.example.com",
				Kind:       KindGitHub,
				Upstream:   "https://git.code.sf.net",
				Enabled:    false,
				AccessMode: AccessInherit,
			},
			{
				ID:         "huggingface",
				Domain:     "hf.example.com",
				Kind:       KindHuggingFace,
				Upstream:   "https://huggingface.co",
				Enabled:    false,
				AccessMode: AccessInherit,
				RewriteXet: true,
			},
		},
		Security: SecurityConfig{
			AccessMode: AccessAny,
			RateLimit: RateLimitConfig{
				Enabled:           true,
				RequestsPerSecond: 20,
				Burst:             60,
				ExemptCIDRs: []string{
					"127.0.0.0/8",
					"::1/128",
				},
			},
			ConnectionLimit: ConnectionLimitConfig{
				Enabled:            true,
				MaxConcurrentTotal: 256,
				MaxConcurrentPerIP: 16,
			},
			DownloadLimit: DownloadLimitConfig{
				Enabled:        false,
				GlobalRateKBps: 0,
				PerIPRateKBps:  10240,
			},
			IPACL: IPACLConfig{
				Mode: ACLDisabled,
			},
			RepoACL: RepoACLConfig{
				Mode: ACLDisabled,
			},
		},
	}
}

// Store manages thread-safe access and atomic persistence of the active configuration.
type Store struct {
	mu                sync.RWMutex
	path              string
	snapshot          *CompiledSnapshot
	onChange          []func(*CompiledSnapshot)
	bootstrapUsername string
	bootstrapPassword string
}

// Load reads config from path, or creates it from DefaultConfig if createIfMissing is true.
func Load(path string, createIfMissing bool) (*Store, error) {
	cfg := DefaultConfig()
	fileExisted := false

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read config %q: %w", path, err)
			}
		} else {
			fileExisted = true
			var parsed Config
			if err := yaml.Unmarshal(data, &parsed); err != nil {
				return nil, fmt.Errorf("parse config %q: %w", path, err)
			}
			applyDefaults(&parsed)
			cfg = parsed
		}
	}

	var bootUser, bootPass string
	needPersist := false

	if cfg.Panel.SessionSecret == "" {
		secret, err := RandomHex(32)
		if err != nil {
			return nil, fmt.Errorf("generate session secret: %w", err)
		}
		cfg.Panel.SessionSecret = secret
		if fileExisted || createIfMissing {
			needPersist = true
		}
	}

	envUser := strings.TrimSpace(strings.ToLower(os.Getenv("PROXY_ADMIN_USER")))
	envPass := os.Getenv("PROXY_ADMIN_PASSWORD")
	envCFEmail := strings.TrimSpace(strings.ToLower(os.Getenv("PROXY_ADMIN_CF_EMAIL")))

	if envPass != "" {
		targetUser := envUser
		if targetUser == "" {
			targetUser = "admin"
		}
		hash, err := HashPassword(envPass)
		if err != nil {
			return nil, fmt.Errorf("PROXY_ADMIN_PASSWORD: %w", err)
		}
		updated := false
		for i := range cfg.Panel.Users {
			if strings.EqualFold(cfg.Panel.Users[i].Username, targetUser) {
				cfg.Panel.Users[i].PasswordHash = hash
				if envCFEmail != "" {
					cfg.Panel.Users[i].CFAccessEmail = envCFEmail
				}
				updated = true
				break
			}
		}
		if !updated {
			cfg.Panel.Users = append(cfg.Panel.Users, PanelUser{
				Username:      targetUser,
				PasswordHash:  hash,
				CFAccessEmail: envCFEmail,
			})
		}
	} else if len(cfg.Panel.Users) == 0 && createIfMissing {
		targetUser := envUser
		if targetUser == "" {
			targetUser = "admin"
		}
		randPass, err := RandomPassword()
		if err != nil {
			return nil, fmt.Errorf("generate initial admin password: %w", err)
		}
		hash, err := HashPassword(randPass)
		if err != nil {
			return nil, fmt.Errorf("hash initial admin password: %w", err)
		}
		cfg.Panel.Users = []PanelUser{{
			Username:      targetUser,
			PasswordHash:  hash,
			CFAccessEmail: envCFEmail,
		}}
		bootUser = targetUser
		bootPass = randPass
		needPersist = true
	}

	changedWIDs, err := ensureUserWebAuthnIDs(cfg.Panel.Users)
	if err != nil {
		return nil, fmt.Errorf("generate webauthn user id: %w", err)
	}
	if changedWIDs && (fileExisted || createIfMissing) {
		needPersist = true
	}

	if path != "" && ((!fileExisted && createIfMissing) || (fileExisted && needPersist)) {
		if err := writeYAMLAtomic(path, &cfg); err != nil {
			return nil, fmt.Errorf("save config %q: %w", path, err)
		}
	}

	applyEnvOverrides(&cfg)

	snap, err := Compile(cfg)
	if err != nil {
		return nil, err
	}
	return &Store{
		path:              path,
		snapshot:          snap,
		bootstrapUsername: bootUser,
		bootstrapPassword: bootPass,
	}, nil
}

// NewMemoryStore initializes a Store purely in memory (used by tests).
func NewMemoryStore(cfg Config) (*Store, error) {
	applyDefaults(&cfg)
	if cfg.Panel.SessionSecret == "" {
		secret, err := RandomHex(32)
		if err != nil {
			return nil, err
		}
		cfg.Panel.SessionSecret = secret
	}
	if _, err := ensureUserWebAuthnIDs(cfg.Panel.Users); err != nil {
		return nil, err
	}
	snap, err := Compile(cfg)
	if err != nil {
		return nil, err
	}
	return &Store{snapshot: snap}, nil
}

func ensureUserWebAuthnIDs(users []PanelUser) (bool, error) {
	changed := false
	for i := range users {
		if users[i].WebAuthnID == "" {
			wid, err := RandomHex(16)
			if err != nil {
				return false, err
			}
			users[i].WebAuthnID = wid
			changed = true
		}
	}
	return changed, nil
}

// InitialAdminNotice returns the generated username/password when first-run auto-bootstrap occurred.
func (s *Store) InitialAdminNotice() (username, password string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bootstrapUsername, s.bootstrapPassword
}

func (s *Store) Snapshot() *CompiledSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot
}

func (s *Store) Path() string {
	return s.path
}

// OnChange registers a hook invoked synchronously whenever Update succeeds.
func (s *Store) OnChange(fn func(*CompiledSnapshot)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = append(s.onChange, fn)
}

// Update validates, persists (when a file path is configured), and atomically swaps the active snapshot.
func (s *Store) Update(cfg Config) (*CompiledSnapshot, error) {
	applyDefaults(&cfg)
	if _, err := ensureUserWebAuthnIDs(cfg.Panel.Users); err != nil {
		return nil, err
	}
	snap, err := Compile(cfg)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.path != "" {
		if err := writeYAMLAtomic(s.path, &snap.Config); err != nil {
			return nil, fmt.Errorf("save config: %w", err)
		}
	}
	s.snapshot = snap
	for _, fn := range s.onChange {
		fn(snap)
	}
	return snap, nil
}

// Compile validates cfg and builds immutable lookup tables.
func Compile(cfg Config) (*CompiledSnapshot, error) {
	panelDomain := NormalizeHost(cfg.Panel.Domain)
	if panelDomain == "" {
		return nil, errors.New("panel.domain is required")
	}
	cfg.Panel.Domain = panelDomain

	panelHosts := map[string]struct{}{
		panelDomain: {},
	}
	cleanedExtras := make([]string, 0, len(cfg.Panel.ExtraDomains))
	for _, h := range cfg.Panel.ExtraDomains {
		norm := NormalizeHost(h)
		if norm == "" {
			continue
		}
		panelHosts[norm] = struct{}{}
		cleanedExtras = append(cleanedExtras, norm)
	}
	cfg.Panel.ExtraDomains = cleanedExtras

	cfg.Panel.Turnstile.SiteKey = strings.TrimSpace(cfg.Panel.Turnstile.SiteKey)
	cfg.Panel.Turnstile.SecretKey = strings.TrimSpace(cfg.Panel.Turnstile.SecretKey)
	if (cfg.Panel.Turnstile.SiteKey == "") != (cfg.Panel.Turnstile.SecretKey == "") {
		return nil, errors.New("panel.turnstile requires both site_key and secret_key when enabled")
	}

	cfg.Panel.CFAccess.TeamDomain = normalizeCFTeamDomain(cfg.Panel.CFAccess.TeamDomain)
	cfg.Panel.CFAccess.AUD = strings.TrimSpace(cfg.Panel.CFAccess.AUD)
	if cfg.Panel.CFAccess.Enabled {
		if (cfg.Panel.CFAccess.TeamDomain == "") != (cfg.Panel.CFAccess.AUD == "") {
			return nil, errors.New("panel.cf_access requires both team_domain and aud together when using JWT validation")
		}
		if cfg.Panel.CFAccess.TeamDomain != "" && !strings.Contains(cfg.Panel.CFAccess.TeamDomain, ".") {
			return nil, fmt.Errorf("invalid panel.cf_access.team_domain %q", cfg.Panel.CFAccess.TeamDomain)
		}
	}

	if len(cfg.Panel.Users) == 0 {
		return nil, errors.New("panel.users must contain at least one account")
	}

	usersByName := make(map[string]PanelUser, len(cfg.Panel.Users))
	usersByCFEmail := make(map[string]PanelUser, len(cfg.Panel.Users))
	cleanedUsers := make([]PanelUser, 0, len(cfg.Panel.Users))
	for i, u := range cfg.Panel.Users {
		u.Username = strings.TrimSpace(strings.ToLower(u.Username))
		u.CFAccessEmail = strings.TrimSpace(strings.ToLower(u.CFAccessEmail))
		if u.Username == "" || strings.ContainsAny(u.Username, " \t\r\n") {
			return nil, fmt.Errorf("panel.users[%d]: invalid username", i)
		}
		if !strings.HasPrefix(u.PasswordHash, "$pbkdf2-sha256$") {
			return nil, fmt.Errorf("panel.users[%q]: password_hash is invalid or unhashed", u.Username)
		}
		if u.TOTPEnabled && strings.TrimSpace(u.TOTPSecret) == "" {
			return nil, fmt.Errorf("panel.users[%q]: totp_secret is required when totp_enabled is true", u.Username)
		}
		if _, dup := usersByName[u.Username]; dup {
			return nil, fmt.Errorf("duplicate user %q", u.Username)
		}
		if u.CFAccessEmail != "" {
			if !strings.Contains(u.CFAccessEmail, "@") {
				return nil, fmt.Errorf("panel.users[%q]: invalid cf_access_email %q", u.Username, u.CFAccessEmail)
			}
			if _, dup := usersByCFEmail[u.CFAccessEmail]; dup {
				return nil, fmt.Errorf("duplicate cf_access_email %q", u.CFAccessEmail)
			}
			usersByCFEmail[u.CFAccessEmail] = u
		}
		usersByName[u.Username] = u
		cleanedUsers = append(cleanedUsers, u)
	}
	cfg.Panel.Users = cleanedUsers

	trustedProxies, err := parsePrefixes(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("server.trusted_proxies: %w", err)
	}
	internalCIDRs, err := parsePrefixes(cfg.Server.InternalCIDRs)
	if err != nil {
		return nil, fmt.Errorf("server.internal_cidrs: %w", err)
	}
	exemptCIDRs, err := parsePrefixes(cfg.Security.RateLimit.ExemptCIDRs)
	if err != nil {
		return nil, fmt.Errorf("security.rate_limit.exempt_cidrs: %w", err)
	}
	allowCIDRs, err := parsePrefixes(cfg.Security.IPACL.AllowCIDRs)
	if err != nil {
		return nil, fmt.Errorf("security.ip_acl.allow_cidrs: %w", err)
	}
	blockCIDRs, err := parsePrefixes(cfg.Security.IPACL.BlockCIDRs)
	if err != nil {
		return nil, fmt.Errorf("security.ip_acl.block_cidrs: %w", err)
	}

	if cfg.Security.AccessMode == "" {
		cfg.Security.AccessMode = AccessAny
	}
	if !isValidGlobalAccessMode(cfg.Security.AccessMode) {
		return nil, fmt.Errorf("invalid security.access_mode %q", cfg.Security.AccessMode)
	}
	if !isValidACLMode(cfg.Security.IPACL.Mode) {
		return nil, fmt.Errorf("invalid security.ip_acl.mode %q", cfg.Security.IPACL.Mode)
	}
	if !isValidACLMode(cfg.Security.RepoACL.Mode) {
		return nil, fmt.Errorf("invalid security.repo_acl.mode %q", cfg.Security.RepoACL.Mode)
	}
	if cfg.Security.RateLimit.Enabled {
		if cfg.Security.RateLimit.RequestsPerSecond <= 0 {
			return nil, errors.New("security.rate_limit.requests_per_second must be > 0")
		}
		if cfg.Security.RateLimit.Burst < 1 {
			return nil, errors.New("security.rate_limit.burst must be >= 1")
		}
	}
	if cfg.Security.ConnectionLimit.MaxConcurrentTotal < 0 || cfg.Security.ConnectionLimit.MaxConcurrentPerIP < 0 {
		return nil, errors.New("security.connection_limit values must be >= 0")
	}
	if cfg.Security.DownloadLimit.GlobalRateKBps < 0 || cfg.Security.DownloadLimit.PerIPRateKBps < 0 {
		return nil, errors.New("security.download_limit rates must be >= 0")
	}

	if cfg.Upstream.Proxy != "" {
		u, err := url.Parse(cfg.Upstream.Proxy)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("invalid upstream.proxy %q", cfg.Upstream.Proxy)
		}
	}

	readTimeout, err := parseDurationDefault(cfg.Server.ReadTimeout, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("server.read_timeout: %w", err)
	}
	idleTimeout, err := parseDurationDefault(cfg.Server.IdleTimeout, 120*time.Second)
	if err != nil {
		return nil, fmt.Errorf("server.idle_timeout: %w", err)
	}
	upstreamTimeout, err := parseDurationDefault(cfg.Upstream.Timeout, 600*time.Second)
	if err != nil {
		return nil, fmt.Errorf("upstream.timeout: %w", err)
	}
	tokenCacheTTL, err := parseDurationDefault(cfg.Upstream.TokenCacheTTL, 4*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("upstream.token_cache_ttl: %w", err)
	}

	domainByHost := make(map[string]DomainBinding, len(cfg.Domains))
	seenIDs := make(map[string]struct{}, len(cfg.Domains))
	cleanedDomains := make([]DomainBinding, 0, len(cfg.Domains))

	for i, d := range cfg.Domains {
		d.ID = strings.TrimSpace(d.ID)
		d.Domain = NormalizeHost(d.Domain)
		if d.Domain == "" {
			if d.Enabled {
				return nil, fmt.Errorf("domains[%d] (%q): enabled domain binding requires a domain name", i, d.ID)
			}
		} else {
			if _, isPanel := panelHosts[d.Domain]; isPanel {
				return nil, fmt.Errorf("domain %q cannot conflict with panel domain", d.Domain)
			}
			if _, dup := domainByHost[d.Domain]; dup {
				return nil, fmt.Errorf("duplicate domain %q", d.Domain)
			}
		}
		if d.ID == "" {
			if d.Domain != "" {
				d.ID = strings.ReplaceAll(d.Domain, ".", "-")
			} else {
				d.ID = fmt.Sprintf("domain-%d", i+1)
			}
		}
		if _, dupID := seenIDs[d.ID]; dupID {
			return nil, fmt.Errorf("duplicate domain id %q", d.ID)
		}
		seenIDs[d.ID] = struct{}{}

		switch d.Kind {
		case KindRegistry:
			u, err := normalizeHTTPURL(d.Upstream)
			if err != nil {
				return nil, fmt.Errorf("domain %q upstream: %w", d.ID, err)
			}
			d.Upstream = u
			if d.AuthRealm != "" {
				realm, err := normalizeHTTPURL(d.AuthRealm)
				if err != nil {
					return nil, fmt.Errorf("domain %q auth_realm: %w", d.ID, err)
				}
				d.AuthRealm = realm
			}
		case KindGitHub:
			if d.Upstream == "" {
				d.Upstream = "https://github.com"
			} else {
				u, err := normalizeHTTPURL(d.Upstream)
				if err != nil {
					return nil, fmt.Errorf("domain %q upstream: %w", d.ID, err)
				}
				d.Upstream = u
			}
		case KindHuggingFace:
			if d.Upstream == "" {
				d.Upstream = "https://huggingface.co"
			} else {
				u, err := normalizeHTTPURL(d.Upstream)
				if err != nil {
					return nil, fmt.Errorf("domain %q upstream: %w", d.ID, err)
				}
				d.Upstream = u
			}
		default:
			return nil, fmt.Errorf("domain %q invalid kind %q", d.ID, d.Kind)
		}

		if d.AccessMode == "" {
			d.AccessMode = AccessInherit
		}
		if !isValidDomainAccessMode(d.AccessMode) {
			return nil, fmt.Errorf("domain %q invalid access_mode %q", d.ID, d.AccessMode)
		}

		if d.Domain != "" {
			domainByHost[d.Domain] = d
		}
		cleanedDomains = append(cleanedDomains, d)
	}
	cfg.Domains = cleanedDomains

	return &CompiledSnapshot{
		Config:          cfg,
		PanelHosts:      panelHosts,
		DomainByHost:    domainByHost,
		UsersByName:     usersByName,
		UsersByCFEmail:  usersByCFEmail,
		TrustedProxies:  trustedProxies,
		InternalCIDRs:   internalCIDRs,
		ExemptCIDRs:     exemptCIDRs,
		AllowCIDRs:      allowCIDRs,
		BlockCIDRs:      blockCIDRs,
		ReadTimeout:     readTimeout,
		IdleTimeout:     idleTimeout,
		UpstreamTimeout: upstreamTimeout,
		TokenCacheTTL:   tokenCacheTTL,
	}, nil
}

// NormalizeHost strips port, whitespace, and trailing dot, returning lowercase host.
func NormalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if idx := strings.LastIndex(h, "]"); idx != -1 {
			h = h[1:idx]
		}
	} else if host, _, err := splitHostPortLenient(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func normalizeCFTeamDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimRight(s, "/")
	if idx := strings.IndexByte(s, '/'); idx != -1 {
		s = s[:idx]
	}
	return s
}

func splitHostPortLenient(s string) (string, string, error) {
	colon := strings.LastIndexByte(s, ':')
	if colon == -1 {
		return s, "", nil
	}
	// Bare IPv6 without brackets has multiple colons; don't split it as host:port.
	if strings.Count(s, ":") > 1 {
		return s, "", nil
	}
	return s[:colon], s[colon+1:], nil
}

func normalizeHTTPURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("url cannot be empty")
	}
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid url %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return trimmed, nil
}

func parsePrefixes(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", item, err)
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), bits))
	}
	return out, nil
}

func isValidGlobalAccessMode(m AccessMode) bool {
	switch m {
	case AccessAny, AccessPublic, AccessInternal, AccessDirect, AccessCFDNS, AccessCFTunnel:
		return true
	default:
		return false
	}
}

func isValidDomainAccessMode(m AccessMode) bool {
	switch m {
	case AccessInherit, AccessAny, AccessPublic, AccessInternal, AccessDirect, AccessCFDNS, AccessCFTunnel:
		return true
	default:
		return false
	}
}

func isValidACLMode(m ACLMode) bool {
	switch m {
	case "", ACLDisabled, ACLAllowlist, ACLBlocklist:
		return true
	default:
		return false
	}
}

func parseDurationDefault(raw string, fallback time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, errors.New("duration must be positive")
	}
	return d, nil
}

func applyDefaults(cfg *Config) {
	def := DefaultConfig()
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = def.Server.Listen
	}
	if cfg.Server.ReadTimeout == "" {
		cfg.Server.ReadTimeout = def.Server.ReadTimeout
	}
	if cfg.Server.IdleTimeout == "" {
		cfg.Server.IdleTimeout = def.Server.IdleTimeout
	}
	if len(cfg.Server.TrustedProxies) == 0 {
		cfg.Server.TrustedProxies = def.Server.TrustedProxies
	}
	if cfg.Panel.Domain == "" {
		cfg.Panel.Domain = def.Panel.Domain
	}
	if cfg.Upstream.Timeout == "" {
		cfg.Upstream.Timeout = def.Upstream.Timeout
	}
	if cfg.Upstream.TokenCacheTTL == "" {
		cfg.Upstream.TokenCacheTTL = def.Upstream.TokenCacheTTL
	}
	if cfg.Security.AccessMode == "" {
		cfg.Security.AccessMode = AccessAny
	}
	if cfg.Security.RepoACL.Mode == "" {
		cfg.Security.RepoACL.Mode = ACLDisabled
	}
}

func applyEnvOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("PROXY_LISTEN")); v != "" {
		cfg.Server.Listen = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_PANEL_DOMAIN")); v != "" {
		cfg.Panel.Domain = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_TURNSTILE_SITE_KEY")); v != "" {
		cfg.Panel.Turnstile.SiteKey = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_TURNSTILE_SECRET_KEY")); v != "" {
		cfg.Panel.Turnstile.SecretKey = v
	}
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("PROXY_CF_ACCESS_ENABLED"))); v == "true" || v == "1" {
		cfg.Panel.CFAccess.Enabled = true
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_CF_ACCESS_TEAM_DOMAIN")); v != "" {
		cfg.Panel.CFAccess.TeamDomain = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_CF_ACCESS_AUD")); v != "" {
		cfg.Panel.CFAccess.AUD = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_UPSTREAM")); v != "" {
		cfg.Upstream.Proxy = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_DOCKER_HUB_USER")); v != "" {
		cfg.Upstream.DockerHub.Username = v
	}
	if v := strings.TrimSpace(os.Getenv("PROXY_DOCKER_HUB_PASS")); v != "" {
		cfg.Upstream.DockerHub.Password = v
	}
}

func writeYAMLAtomic(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
