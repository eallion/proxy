package server

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

// CFAccessVerifier validates Cloudflare Access JWT assertions against the team's JWKS endpoint,
// or falls back to trusted proxy email headers when configured strictly behind a local gateway.
type CFAccessVerifier struct {
	mu               sync.RWMutex
	getClient        func() *http.Client
	certsURLOverride string
	cachedTeam       string
	keys             map[string]*rsa.PublicKey
	fetchedAt        time.Time
}

func NewCFAccessVerifier(getClient func() *http.Client) *CFAccessVerifier {
	return &CFAccessVerifier{
		getClient: getClient,
		keys:      make(map[string]*rsa.PublicKey),
	}
}

// VerifyRequest returns the verified user email when Cloudflare Access is enabled and valid.
func (v *CFAccessVerifier) VerifyRequest(
	r *http.Request,
	info middleware.ClientInfo,
	snap *config.CompiledSnapshot,
) (string, error) {
	cfg := snap.Config.Panel.CFAccess
	if !cfg.Enabled {
		return "", nil
	}

	// Cryptographic JWT verification mode when team_domain and aud are configured.
	if cfg.TeamDomain != "" && cfg.AUD != "" {
		token := strings.TrimSpace(r.Header.Get("Cf-Access-Jwt-Assertion"))
		if token == "" {
			if c, err := r.Cookie("CF_Authorization"); err == nil {
				token = strings.TrimSpace(c.Value)
			}
		}
		if token == "" {
			return "", errors.New("missing Cf-Access-Jwt-Assertion token")
		}
		return v.verifyJWT(r.Context(), cfg.TeamDomain, cfg.AUD, token)
	}

	// Trusted gateway header fallback (only accepted from configured trusted_proxies).
	if !info.FromTrusted {
		return "", errors.New("Cloudflare Access header rejected from untrusted peer")
	}
	email := strings.TrimSpace(strings.ToLower(r.Header.Get("Cf-Access-Authenticated-User-Email")))
	if email == "" {
		return "", nil
	}
	return email, nil
}

func (v *CFAccessVerifier) verifyJWT(ctx context.Context, teamDomain, expectedAUD, token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed Cloudflare Access JWT")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("invalid JWT header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return "", errors.New("invalid JWT header JSON")
	}
	if hdr.Alg != "RS256" || hdr.Kid == "" {
		return "", fmt.Errorf("unsupported Cloudflare Access JWT alg=%q", hdr.Alg)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("invalid JWT signature encoding")
	}

	pubKey, err := v.getKey(ctx, teamDomain, hdr.Kid)
	if err != nil {
		return "", err
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sig); err != nil {
		return "", errors.New("invalid Cloudflare Access JWT signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("invalid JWT payload encoding")
	}
	var claims struct {
		Iss   string          `json:"iss"`
		Aud   json.RawMessage `json:"aud"`
		Exp   int64           `json:"exp"`
		Nbf   int64           `json:"nbf"`
		Email string          `json:"email"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", errors.New("invalid JWT payload JSON")
	}

	now := time.Now().Unix()
	if claims.Exp <= now {
		return "", errors.New("Cloudflare Access JWT has expired")
	}
	if claims.Nbf > 0 && now+60 < claims.Nbf {
		return "", errors.New("Cloudflare Access JWT is not yet valid")
	}

	expectedIss := "https://" + teamDomain
	if strings.TrimRight(strings.ToLower(claims.Iss), "/") != expectedIss {
		return "", fmt.Errorf("unexpected Cloudflare Access JWT issuer %q", claims.Iss)
	}
	if !audContains(claims.Aud, expectedAUD) {
		return "", errors.New("Cloudflare Access JWT audience mismatch")
	}

	email := strings.TrimSpace(strings.ToLower(claims.Email))
	if email == "" {
		return "", errors.New("Cloudflare Access JWT contains no email claim")
	}
	return email, nil
}

func (v *CFAccessVerifier) getKey(ctx context.Context, teamDomain, kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	fresh := v.cachedTeam == teamDomain && time.Since(v.fetchedAt) < 10*time.Minute
	key := v.keys[kid]
	tooSoon := time.Since(v.fetchedAt) < 15*time.Second
	v.mu.RUnlock()

	if fresh && key != nil {
		return key, nil
	}
	if !fresh || (key == nil && !tooSoon) {
		if err := v.refreshKeys(ctx, teamDomain); err != nil {
			if key != nil {
				return key, nil
			}
			return nil, err
		}
	}

	v.mu.RLock()
	key = v.keys[kid]
	v.mu.RUnlock()
	if key == nil {
		return nil, fmt.Errorf("Cloudflare Access signing key %q not found", kid)
	}
	return key, nil
}

func (v *CFAccessVerifier) refreshKeys(ctx context.Context, teamDomain string) error {
	certsURL := v.certsURLOverride
	if certsURL == "" {
		certsURL = fmt.Sprintf("https://%s/cdn-cgi/access/certs", teamDomain)
	}

	var client *http.Client
	if v.getClient != nil {
		client = v.getClient()
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, certsURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch Cloudflare Access certs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch Cloudflare Access certs HTTP %d", resp.StatusCode)
	}

	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&jwks); err != nil {
		return fmt.Errorf("decode Cloudflare Access certs: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) == 0 {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 {
			continue
		}
		n := new(big.Int).SetBytes(nBytes)
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if n.Sign() <= 0 || e < 3 {
			continue
		}
		parsed[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}

	v.mu.Lock()
	v.cachedTeam = teamDomain
	v.keys = parsed
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func audContains(raw json.RawMessage, expected string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == expected
	}
	var multi []string
	if json.Unmarshal(raw, &multi) == nil {
		for _, item := range multi {
			if item == expected {
				return true
			}
		}
	}
	return false
}
