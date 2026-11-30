package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"github.com/eallion/proxy/internal/middleware"
)

type dnsLookupClient interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Official Cloudflare IP ranges published at https://www.cloudflare.com/ips-v4 and ips-v6.
var (
	cloudflarePrefixes []netip.Prefix
	virtualNetPrefixes []netip.Prefix
)

func init() {
	rawCF := []string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}
	for _, s := range rawCF {
		if p, err := netip.ParsePrefix(s); err == nil {
			cloudflarePrefixes = append(cloudflarePrefixes, p.Masked())
		}
	}

	// Standard private/CGNAT mesh overlay networks (e.g. Tailscale, WireGuard, ZeroTier)
	// checked in addition to user-configured server.internal_cidrs.
	rawVirtual := []string{
		"100.64.0.0/10",
		"198.18.0.0/15",
	}
	for _, s := range rawVirtual {
		if p, err := netip.ParsePrefix(s); err == nil {
			virtualNetPrefixes = append(virtualNetPrefixes, p.Masked())
		}
	}
}

type DNSBadge struct {
	Category string   `json:"category"` // "cf_tunnel" | "cf_edge" | "internal" | "public"
	Label    string   `json:"label"`
	IPs      []string `json:"ips"`
}

type DomainDNSResult struct {
	Domain string     `json:"domain"`
	CNAME  string     `json:"cname,omitempty"`
	Status string     `json:"status"` // "ok" | "nxdomain" | "error" | "placeholder"
	Error  string     `json:"error,omitempty"`
	IPs    []string   `json:"ips,omitempty"`
	Badges []DNSBadge `json:"badges"`
}

type dnsCacheEntry struct {
	result    DomainDNSResult
	expiresAt time.Time
}

const dnsCacheTTL = 45 * time.Second

func isCloudflareTunnelCNAME(cname string) bool {
	c := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(cname)), ".")
	return strings.HasSuffix(c, ".cfargotunnel.com") || strings.HasSuffix(c, ".fed-cfargotunnel.com")
}

func isResolvedInternalIP(addr netip.Addr, snap *config.CompiledSnapshot) bool {
	if !addr.IsValid() {
		return false
	}
	u := addr.Unmap()
	if u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() {
		return true
	}
	if middleware.MatchAnyPrefix(u, virtualNetPrefixes) {
		return true
	}
	if snap != nil && middleware.MatchAnyPrefix(u, snap.InternalCIDRs) {
		return true
	}
	return false
}

func classifyResolvedDNS(host, cname string, addrs []netip.Addr, err error, snap *config.CompiledSnapshot) DomainDNSResult {
	res := DomainDNSResult{
		Domain: host,
		CNAME:  strings.TrimSuffix(strings.TrimSpace(strings.ToLower(cname)), "."),
		Badges: []DNSBadge{},
	}

	if err != nil && len(addrs) == 0 {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			res.Status = "nxdomain"
			res.Error = "未解析到 DNS 记录"
			return res
		}
		res.Status = "error"
		res.Error = err.Error()
		return res
	}

	tunnelCNAME := isCloudflareTunnelCNAME(res.CNAME)
	seenIP := make(map[string]struct{}, len(addrs))
	cfIPs := make([]string, 0)
	var extraBadges []DNSBadge

	for _, raw := range addrs {
		if !raw.IsValid() {
			continue
		}
		u := raw.Unmap()
		ipStr := u.String()
		if _, dup := seenIP[ipStr]; dup {
			continue
		}
		seenIP[ipStr] = struct{}{}
		res.IPs = append(res.IPs, ipStr)

		switch {
		case isResolvedInternalIP(u, snap):
			extraBadges = append(extraBadges, DNSBadge{
				Category: "internal",
				Label:    "内网 / 虚拟组网 IP",
				IPs:      []string{ipStr},
			})
		case middleware.MatchAnyPrefix(u, cloudflarePrefixes):
			cfIPs = append(cfIPs, ipStr)
		default:
			extraBadges = append(extraBadges, DNSBadge{
				Category: "public",
				Label:    "VPS 公网 IP",
				IPs:      []string{ipStr},
			})
		}
	}

	// Cloudflare Edge CIDR IPs collapse into a single Cloudflare badge when Tunnel vs Proxy share the same CIDR,
	// unless a cfargotunnel.com CNAME explicitly identifies a Cloudflare Tunnel.
	if len(cfIPs) > 0 {
		if tunnelCNAME {
			res.Badges = append(res.Badges, DNSBadge{
				Category: "cf_tunnel",
				Label:    "Cloudflare Tunnel",
				IPs:      cfIPs,
			})
		} else {
			res.Badges = append(res.Badges, DNSBadge{
				Category: "cf_edge",
				Label:    "Cloudflare (DNS Proxy / Tunnel)",
				IPs:      cfIPs,
			})
		}
	} else if tunnelCNAME {
		res.Badges = append(res.Badges, DNSBadge{
			Category: "cf_tunnel",
			Label:    "Cloudflare Tunnel",
			IPs:      []string{},
		})
	}
	res.Badges = append(res.Badges, extraBadges...)

	if len(res.IPs) == 0 && !tunnelCNAME {
		res.Status = "nxdomain"
		res.Error = "未解析到 IP 地址"
		return res
	}
	res.Status = "ok"
	return res
}

func (a *APIHandler) lookupDomainWithCache(ctx context.Context, snap *config.CompiledSnapshot, host string, bypassCache bool) DomainDNSResult {
	cacheKey := host + "|" + strings.Join(snap.Config.Server.InternalCIDRs, ",")
	now := time.Now()

	if !bypassCache {
		a.dnsCacheMu.Lock()
		if a.dnsCache != nil {
			if entry, ok := a.dnsCache[cacheKey]; ok && now.Before(entry.expiresAt) {
				a.dnsCacheMu.Unlock()
				return entry.result
			}
		}
		a.dnsCacheMu.Unlock()
	}

	resolver := a.dnsResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	cname, _ := resolver.LookupCNAME(lookupCtx, host)
	addrs, err := resolver.LookupNetIP(lookupCtx, "ip", host)
	result := classifyResolvedDNS(host, cname, addrs, err, snap)

	// Cache successful lookups and NXDOMAIN briefly; do not pin transient network errors.
	if result.Status == "ok" || result.Status == "nxdomain" {
		a.dnsCacheMu.Lock()
		if a.dnsCache == nil {
			a.dnsCache = make(map[string]dnsCacheEntry)
		}
		a.dnsCache[cacheKey] = dnsCacheEntry{
			result:    result,
			expiresAt: time.Now().Add(dnsCacheTTL),
		}
		a.dnsCacheMu.Unlock()
	}
	return result
}

func (a *APIHandler) handleDomainsDNS(w http.ResponseWriter, r *http.Request) {
	snap := a.store.Snapshot()
	bypassCache := parseBoolQuery(r.URL.Query().Get("refresh"))

	results := make(map[string]DomainDNSResult, len(snap.Config.Domains))
	type job struct {
		id   string
		host string
	}
	jobs := make([]job, 0, len(snap.Config.Domains))

	for _, d := range snap.Config.Domains {
		host := config.NormalizeHost(d.Domain)
		if host == "" || isExamplePlaceholderDomain(host) {
			results[d.ID] = DomainDNSResult{
				Domain: host,
				Status: "placeholder",
				Badges: []DNSBadge{},
			}
			continue
		}
		jobs = append(jobs, job{id: d.ID, host: host})
		if len(jobs) >= 64 {
			break
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, jb := range jobs {
		wg.Add(1)
		go func(item job) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-r.Context().Done():
				return
			}
			res := a.lookupDomainWithCache(r.Context(), snap, item.host, bypassCache)
			mu.Lock()
			results[item.id] = res
			mu.Unlock()
		}(jb)
	}
	wg.Wait()

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at": time.Now().UTC().Format(time.RFC3339),
		"results":    results,
	})
}
