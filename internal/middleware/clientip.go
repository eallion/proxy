package middleware

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/eallion/proxy/internal/config"
)

// ClientInfo carries the verified client IP and detected ingress channel.
type ClientInfo struct {
	IP          netip.Addr
	HasIP       bool
	FromTrusted bool
	Channel     config.AccessMode
}

// ExtractClientInfo resolves the real client IP without trusting spoofed headers from untrusted peers,
// distinguishing direct A-record, private internal network, Cloudflare DNS Proxy, and Cloudflare Tunnel ingress.
func ExtractClientInfo(r *http.Request, snap *config.CompiledSnapshot) ClientInfo {
	peerIP, hasPeer := parseAddrOrHostPort(r.RemoteAddr)
	if !hasPeer {
		return ClientInfo{Channel: config.AccessDirect}
	}
	peerIP = peerIP.Unmap()
	fromTrusted := MatchAnyPrefix(peerIP, snap.TrustedProxies)

	clientIP := peerIP
	hasCFHeader := false
	realIP := netip.Addr{}
	hasRealIP := false

	if fromTrusted {
		hasCFHeader = r.Header.Get("CF-Connecting-IP") != "" ||
			r.Header.Get("CF-Ray") != "" ||
			strings.Contains(strings.ToLower(r.Header.Get("CDN-Loop")), "cloudflare")

		cfIP, hasCFIP := parseSingleHeaderIP(r.Header.Get("CF-Connecting-IP"))
		realIP, hasRealIP = parseSingleHeaderIP(r.Header.Get("X-Real-IP"))
		xff := r.Header.Get("X-Forwarded-For")

		if hasCFIP {
			clientIP = cfIP
		} else if hasRealIP {
			clientIP = realIP
		} else if xff != "" {
			clientIP = resolveFromXFF(xff, peerIP, snap.TrustedProxies)
		}
	}

	channel := config.AccessDirect
	switch {
	case hasCFHeader:
		channel = config.AccessCFTunnel
		if r.Header.Get("Cf-Tunnel-Id") == "" {
			peerIsPublicEdge := !isLocalOrInternal(peerIP, snap.InternalCIDRs)
			realIPIsPublicRelay := hasRealIP && realIP != clientIP &&
				!MatchAnyPrefix(realIP, snap.TrustedProxies) &&
				!isLocalOrInternal(realIP, snap.InternalCIDRs)
			xffHasPublicRelay := hasPublicRelayInXFF(r.Header.Get("X-Forwarded-For"), clientIP, snap.TrustedProxies, snap.InternalCIDRs)

			if peerIsPublicEdge || realIPIsPublicRelay || xffHasPublicRelay {
				channel = config.AccessCFDNS
			}
		}
	case MatchAnyPrefix(clientIP, snap.InternalCIDRs):
		channel = config.AccessInternal
	}

	return ClientInfo{
		IP:          clientIP.Unmap(),
		HasIP:       true,
		FromTrusted: fromTrusted,
		Channel:     channel,
	}
}

func isLocalOrInternal(addr netip.Addr, internal []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	u := addr.Unmap()
	return u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || MatchAnyPrefix(u, internal)
}

func hasPublicRelayInXFF(xff string, clientIP netip.Addr, trusted, internal []netip.Prefix) bool {
	if xff == "" {
		return false
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseAddrOrHostPort(parts[i])
		if !ok {
			continue
		}
		if addr != clientIP && !MatchAnyPrefix(addr, trusted) && !isLocalOrInternal(addr, internal) {
			return true
		}
	}
	return false
}

// MatchAnyPrefix reports whether addr belongs to any CIDR prefix in prefixes.
func MatchAnyPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	u := addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

// RateLimitKey normalizes client IP into IPv4 /32 or IPv6 /64 bucket keys.
func RateLimitKey(addr netip.Addr) string {
	if !addr.IsValid() {
		return "unknown"
	}
	u := addr.Unmap()
	if u.Is6() {
		return netip.PrefixFrom(u, 64).Masked().String()
	}
	return u.String()
}

func parseAddrOrHostPort(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().Unmap(), true
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

func parseSingleHeaderIP(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	return parseAddrOrHostPort(trimmed)
}

// resolveFromXFF walks X-Forwarded-For right-to-left and returns the first non-trusted IP.
func resolveFromXFF(xff string, fallback netip.Addr, trusted []netip.Prefix) netip.Addr {
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseAddrOrHostPort(parts[i])
		if !ok {
			continue
		}
		if !MatchAnyPrefix(addr, trusted) {
			return addr
		}
		fallback = addr
	}
	return fallback
}
