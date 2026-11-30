package middleware

import (
	"path"
	"strings"

	"github.com/eallion/proxy/internal/config"
)

// IsLimitExempt reports whether the client IP matches any CIDR exempted from rate/connection/download limits.
func IsLimitExempt(info ClientInfo, snap *config.CompiledSnapshot) bool {
	return info.HasIP && MatchAnyPrefix(info.IP, snap.ExemptCIDRs)
}

// CheckIPACL validates the client IP against configured allowlist or blocklist CIDRs.
func CheckIPACL(info ClientInfo, snap *config.CompiledSnapshot) (bool, string) {
	mode := snap.Config.Security.IPACL.Mode
	switch mode {
	case "", config.ACLDisabled:
		return true, ""
	case config.ACLAllowlist:
		if !info.HasIP || !MatchAnyPrefix(info.IP, snap.AllowCIDRs) {
			return false, "client IP is not in allowlist"
		}
		return true, ""
	case config.ACLBlocklist:
		if info.HasIP && MatchAnyPrefix(info.IP, snap.BlockCIDRs) {
			return false, "client IP is in blocklist"
		}
		return true, ""
	default:
		return false, "invalid IP ACL mode"
	}
}

// EffectiveAccessMode resolves a binding's access policy, falling back to the global security policy when inheriting.
func EffectiveAccessMode(binding config.DomainBinding, snap *config.CompiledSnapshot) config.AccessMode {
	if binding.AccessMode != "" && binding.AccessMode != config.AccessInherit {
		return binding.AccessMode
	}
	if snap != nil && snap.Config.Security.AccessMode != "" {
		return snap.Config.Security.AccessMode
	}
	return config.AccessAny
}

// CheckAccessMode ensures the request ingress channel satisfies the effective global/domain AccessMode.
func CheckAccessMode(info ClientInfo, snap *config.CompiledSnapshot, binding config.DomainBinding) (bool, string) {
	mode := EffectiveAccessMode(binding, snap)
	switch mode {
	case "", config.AccessAny:
		return true, ""
	case config.AccessPublic:
		if info.Channel == config.AccessInternal || (info.HasIP && snap != nil && MatchAnyPrefix(info.IP, snap.InternalCIDRs)) {
			return false, "access is restricted to public IP networks"
		}
		return true, ""
	case config.AccessInternal:
		if info.Channel != config.AccessInternal {
			return false, "access is restricted to private internal networks"
		}
		return true, ""
	case config.AccessDirect:
		if info.Channel != config.AccessDirect {
			return false, "access requires direct public A-record ingress"
		}
		return true, ""
	case config.AccessCFDNS:
		if info.Channel != config.AccessCFDNS {
			return false, "access requires Cloudflare DNS proxy ingress"
		}
		return true, ""
	case config.AccessCFTunnel:
		if info.Channel != config.AccessCFTunnel {
			return false, "access requires Cloudflare Tunnel ingress"
		}
		return true, ""
	default:
		return false, "invalid access mode"
	}
}

// CheckRepoACL evaluates a target repository / owner / resource identifier against wildcard patterns.
// Patterns follow path.Match glob syntax (case-insensitive), e.g. "library/*", "owner/*", "meta-llama/*".
func CheckRepoACL(target string, snap *config.CompiledSnapshot) (bool, string) {
	acl := snap.Config.Security.RepoACL
	if acl.Mode == "" || acl.Mode == config.ACLDisabled {
		return true, ""
	}
	norm := strings.ToLower(strings.Trim(strings.TrimSpace(target), "/"))
	if norm == "" {
		return true, ""
	}

	switch acl.Mode {
	case config.ACLAllowlist:
		if matchAnyPattern(norm, acl.AllowPatterns) {
			return true, ""
		}
		return false, "repository is not in allowlist"
	case config.ACLBlocklist:
		if matchAnyPattern(norm, acl.BlockPatterns) {
			return false, "repository is in blocklist"
		}
		return true, ""
	default:
		return false, "invalid repository ACL mode"
	}
}

func matchAnyPattern(target string, patterns []string) bool {
	for _, raw := range patterns {
		pat := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "/"))
		if pat == "" {
			continue
		}
		if pat == "*" || pat == "**" {
			return true
		}
		// Allow prefix glob like "owner/*" to match nested paths such as "owner/repo/sub".
		if strings.HasSuffix(pat, "/*") {
			prefix := strings.TrimSuffix(pat, "/*")
			if target == prefix || strings.HasPrefix(target, prefix+"/") {
				return true
			}
		}
		if ok, err := path.Match(pat, target); err == nil && ok {
			return true
		}
	}
	return false
}
