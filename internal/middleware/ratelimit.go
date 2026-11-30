package middleware

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/eallion/proxy/internal/config"
	"golang.org/x/time/rate"
)

type bucketEntry struct {
	limiter  *rate.Limiter
	lastSeen int64
}

// RateLimiter enforces per-IP token-bucket limits with periodic stale entry cleanup.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucketEntry
	rps     rate.Limit
	burst   int
	lastGC  int64
}

func NewRateLimiter(rps float64, burst int) *RateLimiter {
	if rps <= 0 {
		rps = 20
	}
	if burst < 1 {
		burst = 60
	}
	return &RateLimiter{
		buckets: make(map[string]*bucketEntry),
		rps:     rate.Limit(rps),
		burst:   burst,
		lastGC:  time.Now().Unix(),
	}
}

// Reconfigure updates rate parameters when configuration changes.
func (rl *RateLimiter) Reconfigure(rps float64, burst int) {
	if rps <= 0 {
		rps = 20
	}
	if burst < 1 {
		burst = 60
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.rps == rate.Limit(rps) && rl.burst == burst {
		return
	}
	rl.rps = rate.Limit(rps)
	rl.burst = burst
	// Clear existing buckets so new limits take effect immediately.
	rl.buckets = make(map[string]*bucketEntry)
}

// Allow checks whether the client is permitted under request rate limiting rules.
func (rl *RateLimiter) Allow(info ClientInfo, snap *config.CompiledSnapshot) bool {
	if !snap.Config.Security.RateLimit.Enabled {
		return true
	}
	if IsLimitExempt(info, snap) {
		return true
	}
	return rl.allowIP(RateLimitKey(info.IP))
}

// AllowKey checks a custom bucket key unconditionally (e.g. protecting login endpoints against brute force).
func (rl *RateLimiter) AllowKey(key string) bool {
	return rl.allowIP(key)
}

func (rl *RateLimiter) allowIP(key string) bool {
	now := time.Now().Unix()

	rl.mu.Lock()
	if now-rl.lastGC > 120 && len(rl.buckets) > 256 {
		cutoff := now - 600
		for k, entry := range rl.buckets {
			if entry.lastSeen < cutoff {
				delete(rl.buckets, k)
			}
		}
		rl.lastGC = now
	}
	entry, ok := rl.buckets[key]
	if !ok {
		entry = &bucketEntry{
			limiter:  rate.NewLimiter(rl.rps, rl.burst),
			lastSeen: now,
		}
		rl.buckets[key] = entry
	} else {
		entry.lastSeen = now
	}
	lim := entry.limiter
	rl.mu.Unlock()

	return lim.Allow()
}

// Stats tracks lightweight in-memory counters for the panel dashboard.
type Stats struct {
	TotalRequests     atomic.Uint64
	ProxyRequests     atomic.Uint64
	BlockedACL        atomic.Uint64
	RateLimited       atomic.Uint64
	UpstreamError     atomic.Uint64
	ActiveConnections atomic.Int64
}

type StatsSnapshot struct {
	TotalRequests     uint64 `json:"total_requests"`
	ProxyRequests     uint64 `json:"proxy_requests"`
	BlockedACL        uint64 `json:"blocked_acl"`
	RateLimited       uint64 `json:"rate_limited"`
	UpstreamError     uint64 `json:"upstream_error"`
	ActiveConnections int64  `json:"active_connections"`
}

func (s *Stats) Snapshot() StatsSnapshot {
	return StatsSnapshot{
		TotalRequests:     s.TotalRequests.Load(),
		ProxyRequests:     s.ProxyRequests.Load(),
		BlockedACL:        s.BlockedACL.Load(),
		RateLimited:       s.RateLimited.Load(),
		UpstreamError:     s.UpstreamError.Load(),
		ActiveConnections: s.ActiveConnections.Load(),
	}
}
