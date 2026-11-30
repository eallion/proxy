package middleware

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/eallion/proxy/internal/config"
	"golang.org/x/time/rate"
)

// ConnectionLimiter enforces total and per-IP active concurrent proxy connections.
type ConnectionLimiter struct {
	mu         sync.Mutex
	total      int
	byIP       map[string]int
	maxTotal   int
	maxPerIP   int
}

func NewConnectionLimiter(maxTotal, maxPerIP int) *ConnectionLimiter {
	return &ConnectionLimiter{
		byIP:     make(map[string]int),
		maxTotal: maxTotal,
		maxPerIP: maxPerIP,
	}
}

// Reconfigure updates concurrent connection caps without dropping tracked in-flight counts.
func (cl *ConnectionLimiter) Reconfigure(maxTotal, maxPerIP int) {
	cl.mu.Lock()
	cl.maxTotal = maxTotal
	cl.maxPerIP = maxPerIP
	cl.mu.Unlock()
}

// Acquire reserves a concurrent connection slot if within limits, returning an idempotent release func.
func (cl *ConnectionLimiter) Acquire(info ClientInfo, snap *config.CompiledSnapshot) (func(), bool) {
	cfg := snap.Config.Security.ConnectionLimit
	if !cfg.Enabled || IsLimitExempt(info, snap) {
		return func() {}, true
	}

	key := RateLimitKey(info.IP)

	cl.mu.Lock()
	defer cl.mu.Unlock()

	if cl.maxTotal > 0 && cl.total >= cl.maxTotal {
		return nil, false
	}
	if cl.maxPerIP > 0 && cl.byIP[key] >= cl.maxPerIP {
		return nil, false
	}

	cl.total++
	cl.byIP[key]++

	release := sync.OnceFunc(func() {
		cl.mu.Lock()
		if cl.total > 0 {
			cl.total--
		}
		if cur := cl.byIP[key]; cur <= 1 {
			delete(cl.byIP, key)
		} else {
			cl.byIP[key] = cur - 1
		}
		cl.mu.Unlock()
	})
	return release, true
}

const downloadChunkSize = 16 * 1024

// BandwidthLimiter throttles downstream byte throughput globally and per client IP.
type BandwidthLimiter struct {
	mu         sync.Mutex
	globalKBps int64
	perIPKBps  int64
	globalLim  *rate.Limiter
	ipBuckets  map[string]*bucketEntry
	lastGC     int64
}

func NewBandwidthLimiter(globalKBps, perIPKBps int64) *BandwidthLimiter {
	bl := &BandwidthLimiter{
		ipBuckets: make(map[string]*bucketEntry),
		lastGC:    time.Now().Unix(),
	}
	bl.Reconfigure(globalKBps, perIPKBps)
	return bl
}

func (bl *BandwidthLimiter) Reconfigure(globalKBps, perIPKBps int64) {
	if globalKBps < 0 {
		globalKBps = 0
	}
	if perIPKBps < 0 {
		perIPKBps = 0
	}

	bl.mu.Lock()
	defer bl.mu.Unlock()
	if bl.globalLim != nil && bl.globalKBps == globalKBps && bl.perIPKBps == perIPKBps {
		return
	}
	bl.globalKBps = globalKBps
	bl.perIPKBps = perIPKBps
	if globalKBps > 0 {
		bl.globalLim = newByteLimiter(globalKBps)
	} else {
		bl.globalLim = nil
	}
	bl.ipBuckets = make(map[string]*bucketEntry)
}

func newByteLimiter(kbps int64) *rate.Limiter {
	bytesPerSec := float64(kbps) * 1024.0
	burst := max(int(bytesPerSec/4), downloadChunkSize)
	return rate.NewLimiter(rate.Limit(bytesPerSec), burst)
}

func (bl *BandwidthLimiter) limitersForClient(key string) (global, perIP *rate.Limiter) {
	now := time.Now().Unix()

	bl.mu.Lock()
	defer bl.mu.Unlock()

	global = bl.globalLim
	if bl.perIPKBps <= 0 {
		return global, nil
	}

	if now-bl.lastGC > 120 && len(bl.ipBuckets) > 256 {
		cutoff := now - 600
		for k, entry := range bl.ipBuckets {
			if entry.lastSeen < cutoff {
				delete(bl.ipBuckets, k)
			}
		}
		bl.lastGC = now
	}

	entry, ok := bl.ipBuckets[key]
	if !ok {
		entry = &bucketEntry{
			limiter:  newByteLimiter(bl.perIPKBps),
			lastSeen: now,
		}
		bl.ipBuckets[key] = entry
	} else {
		entry.lastSeen = now
	}
	return global, entry.limiter
}

// WrapResponseWriter wraps w with byte-rate pacing when download limiting is enabled and not exempt.
func (bl *BandwidthLimiter) WrapResponseWriter(
	w http.ResponseWriter,
	ctx context.Context,
	info ClientInfo,
	snap *config.CompiledSnapshot,
) http.ResponseWriter {
	cfg := snap.Config.Security.DownloadLimit
	if !cfg.Enabled || IsLimitExempt(info, snap) || (cfg.GlobalRateKBps <= 0 && cfg.PerIPRateKBps <= 0) {
		return w
	}
	global, perIP := bl.limitersForClient(RateLimitKey(info.IP))
	if global == nil && perIP == nil {
		return w
	}
	return &throttledResponseWriter{
		ResponseWriter: w,
		ctx:            ctx,
		global:         global,
		perIP:          perIP,
	}
}

type throttledResponseWriter struct {
	http.ResponseWriter
	ctx    context.Context
	global *rate.Limiter
	perIP  *rate.Limiter
}

func (tw *throttledResponseWriter) Unwrap() http.ResponseWriter {
	return tw.ResponseWriter
}

func (tw *throttledResponseWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > downloadChunkSize {
			chunk = p[:downloadChunkSize]
		}
		if tw.perIP != nil {
			if err := tw.perIP.WaitN(tw.ctx, len(chunk)); err != nil {
				return written, err
			}
		}
		if tw.global != nil {
			if err := tw.global.WaitN(tw.ctx, len(chunk)); err != nil {
				return written, err
			}
		}
		n, err := tw.ResponseWriter.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		p = p[len(chunk):]
	}
	return written, nil
}
