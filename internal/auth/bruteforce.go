package auth

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/titancore/titancore/internal/cache"
)

// BruteForceGuard enforces IP-based login failure lockouts via Redis/in-memory cache.
type BruteForceGuard struct {
	cache       cache.Store
	maxAttempts int
	lockWindow  time.Duration
}

// NewBruteForceGuard creates an IP brute-force limiter.
func NewBruteForceGuard(store cache.Store, maxAttempts int, lockWindow time.Duration) *BruteForceGuard {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if lockWindow <= 0 {
		lockWindow = 15 * time.Minute
	}
	return &BruteForceGuard{
		cache:       store,
		maxAttempts: maxAttempts,
		lockWindow:  lockWindow,
	}
}

func failKey(ip string) string { return "auth:fail:" + ip }
func lockKey(ip string) string { return "auth:lock:" + ip }

// IsBlocked returns true and the remaining lockout duration if the client IP is locked out.
func (g *BruteForceGuard) IsBlocked(ctx context.Context, ip string) (bool, time.Duration) {
	if g == nil || g.cache == nil || ip == "" {
		return false, 0
	}
	if _, err := g.cache.Get(ctx, lockKey(ip)); err == nil {
		rem, _ := g.cache.TTL(ctx, lockKey(ip))
		if rem <= 0 {
			rem = g.lockWindow
		}
		return true, rem
	}
	return false, 0
}

// RecordFailure increments failed attempts for ip and locks the IP when threshold is reached.
func (g *BruteForceGuard) RecordFailure(ctx context.Context, ip string) (locked bool, attempts int64, retryAfter time.Duration) {
	if g == nil || g.cache == nil || ip == "" {
		return false, 0, 0
	}
	n, err := g.cache.Incr(ctx, failKey(ip), g.lockWindow)
	if err != nil {
		return false, 0, 0
	}
	if int(n) >= g.maxAttempts {
		_ = g.cache.Set(ctx, lockKey(ip), strconv.FormatInt(n, 10), g.lockWindow)
		return true, n, g.lockWindow
	}
	return false, n, 0
}

// Reset clears failure counters for an IP after successful authentication.
func (g *BruteForceGuard) Reset(ctx context.Context, ip string) {
	if g == nil || g.cache == nil || ip == "" {
		return
	}
	_ = g.cache.Del(ctx, failKey(ip), lockKey(ip))
}

// FormatRetryAfter formats seconds for HTTP Retry-After header.
func FormatRetryAfter(d time.Duration) string {
	secs := int(d.Seconds())
	if secs < 1 {
		secs = 1
	}
	return fmt.Sprintf("%d", secs)
}
