package users

import (
	"fmt"
	"math"
	"time"
)

// GoldenHoursConfig configures off-peak quota discount windows (SPEC.md §6).
type GoldenHoursConfig struct {
	Enabled    bool    `json:"enabled"`
	StartHHMM  string  `json:"start_hhmm"`  // e.g. "01:00" or "23:00"
	EndHHMM    string  `json:"end_hhmm"`    // e.g. "07:00"
	Multiplier float64 `json:"multiplier"`  // 0.0 (Free), 0.25, 0.50, 0.75
}

// TrafficSettings holds global Phase 4 billing and disconnect policy settings.
type TrafficSettings struct {
	GoldenHours          GoldenHoursConfig `json:"golden_hours"`
	FreezeTimeOnDisable  bool              `json:"freeze_time_on_disable"`
	DisconnectCooldownSec int              `json:"disconnect_cooldown_sec"`
}

// DefaultTrafficSettings returns safe defaults for global traffic controls.
func DefaultTrafficSettings() TrafficSettings {
	return TrafficSettings{
		GoldenHours: GoldenHoursConfig{
			Enabled:    false,
			StartHHMM:  "01:00",
			EndHHMM:    "07:00",
			Multiplier: 0.5,
		},
		FreezeTimeOnDisable:   true,
		DisconnectCooldownSec: 300,
	}
}

// IsInGoldenHours evaluates whether `now` falls inside the configured window (supporting overnight spans).
func IsInGoldenHours(cfg GoldenHoursConfig, now time.Time) bool {
	if !cfg.Enabled {
		return false
	}
	startMin, ok1 := parseHHMM(cfg.StartHHMM)
	endMin, ok2 := parseHHMM(cfg.EndHHMM)
	if !ok1 || !ok2 {
		return false
	}
	curMin := now.Hour()*60 + now.Minute()
	if startMin == endMin {
		return true
	}
	if startMin < endMin {
		return curMin >= startMin && curMin < endMin
	}
	// Overnight span (e.g., 23:00 -> 07:00)
	return curMin >= startMin || curMin < endMin
}

// ComputeBillableBytes applies Domestic Free Traffic + Golden Hours multiplier per ARCHITECTURE.md §4.1.
// Raw totalBytes is preserved separately for analytics; billableBytes is deducted from user and reseller quotas.
func ComputeBillableBytes(
	totalBytes, domesticBytes int64,
	domesticFreeEnabled bool,
	golden GoldenHoursConfig,
	now time.Time,
) (billableBytes int64, foreignBytes int64) {
	if totalBytes < 0 {
		totalBytes = 0
	}
	if domesticBytes < 0 {
		domesticBytes = 0
	}
	if domesticBytes > totalBytes {
		domesticBytes = totalBytes
	}
	foreignBytes = totalBytes - domesticBytes

	base := totalBytes
	if domesticFreeEnabled {
		base = foreignBytes
	}
	mult := 1.0
	if IsInGoldenHours(golden, now) {
		mult = golden.Multiplier
		if mult < 0 {
			mult = 0
		}
		if mult > 1 {
			mult = 1
		}
	}
	billableBytes = int64(math.Round(float64(base) * mult))
	return billableBytes, foreignBytes
}

func parseHHMM(s string) (int, bool) {
	var h, m int
	n, err := fmt.Sscanf(s, "%d:%d", &h, &m)
	if err != nil || n != 2 || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}
