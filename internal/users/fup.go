package users

import "github.com/titancore/titancore/internal/db"

// EffectiveSpeedLimits resolves steady rate and MikroTik burst parameters,
// switching to FUP throttled rate once user.UsedBytes >= user.FUPBytes.
func EffectiveSpeedLimits(u db.User) (rateMbps, burstMbps, burstTimeSec int, fupActive bool) {
	if u.FairUsageEnabled && u.FUPBytes > 0 && u.UsedBytes >= u.FUPBytes && u.FUPSpeedMbps > 0 {
		return u.FUPSpeedMbps, 0, 0, true
	}
	rateMbps = u.SpeedLimitMbps
	burstMbps = u.BurstLimitMbps
	burstTimeSec = u.BurstTimeSec
	if burstMbps > 0 && rateMbps > 0 && burstMbps < rateMbps {
		burstMbps = rateMbps
	}
	if burstMbps > 0 && burstTimeSec <= 0 {
		burstTimeSec = 10
	}
	return rateMbps, burstMbps, burstTimeSec, false
}
