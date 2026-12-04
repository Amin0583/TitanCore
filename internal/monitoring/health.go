package monitoring

import (
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

// UserHealthReport describes a user's proactive 0-100 health score and behavioral flags.
type UserHealthReport struct {
	UserID    uuid.UUID `json:"user_id"`
	Username  string    `json:"username"`
	Score     int       `json:"score"`
	RiskLevel string    `json:"risk_level"` // healthy, warning, critical
	Flags     []string  `json:"flags"`
}

// GlobalDisruptionAlert triggers automatically when multiple users fail on the same ISP + Protocol.
type GlobalDisruptionAlert struct {
	ISP            string  `json:"isp"`
	Protocol       string  `json:"protocol"`
	AffectedUsers  int     `json:"affected_users"`
	TotalUsers     int     `json:"total_users"`
	FailureRatePct float64 `json:"failure_rate_pct"`
	Message        string  `json:"message"`
	DetectedAt     string  `json:"detected_at"`
}

// HealthSummary bundles global disruption alerts and user health scores.
type HealthSummary struct {
	AverageScore     int                     `json:"average_score"`
	FlaggedCount     int                     `json:"flagged_count"`
	DisruptionAlerts []GlobalDisruptionAlert `json:"disruption_alerts"`
	Users            []UserHealthReport      `json:"users"`
}

// EvaluateUserHealth computes a deterministic 0-100 score per active/recent user per SPEC.md §9.
func EvaluateUserHealth(u db.User, devices []db.UserDevice, samples []db.UserUsageSample, connLogs []db.ConnectionLog, now time.Time) UserHealthReport {
	score := 100
	var flags []string

	// 1. Never connected (>24h since creation, zero lifetime traffic and no devices)
	if u.Status == "active" && now.Sub(u.CreatedAt) > 24*time.Hour && u.LifetimeUsedBytes == 0 && len(devices) == 0 {
		score -= 35
		flags = append(flags, "never_connected_24h")
	}

	// 2. High reconnect churn (>=5 connect/disconnect events in last 24h)
	churnCount := 0
	for _, cl := range connLogs {
		if now.Sub(cl.CreatedAt) <= 24*time.Hour && (cl.Event == "connect" || cl.Event == "disconnect" || cl.Event == "rejected") {
			churnCount++
		}
	}
	if churnCount >= 5 {
		score -= 25
		flags = append(flags, "high_reconnect_churn")
	}

	// 3. Connected without traffic (online or seen within 1h, but 0 bytes RX+TX on devices)
	hasOnlineZero := false
	for _, d := range devices {
		if (d.IsOnline || now.Sub(d.LastSeenAt) <= time.Hour) && d.RXBytes == 0 && d.TXBytes == 0 {
			hasOnlineZero = true
			break
		}
	}
	if hasOnlineZero {
		score -= 25
		flags = append(flags, "connected_no_traffic")
	}

	// 4. Sharp usage drop (>=70% drop in last 24h vs prior 6-day daily average)
	var last24h, prev6d int64
	for _, s := range samples {
		age := now.Sub(s.BucketAt)
		if age <= 24*time.Hour {
			last24h += s.RXBytes + s.TXBytes
		} else if age <= 7*24*time.Hour {
			prev6d += s.RXBytes + s.TXBytes
		}
	}
	prevDailyAvg := float64(prev6d) / 6.0
	if prevDailyAvg > 10*1024*1024 && float64(last24h) < prevDailyAvg*0.30 {
		score -= 20
		flags = append(flags, "sharp_usage_drop")
	}

	// 5. Churned (had prior usage/devices, but silent > 7 days)
	var lastSeen time.Time
	for _, d := range devices {
		if d.LastSeenAt.After(lastSeen) {
			lastSeen = d.LastSeenAt
		}
	}
	if u.LifetimeUsedBytes > 0 && !lastSeen.IsZero() && now.Sub(lastSeen) > 7*24*time.Hour {
		score -= 30
		flags = append(flags, "churned")
	}

	if score < 0 {
		score = 0
	}
	risk := "healthy"
	if score < 50 {
		risk = "critical"
	} else if score < 80 {
		risk = "warning"
	}
	return UserHealthReport{
		UserID:    u.ID,
		Username:  u.Username,
		Score:     score,
		RiskLevel: risk,
		Flags:     flags,
	}
}

// ComputeHealthSummary evaluates all provided users and detects simultaneous (ISP, Protocol) disruptions.
func ComputeHealthSummary(
	users []db.User,
	devices []db.UserDevice,
	samples []db.UserUsageSample,
	connLogs []db.ConnectionLog,
	now time.Time,
) HealthSummary {
	devByUser := map[uuid.UUID][]db.UserDevice{}
	for _, d := range devices {
		devByUser[d.UserID] = append(devByUser[d.UserID], d)
	}
	sampByUser := map[uuid.UUID][]db.UserUsageSample{}
	for _, s := range samples {
		sampByUser[s.UserID] = append(sampByUser[s.UserID], s)
	}
	logByUser := map[uuid.UUID][]db.ConnectionLog{}
	for _, cl := range connLogs {
		logByUser[cl.UserID] = append(logByUser[cl.UserID], cl)
	}

	reports := make([]UserHealthReport, 0, len(users))
	scoreByUser := map[uuid.UUID]UserHealthReport{}
	sumScore := 0
	flagged := 0
	for _, u := range users {
		rep := EvaluateUserHealth(u, devByUser[u.ID], sampByUser[u.ID], logByUser[u.ID], now)
		reports = append(reports, rep)
		scoreByUser[u.ID] = rep
		sumScore += rep.Score
		if len(rep.Flags) > 0 {
			flagged++
		}
	}
	sort.Slice(reports, func(i, j int) bool {
		if reports[i].Score != reports[j].Score {
			return reports[i].Score < reports[j].Score
		}
		return reports[i].Username < reports[j].Username
	})

	avg := 100
	if len(reports) > 0 {
		avg = sumScore / len(reports)
	}

	alerts := DetectGlobalDisruptions(devices, connLogs, scoreByUser, now)
	return HealthSummary{
		AverageScore:     avg,
		FlaggedCount:     flagged,
		DisruptionAlerts: alerts,
		Users:            reports,
	}
}

// DetectGlobalDisruptions triggers alerts when >=3 users (and >=50% affected) fail simultaneously on the same ISP + Protocol.
func DetectGlobalDisruptions(
	devices []db.UserDevice,
	connLogs []db.ConnectionLog,
	health map[uuid.UUID]UserHealthReport,
	now time.Time,
) []GlobalDisruptionAlert {
	type key struct {
		isp   string
		proto string
	}
	totalUsers := map[key]map[uuid.UUID]struct{}{}
	affectedUsers := map[key]map[uuid.UUID]struct{}{}

	ensure := func(k key) {
		if totalUsers[k] == nil {
			totalUsers[k] = map[uuid.UUID]struct{}{}
			affectedUsers[k] = map[uuid.UUID]struct{}{}
		}
	}

	for _, d := range devices {
		isp := NormalizeIranISP(d.ISP)
		proto := d.Protocol
		if proto == "" {
			continue
		}
		k := key{isp: isp, proto: proto}
		ensure(k)
		totalUsers[k][d.UserID] = struct{}{}
		rep := health[d.UserID]
		if hasAnyFlag(rep.Flags, "connected_no_traffic", "high_reconnect_churn", "sharp_usage_drop") {
			affectedUsers[k][d.UserID] = struct{}{}
		}
	}

	for _, cl := range connLogs {
		if now.Sub(cl.CreatedAt) > 2*time.Hour {
			continue
		}
		if cl.ISP == "" || cl.Protocol == "" {
			continue
		}
		k := key{isp: NormalizeIranISP(cl.ISP), proto: cl.Protocol}
		ensure(k)
		totalUsers[k][cl.UserID] = struct{}{}
		if cl.Event == "rejected" || cl.Event == "kicked" || (cl.Event == "disconnect" && cl.RXBytes == 0 && cl.TXBytes == 0) {
			affectedUsers[k][cl.UserID] = struct{}{}
		}
	}

	var alerts []GlobalDisruptionAlert
	for k, tot := range totalUsers {
		aff := affectedUsers[k]
		if len(aff) < 3 {
			continue
		}
		rate := float64(len(aff)) * 100.0 / float64(len(tot))
		if rate >= 50.0 {
			alerts = append(alerts, GlobalDisruptionAlert{
				ISP:            k.isp,
				Protocol:       k.proto,
				AffectedUsers:  len(aff),
				TotalUsers:     len(tot),
				FailureRatePct: rate,
				Message:        fmt.Sprintf("Global Path/ISP Disruption detected on %s via %s (%d/%d users affected)", k.isp, k.proto, len(aff), len(tot)),
				DetectedAt:     now.UTC().Format(time.RFC3339),
			})
		}
	}
	sort.Slice(alerts, func(i, j int) bool {
		return alerts[i].AffectedUsers > alerts[j].AffectedUsers
	})
	return alerts
}

func hasAnyFlag(flags []string, targets ...string) bool {
	for _, f := range flags {
		for _, t := range targets {
			if f == t {
				return true
			}
		}
	}
	return false
}
