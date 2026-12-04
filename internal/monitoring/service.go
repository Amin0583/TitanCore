package monitoring

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/wallet"
	"github.com/titancore/titancore/proto/agentpb"
)

// BandwidthPoint captures one 1-second sample for a node's 3-minute live bandwidth chart.
type BandwidthPoint struct {
	UnixMS int64  `json:"unix_ms"`
	RXBps  uint64 `json:"rx_bps"`
	TXBps  uint64 `json:"tx_bps"`
}

// NodeLiveResource bundles host telemetry + its rolling 3-minute (180-point) bandwidth history.
type NodeLiveResource struct {
	NodeID        string           `json:"node_id"`
	NodeName      string           `json:"node_name"`
	Host          string           `json:"host"`
	Status        string           `json:"status"`
	CPUPercent    float64          `json:"cpu_percent"`
	RAMUsedMB     uint64           `json:"ram_used_mb"`
	RAMTotalMB    uint64           `json:"ram_total_mb"`
	SwapUsedMB    uint64           `json:"swap_used_mb"`
	SwapTotalMB   uint64           `json:"swap_total_mb"`
	DiskUsedGB    float64          `json:"disk_used_gb"`
	DiskTotalGB   float64          `json:"disk_total_gb"`
	UptimeSeconds int64            `json:"uptime_seconds"`
	Load1         float64          `json:"load1"`
	Load5         float64          `json:"load5"`
	Load15        float64          `json:"load15"`
	RXBps         uint64           `json:"rx_bps"`
	TXBps         uint64           `json:"tx_bps"`
	History3m     []BandwidthPoint `json:"history_3m"`
}

// PeakHourPoint summarizes aggregate bytes and active estimates for each hour (0..23).
type PeakHourPoint struct {
	Hour        int   `json:"hour"`
	TotalBytes  int64 `json:"total_bytes"`
	SampleCount int   `json:"sample_count"`
}

// AdminUsageBreakdown tracks traffic distribution across admins/resellers.
type AdminUsageBreakdown struct {
	AdminID   uuid.UUID `json:"admin_id"`
	Username  string    `json:"username"`
	UsedBytes int64     `json:"used_bytes"`
	UserCount int       `json:"user_count"`
}

// AnalyticsPayload drives Widget #3 (Usage Trend, Online Peak vs Avg, 24h Peak Hours, Admin Breakdown).
type AnalyticsPayload struct {
	TodayBytes      int64                 `json:"today_bytes"`
	OnlineNow       int                   `json:"online_now"`
	OnlinePeak24h   int                   `json:"online_peak_24h"`
	OnlineAvg24h    float64               `json:"online_avg_24h"`
	PeakHours24h    []PeakHourPoint       `json:"peak_hours_24h"`
	AdminBreakdown  []AdminUsageBreakdown `json:"admin_breakdown"`
}

// DashboardStats drives Widget #1 (Stat Cards).
type DashboardStats struct {
	ActiveUsers       int     `json:"active_users"`
	TotalUsers        int     `json:"total_users"`
	OnlineNow         int     `json:"online_now"`
	TodayTrafficBytes int64   `json:"today_traffic_bytes"`
	BalanceAmount     float64 `json:"balance_amount"`
	CurrencyCode      string  `json:"currency_code"`
	QuotaBytes        int64   `json:"quota_bytes"`
	QuotaUsedBytes    int64   `json:"quota_used_bytes"`
}

// DashboardPayload returns all dashboard widget data in one tenant-scoped snapshot.
type DashboardPayload struct {
	Stats         DashboardStats     `json:"stats"`
	Analytics     AnalyticsPayload   `json:"analytics"`
	Health        HealthSummary      `json:"health"`
	ISPMonitor    []ISPQualityMetric `json:"isp_monitor"`
	IranMap       ProvinceMapSummary `json:"iran_map"`
	RecentAudit   []db.AuditLog      `json:"recent_audit"`
	Announcements []db.Announcement  `json:"announcements"`
}

// TorchSnapshot represents one ephemeral non-logged frame streamed to the Live Torch WebSocket.
type TorchSnapshot struct {
	NodeID       string             `json:"node_id"`
	UnixMS       int64              `json:"unix_ms"`
	Flows        []agentpb.TorchFlow `json:"flows"`
	ByProtocol   map[string]uint64  `json:"by_protocol"`
	TopPorts     []PortStat         `json:"top_ports"`
	TopHogs      []agentpb.TorchFlow `json:"top_hogs"`
}

type PortStat struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	TotalBps uint64 `json:"total_bps"`
	Flows    int    `json:"flows"`
}

// Service coordinates all Phase 7 observability engines (Dashboard, Live Resources, Torch, Health, ISP, Logs).
type Service struct {
	store    db.Store
	hub      *nodes.Hub
	wallet   *wallet.Service
	Netwatch *NetwatchEngine
	SysLogs  *SystemLogBuffer

	histMu sync.Mutex
	bwHist map[string][]BandwidthPoint
}

func NewService(store db.Store, hub *nodes.Hub, walletSvc *wallet.Service, netwatch *NetwatchEngine, sysLogs *SystemLogBuffer) *Service {
	if sysLogs == nil {
		sysLogs = NewSystemLogBuffer(1000)
	}
	return &Service{
		store:    store,
		hub:      hub,
		wallet:   walletSvc,
		Netwatch: netwatch,
		SysLogs:  sysLogs,
		bwHist:   make(map[string][]BandwidthPoint),
	}
}

// DashboardSnapshot builds tenant-scoped stats, 24h peak hours, Health Score, ISP Quality, 31-province Iran map, and feeds.
func (s *Service) DashboardSnapshot(ctx context.Context, actor *db.Admin) (*DashboardPayload, error) {
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		id := actor.ID
		tenantID = &id
	}

	users, err := s.store.ListUsers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	userSet := make(map[uuid.UUID]db.User, len(users))
	activeUsers, onlineNow := 0, 0
	for _, u := range users {
		userSet[u.ID] = u
		if u.Status == "active" {
			activeUsers++
		}
		if u.IsOnline {
			onlineNow++
		}
	}

	allDevices, _ := s.store.ListAllDevices(ctx)
	var scopedDevices []db.UserDevice
	for _, d := range allDevices {
		if _, ok := userSet[d.UserID]; ok {
			scopedDevices = append(scopedDevices, d)
		}
	}

	now := time.Now().UTC()
	since7d := now.Add(-7 * 24 * time.Hour)
	allSamples, _ := s.store.ListAllUsageSamples(ctx, since7d)
	var scopedSamples []db.UserUsageSample
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	var todayBytes int64
	peakBuckets := make([]PeakHourPoint, 24)
	for h := 0; h < 24; h++ {
		peakBuckets[h].Hour = h
	}
	since24h := now.Add(-24 * time.Hour)
	for _, smp := range allSamples {
		if _, ok := userSet[smp.UserID]; !ok {
			continue
		}
		scopedSamples = append(scopedSamples, smp)
		tot := smp.RXBytes + smp.TXBytes
		if !smp.BucketAt.Before(todayStart) {
			todayBytes += tot
		}
		if !smp.BucketAt.Before(since24h) {
			hr := smp.BucketAt.UTC().Hour()
			peakBuckets[hr].TotalBytes += tot
			peakBuckets[hr].SampleCount++
		}
	}

	rawConnLogs, _ := s.store.ListConnectionLogs(ctx, nil, 500)
	var scopedConnLogs []db.ConnectionLog
	for _, cl := range rawConnLogs {
		if _, ok := userSet[cl.UserID]; ok {
			scopedConnLogs = append(scopedConnLogs, cl)
		}
	}

	// Admin breakdown
	adminStats := map[uuid.UUID]*AdminUsageBreakdown{}
	if actor != nil && actor.IsSuper {
		admins, _ := s.store.ListAdmins(ctx)
		for _, a := range admins {
			adminStats[a.ID] = &AdminUsageBreakdown{AdminID: a.ID, Username: a.Username}
		}
	} else if actor != nil {
		adminStats[actor.ID] = &AdminUsageBreakdown{AdminID: actor.ID, Username: actor.Username}
	}
	for _, u := range users {
		b, ok := adminStats[u.AdminID]
		if !ok {
			b = &AdminUsageBreakdown{AdminID: u.AdminID, Username: u.AdminID.String()}
			adminStats[u.AdminID] = b
		}
		b.UserCount++
		b.UsedBytes += u.UsedBytes
	}
	breakdown := make([]AdminUsageBreakdown, 0, len(adminStats))
	for _, b := range adminStats {
		breakdown = append(breakdown, *b)
	}
	sort.Slice(breakdown, func(i, j int) bool { return breakdown[i].UsedBytes > breakdown[j].UsedBytes })

	health := ComputeHealthSummary(users, scopedDevices, scopedSamples, scopedConnLogs, now)
	ispMon := ComputeISPQuality(scopedDevices, scopedConnLogs, nil)
	iranMap := BuildProvinceMap(scopedDevices)
	recentAudit, _ := s.store.ListAuditLogs(ctx, tenantID, 20)

	var anns []db.Announcement
	if actor != nil {
		if s.wallet != nil {
			anns, _ = s.wallet.ListAnnouncements(ctx, actor)
		}
	}

	stats := DashboardStats{
		ActiveUsers:       activeUsers,
		TotalUsers:        len(users),
		OnlineNow:         onlineNow,
		TodayTrafficBytes: todayBytes,
	}
	if actor != nil && s.wallet != nil {
		if sum, err := s.wallet.GetSummary(ctx, actor.ID); err == nil {
			stats.BalanceAmount = sum.BalanceAmount
			stats.CurrencyCode = sum.CurrencyCode
			stats.QuotaBytes = sum.QuotaBytes
			stats.QuotaUsedBytes = sum.UsedBytes
		}
	}

	onlinePeak := onlineNow
	for _, b := range peakBuckets {
		if b.SampleCount > onlinePeak {
			onlinePeak = b.SampleCount
		}
	}
	onlineAvg := float64(onlineNow)
	if onlinePeak > onlineNow {
		onlineAvg = float64(onlinePeak+onlineNow) / 2.0
	}

	return &DashboardPayload{
		Stats: stats,
		Analytics: AnalyticsPayload{
			TodayBytes:     todayBytes,
			OnlineNow:      onlineNow,
			OnlinePeak24h:  onlinePeak,
			OnlineAvg24h:   onlineAvg,
			PeakHours24h:   peakBuckets,
			AdminBreakdown: breakdown,
		},
		Health:        health,
		ISPMonitor:    ispMon,
		IranMap:       iranMap,
		RecentAudit:   recentAudit,
		Announcements: anns,
	}, nil
}

// CollectNodeResources polls every node's agent RPC and appends to the 3-minute bandwidth ring buffer.
func (s *Service) CollectNodeResources(ctx context.Context) ([]NodeLiveResource, error) {
	nodeList, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]NodeLiveResource, 0, len(nodeList))
	nowMS := time.Now().UTC().UnixMilli()

	for i := range nodeList {
		n := nodeList[i]
		item := NodeLiveResource{
			NodeID:   n.ID.String(),
			NodeName: n.Name,
			Host:     n.Host,
			Status:   n.Status,
		}
		if s.hub != nil {
			if cli, err := s.hub.ClientForNode(&n); err == nil {
				if resp, err := cli.GetResources(ctx, &agentpb.ResourcesRequest{NodeID: n.ID.String()}); err == nil {
					item.CPUPercent = resp.CPUPercent
					item.RAMUsedMB = resp.RAMUsedMB
					item.RAMTotalMB = resp.RAMTotalMB
					item.SwapUsedMB = resp.SwapUsedMB
					item.SwapTotalMB = resp.SwapTotalMB
					item.DiskUsedGB = resp.DiskUsedGB
					item.DiskTotalGB = resp.DiskTotalGB
					item.UptimeSeconds = resp.UptimeSeconds
					item.Load1 = resp.Load1
					item.Load5 = resp.Load5
					item.Load15 = resp.Load15
					item.RXBps = resp.RXBps
					item.TXBps = resp.TXBps
				}
			}
		}

		s.histMu.Lock()
		hist := append(s.bwHist[item.NodeID], BandwidthPoint{
			UnixMS: nowMS,
			RXBps:  item.RXBps,
			TXBps:  item.TXBps,
		})
		if len(hist) > 180 { // 3 minutes at 1s interval
			hist = hist[len(hist)-180:]
		}
		s.bwHist[item.NodeID] = hist
		histCopy := make([]BandwidthPoint, len(hist))
		copy(histCopy, hist)
		s.histMu.Unlock()

		item.History3m = histCopy
		out = append(out, item)
	}
	return out, nil
}

// SampleLiveTorch queries an agent's ephemeral active flows in memory (zero DB or disk persistence).
func (s *Service) SampleLiveTorch(ctx context.Context, nodeID uuid.UUID, filterIP string, limit int) (*TorchSnapshot, error) {
	n, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cli, err := s.hub.ClientForNode(n)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	resp, err := cli.SampleTorch(ctx, &agentpb.TorchRequest{
		NodeID:   nodeID.String(),
		FilterIP: filterIP,
		Limit:    limit,
	})
	if err != nil {
		return nil, err
	}

	byProto := map[string]uint64{}
	type pk struct {
		port  int
		proto string
	}
	portAgg := map[pk]*PortStat{}
	for _, f := range resp.Flows {
		total := f.RXBps + f.TXBps
		byProto[f.Protocol] += total
		k := pk{port: f.DstPort, proto: f.Protocol}
		ps, ok := portAgg[k]
		if !ok {
			ps = &PortStat{Port: f.DstPort, Protocol: f.Protocol}
			portAgg[k] = ps
		}
		ps.TotalBps += total
		ps.Flows++
	}
	topPorts := make([]PortStat, 0, len(portAgg))
	for _, ps := range portAgg {
		topPorts = append(topPorts, *ps)
	}
	sort.Slice(topPorts, func(i, j int) bool { return topPorts[i].TotalBps > topPorts[j].TotalBps })
	if len(topPorts) > 10 {
		topPorts = topPorts[:10]
	}

	topHogs := make([]agentpb.TorchFlow, len(resp.Flows))
	copy(topHogs, resp.Flows)
	sort.Slice(topHogs, func(i, j int) bool {
		return (topHogs[i].RXBps + topHogs[i].TXBps) > (topHogs[j].RXBps + topHogs[j].TXBps)
	})
	if len(topHogs) > 10 {
		topHogs = topHogs[:10]
	}

	return &TorchSnapshot{
		NodeID:     nodeID.String(),
		UnixMS:     resp.UnixMS,
		Flows:      resp.Flows,
		ByProtocol: byProto,
		TopPorts:   topPorts,
		TopHogs:    topHogs,
	}, nil
}

// ListRemoteNodeLogs fetches live systemd/service logs from a managed node over gRPC.
func (s *Service) ListRemoteNodeLogs(ctx context.Context, nodeID uuid.UUID, service, level string, limit int) ([]agentpb.ServiceLogLine, error) {
	n, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	cli, err := s.hub.ClientForNode(n)
	if err != nil {
		return nil, err
	}
	resp, err := cli.GetServiceLogs(ctx, &agentpb.ServiceLogsRequest{
		NodeID:  nodeID.String(),
		Service: service,
		Level:   level,
		Limit:   limit,
	})
	if err != nil {
		return nil, err
	}
	return resp.Lines, nil
}
