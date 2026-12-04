package monitoring

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
)

func TestUserHealthScoreAndGlobalISPDisruption(t *testing.T) {
	now := time.Now().UTC()
	uNever := db.User{
		ID:        uuid.New(),
		Username:  "never_conn",
		Status:    "active",
		CreatedAt: now.Add(-48 * time.Hour),
	}
	repNever := EvaluateUserHealth(uNever, nil, nil, nil, now)
	if repNever.Score != 65 || len(repNever.Flags) != 1 || repNever.Flags[0] != "never_connected_24h" {
		t.Fatalf("unexpected never_connected health report: %+v", repNever)
	}

	// Simulate 3 Irancell WireGuard users simultaneously failing -> must emit GlobalDisruptionAlert.
	var users []db.User
	var devices []db.UserDevice
	var logs []db.ConnectionLog
	for i := 0; i < 4; i++ {
		uid := uuid.New()
		users = append(users, db.User{ID: uid, Username: "u_irancell", Status: "active", CreatedAt: now.Add(-10 * time.Hour)})
		rx, tx := int64(0), int64(0)
		if i == 3 {
			rx, tx = 1024, 1024 // 1 user healthy, 3/4 (75%) connected with zero traffic!
		}
		devices = append(devices, db.UserDevice{
			ID:         uuid.New(),
			UserID:     uid,
			Protocol:   "wg",
			ISP:        "MTN Irancell",
			Province:   "Tehran",
			RXBytes:    rx,
			TXBytes:    tx,
			LastSeenAt: now.Add(-5 * time.Minute),
			IsOnline:   true,
		})
	}
	summary := ComputeHealthSummary(users, devices, nil, logs, now)
	if len(summary.DisruptionAlerts) != 1 {
		t.Fatalf("expected 1 global ISP disruption alert, got %+v", summary.DisruptionAlerts)
	}
	a := summary.DisruptionAlerts[0]
	if a.ISP != "Irancell" || a.Protocol != "wg" || a.AffectedUsers != 3 || a.TotalUsers != 4 {
		t.Fatalf("unexpected disruption alert details: %+v", a)
	}
}

func TestIranISPQualityAnd31ProvinceMobileInference(t *testing.T) {
	u1 := uuid.New()
	u2 := uuid.New()
	devices := []db.UserDevice{
		// User 1 has home Shatel in Isfahan + mobile Irancell geolocating to Tehran (must infer Isfahan!)
		{ID: uuid.New(), UserID: u1, Protocol: "awg", ISP: "Shatel", Province: "Isfahan", RXBytes: 5000, TXBytes: 2000, IsOnline: true},
		{ID: uuid.New(), UserID: u1, Protocol: "wg", ISP: "Irancell", Province: "Tehran", RXBytes: 2000, TXBytes: 1000, IsOnline: true},
		// User 2 on MCI in Fars directly (no home ISP override)
		{ID: uuid.New(), UserID: u2, Protocol: "openvpn", ISP: "Hamrah-e-Aval MCI", Province: "Fars", RXBytes: 0, TXBytes: 0, IsOnline: true},
	}

	ispMetrics := ComputeISPQuality(devices, nil, map[string]int{
		"Shatel":   75,
		"Irancell": 110,
		"MCI":      410,
	})
	if len(ispMetrics) != 13 {
		t.Fatalf("expected all 13 ISP buckets, got %d", len(ispMetrics))
	}
	var mciFound, shatelFound bool
	for _, m := range ispMetrics {
		if m.ISP == "Shatel" {
			shatelFound = true
			if m.Status != "Good" || m.MedianPingMS != 75 {
				t.Fatalf("expected Shatel Good 75ms, got %+v", m)
			}
		}
		if m.ISP == "MCI" {
			mciFound = true
			if m.Status != "Poor" || m.PacketLossPct != 100 {
				t.Fatalf("expected MCI Poor 100%% loss, got %+v", m)
			}
		}
	}
	if !mciFound || !shatelFound {
		t.Fatalf("missing expected ISP metrics")
	}

	provMap := BuildProvinceMap(devices)
	if len(provMap.Provinces) != 31 {
		t.Fatalf("expected strictly 31 Iran provinces, got %d", len(provMap.Provinces))
	}
	if provMap.InferredMobileCount != 1 {
		t.Fatalf("expected 1 inferred mobile device, got %d", provMap.InferredMobileCount)
	}
	for _, p := range provMap.Provinces {
		if p.NameEN == "Isfahan" && (p.DirectDevices != 1 || p.InferredMobile != 1 || p.TotalDevices != 2) {
			t.Fatalf("expected Isfahan direct=1 inferred=1 total=2, got %+v", p)
		}
		if p.NameEN == "Tehran" && p.TotalDevices != 0 {
			t.Fatalf("expected Irancell mobile re-attributed away from Tehran, got %+v", p)
		}
	}
}

type mockNetwatchProber struct {
	fail atomic.Bool
}

func (m *mockNetwatchProber) Probe(_ context.Context, _ db.NetwatchRule) (int, error) {
	if m.fail.Load() {
		return 0, errors.New("probe timeout")
	}
	return 14, nil
}

func TestNetwatchFailThresholdFailoverAndWebhook(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	defer ds.Close()

	var webhookHits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	n1 := &db.Node{Name: "ir-1", Host: "10.0.0.1", IsLocal: true}
	n2 := &db.Node{Name: "de-1", Host: "10.0.0.2", IsLocal: true}
	_ = ds.CreateNode(ctx, n1)
	_ = ds.CreateNode(ctx, n2)

	bakTun := &db.Tunnel{Name: "bak", Method: "gre", EntryNodeID: n1.ID, ExitNodeID: n2.ID, Port: 5000, IsActive: true}
	_ = ds.CreateTunnel(ctx, bakTun)
	priTun := &db.Tunnel{Name: "pri", Method: "amneziawg", EntryNodeID: n1.ID, ExitNodeID: n2.ID, Port: 5001, BackupTunnelID: &bakTun.ID, IsActive: true}
	_ = ds.CreateTunnel(ctx, priTun)
	_ = ds.UpsertNodeRoute(ctx, &db.NodeRoute{NodeID: n1.ID, ExitType: "tunnel", TunnelID: &priTun.ID})

	localAgent := nodes.NewAgentServer("local", t.TempDir(), nil)
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, make([]byte, 32))
	hub, _ := nodes.NewHub(ds, ca, localAgent)

	eng := NewNetwatchEngine(ds, hub, nil)
	eng.SetAllowLocalWebhookForTest(true)
	prober := &mockNetwatchProber{}
	eng.SetProber(prober)

	var tgMsg atomic.Value
	eng.SetTelegramHook(func(_ context.Context, msg string) { tgMsg.Store(msg) })

	rule := &db.NetwatchRule{
		Name:          "Primary AWG Watch",
		TargetType:    "tunnel",
		TargetID:      priTun.ID.String(),
		ProbeType:     "tcp",
		ProbeTarget:   "10.0.0.2:5001",
		FailThreshold: 2,
		Actions:       []string{"failover", "telegram_alert", "webhook"},
		WebhookURL:    whSrv.URL,
		IsEnabled:     true,
	}
	_ = ds.CreateNetwatchRule(ctx, rule)

	// 1st check up
	_, _, _ = eng.EvaluateAll(ctx)
	// Fail #1 (below threshold 2)
	prober.fail.Store(true)
	_, trig1, _ := eng.EvaluateAll(ctx)
	if len(trig1) != 0 {
		t.Fatalf("should not trigger before FailThreshold=2")
	}
	// Fail #2 -> triggers failover + webhook + telegram alert!
	_, trig2, _ := eng.EvaluateAll(ctx)
	if len(trig2) != 1 || trig2[0].State != "down" {
		t.Fatalf("expected netwatch down alert on 2nd fail, got %+v", trig2)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 webhook hit, got %d", webhookHits.Load())
	}
	if tgMsg.Load() == nil {
		t.Fatalf("expected telegram hook notification")
	}
	nr, _ := ds.GetNodeRoute(ctx, n1.ID)
	if nr.TunnelID == nil || *nr.TunnelID != bakTun.ID {
		t.Fatalf("expected Netwatch failover to switch route to backup tunnel, got %+v", nr)
	}

	// Recovery
	prober.fail.Store(false)
	_, trigRec, _ := eng.EvaluateAll(ctx)
	if len(trigRec) != 1 || trigRec[0].State != "recovered" {
		t.Fatalf("expected recovery alert, got %+v", trigRec)
	}
}

func TestEphemeralLiveTorchZeroPersistence(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	defer ds.Close()

	n := &db.Node{Name: "local", Host: "127.0.0.1", IsLocal: true, Status: "online"}
	_ = ds.CreateNode(ctx, n)
	localAgent := nodes.NewAgentServer("local", t.TempDir(), nil)
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, make([]byte, 32))
	hub, _ := nodes.NewHub(ds, ca, localAgent)

	svc := NewService(ds, hub, nil, nil, nil)
	snap, err := svc.SampleLiveTorch(ctx, n.ID, "", 20)
	if err != nil {
		t.Fatalf("SampleLiveTorch failed: %v", err)
	}
	if len(snap.Flows) == 0 || len(snap.TopPorts) == 0 || len(snap.TopHogs) == 0 {
		t.Fatalf("expected populated ephemeral torch snapshot, got %+v", snap)
	}
	// Confirm Live Torch writes ZERO entries to audit/connection logs.
	clogs, _ := ds.ListConnectionLogs(ctx, nil, 100)
	audits, _ := ds.ListAuditLogs(ctx, nil, 100)
	if len(clogs) != 0 || len(audits) != 0 {
		t.Fatalf("expected zero disk/DB logs from Live Torch, got conn=%d audit=%d", len(clogs), len(audits))
	}
}
