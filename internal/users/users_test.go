package users

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/rbac"
	"github.com/titancore/titancore/proto/agentpb"
)

func TestBillingMathGoldenHoursAndDomesticFree(t *testing.T) {
	golden := GoldenHoursConfig{
		Enabled:    true,
		StartHHMM:  "23:00",
		EndHHMM:    "07:00",
		Multiplier: 0.5,
	}
	inWindow := time.Date(2026, 11, 29, 2, 30, 0, 0, time.UTC)
	outWindow := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)

	// 1000 total bytes, 400 domestic -> 600 foreign * 0.5 golden hours = 300 billable
	bill, foreign := ComputeBillableBytes(1000, 400, true, golden, inWindow)
	if foreign != 600 || bill != 300 {
		t.Fatalf("expected foreign=600 billable=300, got foreign=%d billable=%d", foreign, bill)
	}

	// Outside golden hours with domestic free disabled -> full 1000 billable
	bill2, _ := ComputeBillableBytes(1000, 400, false, golden, outWindow)
	if bill2 != 1000 {
		t.Fatalf("expected billable=1000, got %d", bill2)
	}
}

func TestFUPSwitchingAndTCBurstCommands(t *testing.T) {
	u := db.User{
		QuotaBytes:       0,
		UsedBytes:        50 * giB,
		SpeedLimitMbps:   20,
		BurstLimitMbps:   40,
		BurstTimeSec:     10,
		FairUsageEnabled: true,
		FUPBytes:         100 * giB,
		FUPSpeedMbps:     2,
	}
	r1, b1, t1, fup1 := EffectiveSpeedLimits(u)
	if fup1 || r1 != 20 || b1 != 40 || t1 != 10 {
		t.Fatalf("expected pre-FUP rate=20 burst=40, got rate=%d burst=%d fup=%v", r1, b1, fup1)
	}

	u.UsedBytes = 100 * giB
	r2, b2, _, fup2 := EffectiveSpeedLimits(u)
	if !fup2 || r2 != 2 || b2 != 0 {
		t.Fatalf("expected active FUP rate=2 burst=0, got rate=%d burst=%d fup=%v", r2, b2, fup2)
	}

	cmds, err := BuildUserTCCommands("wg0", "10.8.0.5", 20, 40, 10)
	if err != nil || len(cmds) != 3 {
		t.Fatalf("BuildUserTCCommands failed: cmds=%v err=%v", cmds, err)
	}
	if strings.Join(cmds[1], " ") == "" || !strings.Contains(strings.Join(cmds[1], " "), "ceil 40mbit") {
		t.Fatalf("expected burst ceil 40mbit in tc class cmd: %v", cmds[1])
	}
}

func TestScheduleOvernightBoundaries(t *testing.T) {
	sched := db.UserSchedule{
		Enabled: true,
		Days: map[string]db.DaySchedule{
			"sat": {Enabled: true, StartHHMM: "22:00", EndHHMM: "06:00"},
		},
	}
	// Saturday 23:15 -> allowed
	if !IsAllowedBySchedule(sched, time.Date(2026, 11, 28, 23, 15, 0, 0, time.UTC)) {
		t.Fatalf("expected Saturday 23:15 allowed")
	}
	// Sunday 04:30 (overnight carry-over from Saturday) -> allowed
	if !IsAllowedBySchedule(sched, time.Date(2026, 11, 29, 4, 30, 0, 0, time.UTC)) {
		t.Fatalf("expected Sunday 04:30 overnight carry-over allowed")
	}
	// Sunday 06:05 -> blocked
	if IsAllowedBySchedule(sched, time.Date(2026, 11, 29, 6, 5, 0, 0, time.UTC)) {
		t.Fatalf("expected Sunday 06:05 blocked")
	}
}

type failingAgent struct{ *nodes.AgentServer }

func (*failingAgent) SyncUserPeers(context.Context, *agentpb.SyncUserPeersRequest) (*agentpb.SyncUserPeersResponse, error) {
	return &agentpb.SyncUserPeersResponse{OK: false, Message: "simulated agent sync error"}, nil
}

func TestSpilloverRollbackAndResellerCascade(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	cs := cache.NewMemoryStore()
	authSvc, _ := auth.NewService(ctx, ds, cs, config.Config{InitUser: "super", InitPass: "SuperPass!2026"})
	_ = authSvc.Bootstrap(ctx)
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, authSvc.MasterKey())
	hub, _ := nodes.NewHub(ds, ca, nodes.NewAgentServer("local", t.TempDir(), nil))
	svc := NewService(ds, hub, authSvc, authSvc.MasterKey())
	rbacSvc := rbac.NewService(ds)

	// Nodes: n1 full (max=1), n2 spillover available
	n1 := &db.Node{Name: "N1", Host: "127.0.0.1", IsLocal: true, MaxUsers: 1, AutoSpillover: true}
	n2 := &db.Node{Name: "N2", Host: "127.0.0.2", IsLocal: true, MaxUsers: 10, AutoSpillover: true}
	_ = ds.CreateNode(ctx, n1)
	_ = ds.CreateNode(ctx, n2)
	_ = ds.AssignUserSlot(ctx, n1.ID, "preexisting")

	resellerRole, _ := ds.GetRoleByName(ctx, "Reseller")
	reseller, err := rbacSvc.CreateAdmin(ctx, rbac.AdminInput{
		Username:       "ali",
		Password:       "AliPass!2026",
		RoleID:         resellerRole.ID,
		QuotaGB:        1, // 1 GiB reseller quota
		UsernamePrefix: "ali_",
		Guardrails: db.Guardrails{
			MinQuotaGB: 1, MaxQuotaGB: 10,
			MinDurationDays: 1, MaxDurationDays: 30,
			MinSpeedMbps: 1, MaxSpeedMbps: 50,
			MinDevices: 1, MaxDevices: 3,
		},
	})
	if err != nil {
		t.Fatalf("CreateAdmin reseller: %v", err)
	}

	// Create user requesting full n1 -> spills over to n2!
	u, err := svc.CreateUser(ctx, reseller, UserInput{
		Username:       "ali_bob",
		QuotaGB:        5,
		DurationDays:   10,
		ConnLimit:      2,
		SpeedLimitMbps: 10,
		AutoSpillover:  true,
		Bindings:       []BindingInput{{NodeID: n1.ID, Protocols: []string{"wg", "openvpn"}}},
	})
	if err != nil || len(u.Bindings) != 1 || u.Bindings[0].NodeID != n2.ID {
		t.Fatalf("expected auto-spillover to n2, got bindings=%+v err=%v", u, err)
	}

	// Record 1 GiB usage -> hits 100% reseller quota -> cascades reseller_suspended!
	_, err = svc.RecordUsageDelta(ctx, u.ID, giB, 0, 0, time.Now().UTC())
	if err != nil {
		t.Fatalf("RecordUsageDelta: %v", err)
	}
	uAfter, _ := ds.GetUserByID(ctx, u.ID, nil)
	if uAfter.Status != "reseller_suspended" {
		t.Fatalf("expected reseller_suspended on 100%% reseller quota, got %s", uAfter.Status)
	}

	// Resetting user does NOT refund reseller quota
	_, _ = svc.ResetUserUsage(ctx, reseller, u.ID)
	rCheck, _ := ds.GetAdminByID(ctx, reseller.ID)
	if rCheck.UsedBytes < giB {
		t.Fatalf("resetting user must not refund reseller quota")
	}

	// Top up reseller quota -> auto-resumes user!
	rCheck.QuotaBytes = 10 * giB
	_ = ds.UpdateAdmin(ctx, rCheck)
	resumed, err := svc.AutoResumeResellerUsers(ctx, reseller.ID)
	if err != nil || resumed != 1 {
		t.Fatalf("expected 1 auto-resumed user, got %d err=%v", resumed, err)
	}

	// Freeze Time on Manual Disable extends expiry upon re-enable
	uAfter, _ = svc.ToggleUserStatus(ctx, reseller, u.ID, false)
	if uAfter.Status != "disabled" || uAfter.DisabledAt == nil {
		t.Fatalf("expected disabled with frozen timestamp")
	}
	backTime := uAfter.DisabledAt.Add(-2 * time.Hour)
	uAfter.DisabledAt = &backTime
	_ = ds.UpdateUser(ctx, uAfter)
	uReenabled, _ := svc.ToggleUserStatus(ctx, reseller, u.ID, true)
	if uReenabled.PausedSeconds < 7000 {
		t.Fatalf("expected paused_seconds extended by ~2h, got %d", uReenabled.PausedSeconds)
	}

	// Auto-Rollback on Edit Failure
	failHub, _ := nodes.NewHub(ds, ca, &failingAgent{AgentServer: nodes.NewAgentServer("fail", t.TempDir(), nil)})
	failSvc := NewService(ds, failHub, authSvc, authSvc.MasterKey())
	if _, err := failSvc.UpdateUser(ctx, reseller, u.ID, UserInput{
		QuotaGB:        9,
		DurationDays:   10,
		ConnLimit:      2,
		SpeedLimitMbps: 10,
	}); err == nil {
		t.Fatalf("expected error on failing agent sync")
	}
	rolledBack, _ := ds.GetUserByID(ctx, u.ID, nil)
	if rolledBack.QuotaBytes != 5*giB {
		t.Fatalf("expected quota rolled back to 5 GiB, got %d", rolledBack.QuotaBytes)
	}
}

func TestDefaultMasterNodeAndZeroBindingUserCreate(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	defer ds.Close()
	cs := cache.NewMemoryStore()

	authSvc, _ := auth.NewService(ctx, ds, cs, config.Config{InitUser: "super", InitPass: "SuperPass!2026"})
	_ = authSvc.Bootstrap(ctx)
	super, _ := ds.GetAdminByUsername(ctx, "super")

	localAgent := nodes.NewAgentServer("local", t.TempDir(), nil)
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, authSvc.MasterKey())
	hub, _ := nodes.NewHub(ds, ca, localAgent)
	nodesSvc := nodes.NewService(ds, hub, ca, authSvc.MasterKey())

	defNode, err := nodesSvc.EnsureDefaultLocalNode(ctx, "203.0.113.5")
	if err != nil {
		t.Fatalf("EnsureDefaultLocalNode failed: %v", err)
	}
	if !defNode.IsLocal || defNode.EncryptedKeysBackup == "" || defNode.Status != "online" {
		t.Fatalf("expected online Master-Node with initialized key backup, got %+v", defNode)
	}
	rt, err := ds.GetNodeRoute(ctx, defNode.ID)
	if err != nil || rt.ExitType != "direct" {
		t.Fatalf("expected default direct server egress route, got %+v err=%v", rt, err)
	}

	svc := NewService(ds, hub, authSvc, authSvc.MasterKey())
	// Create user with ZERO explicit bindings passed -> auto-binds Master-Node and generates SubToken
	u, err := svc.CreateUser(ctx, super, UserInput{
		Username:     "zero_bind_user",
		QuotaGB:      10,
		DurationDays: 30,
	})
	if err != nil {
		t.Fatalf("CreateUser without explicit bindings failed: %v", err)
	}
	if u.SubToken == "" || len(u.Bindings) != 1 || u.Bindings[0].NodeID != defNode.ID {
		t.Fatalf("expected sub_token + default Master-Node binding, got %+v", u)
	}
}
