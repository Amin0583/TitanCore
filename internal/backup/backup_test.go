package backup

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/users"
)

func TestBackupRestoreWithIPRewriteSettingsAndJalaliPurge(t *testing.T) {
	ctx := context.Background()
	srcDB := db.NewMemoryStore()
	defer srcDB.Close()
	cs := cache.NewMemoryStore()

	authSvc, _ := auth.NewService(ctx, srcDB, cs, config.Config{
		PanelPath: "/old-secret-panel",
		InitUser:  "super",
		InitPass:  "SuperPass!2026",
	})
	_ = authSvc.Bootstrap(ctx)
	super, _ := srcDB.GetAdminByUsername(ctx, "super")

	localAgent := nodes.NewAgentServer("local", t.TempDir(), nil)
	ca, _ := nodes.LoadOrCreateCA(ctx, srcDB, authSvc.MasterKey())
	hub, _ := nodes.NewHub(srcDB, ca, localAgent)
	usersSvc := users.NewService(srcDB, hub, authSvc, authSvc.MasterKey())

	n := &db.Node{Name: "Master-Local", Host: "198.51.100.10", IsLocal: true, Status: "online"}
	_ = srcDB.CreateNode(ctx, n)
	u, err := usersSvc.CreateUser(ctx, super, users.UserInput{
		Username: "alice", QuotaGB: 25, DurationDays: 30,
		Bindings: []users.BindingInput{{NodeID: n.ID, IsPrimary: true, Protocols: []string{"wg"}}},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// Add historical audit & usage sample inside Jalali 1403/01/01 - 1403/06/31
	inRangeTime, _ := ParseJalaliDate("1403/03/15")
	inRangeTime = inRangeTime.Add(12 * time.Hour)
	_ = srcDB.InsertAuditLog(ctx, &db.AuditLog{ActorUsername: "super", Action: "old.event", CreatedAt: inRangeTime})
	_ = srcDB.InsertUsageSample(ctx, &db.UserUsageSample{UserID: u.ID, BucketAt: inRangeTime, RXBytes: 1000})

	svc := NewService(srcDB)

	// 1. Jalali Purge Preview + Execute (never modifies user quota!)
	prev, _, _, err := svc.PreviewPurgeJalali(ctx, "۱۴۰۳/۰۱/۰۱", "1403/06/31")
	if err != nil || prev.AuditLogsCount != 1 || prev.UsageSamplesCount != 1 {
		t.Fatalf("unexpected Jalali preview: %+v err=%v", prev, err)
	}
	purged, err := svc.ExecutePurgeJalali(ctx, "1403/01/01", "1403/06/31")
	if err != nil || purged.TotalAffectedRecords != 2 {
		t.Fatalf("unexpected Jalali purge result: %+v err=%v", purged, err)
	}
	uAfterPurge, _ := srcDB.GetUserByID(ctx, u.ID, nil)
	if uAfterPurge.QuotaBytes != u.QuotaBytes {
		t.Fatalf("Jalali purge must never alter active user quota")
	}

	// 2. Settings Export/Import excludes panel_path / public_url
	_ = srcDB.SetSetting(ctx, "traffic_settings", json.RawMessage(`{"golden_hours":{"enabled":true}}`))
	exported, err := svc.ExportSettingsJSON(ctx)
	if err != nil {
		t.Fatalf("ExportSettingsJSON failed: %v", err)
	}
	var secCheck map[string]any
	_ = json.Unmarshal(exported["security_settings"], &secCheck)
	if _, hasPath := secCheck["panel_path"]; hasPath {
		t.Fatalf("ExportSettingsJSON must exclude host-specific panel_path")
	}

	// 3. Full Migratable Backup -> Restore to new server with auto-IP rewrite
	archive, err := svc.CreateFullBackupTarGz(ctx, "198.51.100.10")
	if err != nil {
		t.Fatalf("CreateFullBackupTarGz failed: %v", err)
	}
	dstDB := db.NewMemoryStore()
	defer dstDB.Close()
	dstSvc := NewService(dstDB)
	rep, err := dstSvc.RestoreFullBackupTarGz(ctx, archive, "203.0.113.77")
	if err != nil || rep.NodesRestored != 1 || rep.UsersRestored != 1 || rep.IPRewrittenTo != "203.0.113.77" {
		t.Fatalf("RestoreFullBackupTarGz failed: %+v err=%v", rep, err)
	}
	restoredNode, err := dstDB.GetNodeByID(ctx, n.ID)
	if err != nil || restoredNode.Host != "203.0.113.77" {
		t.Fatalf("expected restored node IP auto-rewritten to 203.0.113.77, got %+v err=%v", restoredNode, err)
	}

	// 4. Updater run test
	up := NewUpdaterService(dstDB)
	run, err := up.ExecuteUpdate(ctx, "beta")
	if err != nil || run.Status != "completed" || run.Channel != "beta" {
		t.Fatalf("ExecuteUpdate failed: %+v err=%v", run, err)
	}
}
