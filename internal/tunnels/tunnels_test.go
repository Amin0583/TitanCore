package tunnels

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
)

type downProber struct {
	downID string
}

func (p downProber) Probe(_ context.Context, tun db.Tunnel, _, _ db.Node) TunnelProbeResult {
	if tun.ID.String() == p.downID {
		return TunnelProbeResult{HealthStatus: "down", PacketLoss: 100}
	}
	return TunnelProbeResult{HealthStatus: "healthy", LatencyMS: 28, PacketLoss: 0, SpeedMbps: 350}
}

func TestTwoSidedBuildersAndValidation(t *testing.T) {
	entry := db.Node{Name: "IR", Host: "198.51.100.1", IPv6: "2001:db8::1"}
	exit := db.Node{Name: "DE", Host: "203.0.113.2", IPv6: "2001:db8::2"}

	for _, method := range []string{"amneziawg", "awg_wss", "spoof", "icmp", "gost", "waterwall", "gre", "ip6gre", "ipip"} {
		tun := db.Tunnel{
			Name:         "T-" + method,
			Method:       method,
			EntryNodeID:  entry.ID,
			ExitNodeID:   exit.ID,
			Mode:         "reverse",
			UseIPv6:      method == "ip6gre",
			Port:         24000,
			MethodConfig: json.RawMessage(`{"transport":"wss","chacha20":true}`),
		}
		// Ensure distinct UUIDs
		exit.ID[0] = 1
		entry.ID[0] = 2
		tun.EntryNodeID = entry.ID
		tun.ExitNodeID = exit.ID

		plan, err := BuildTwoSidedPlan(tun, entry, exit)
		if err != nil {
			t.Fatalf("method %s failed: %v", method, err)
		}
		if len(plan.EntryConfig) == 0 || len(plan.ExitConfig) == 0 {
			t.Fatalf("method %s missing entry/exit configs", method)
		}
		if method == "ip6gre" && !strings.Contains(strings.Join(plan.EntryCommands[0], " "), "mode ip6gre") {
			t.Fatalf("expected ip6gre command, got %v", plan.EntryCommands[0])
		}
	}
}

func TestTunnelOrchestratorFailoverRotationAndOrphanGuard(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	masterKey, _, _ := crypto.ResolveKey("")
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, masterKey)
	hub, _ := nodes.NewHub(ds, ca, nodes.NewAgentServer("local", t.TempDir(), nil))
	svc := NewService(ds, hub)

	nIR := &db.Node{Name: "IR-Entry", Host: "127.0.0.1", IsLocal: true}
	nDE := &db.Node{Name: "DE-Exit", Host: "127.0.0.2", IsLocal: true}
	_ = ds.CreateNode(ctx, nIR)
	_ = ds.CreateNode(ctx, nDE)

	backup, _, err := svc.CreateAndProvision(ctx, TunnelInput{
		Name: "Backup-GRE", Method: "gre", EntryNodeID: nIR.ID, ExitNodeID: nDE.ID, Mode: "normal",
	})
	if err != nil {
		t.Fatalf("create backup tunnel failed: %v", err)
	}

	primary, steps, err := svc.CreateAndProvision(ctx, TunnelInput{
		Name: "Primary-AWG-WSS", Method: "awg_wss", EntryNodeID: nIR.ID, ExitNodeID: nDE.ID,
		Mode: "reverse", RotateInterval: "6h", BackupTunnelID: &backup.ID,
	})
	if err != nil || len(steps) < 3 {
		t.Fatalf("create primary tunnel failed: err=%v steps=%v", err, steps)
	}

	// Assign primary tunnel to IR node route
	_ = ds.UpsertNodeRoute(ctx, &db.NodeRoute{
		NodeID: nIR.ID, ExitType: "tunnel", DefaultTargetID: &primary.ID,
		TunnelID: &primary.ID, BackupTunnelID: &backup.ID, IranDirect: true,
	})

	// Orphan guard blocks deactivation without force=true
	refs, err := svc.DeactivateOrDelete(ctx, primary.ID, false, false)
	if !errors.Is(err, ErrOrphanTunnelWarning) || len(refs) != 1 {
		t.Fatalf("expected ErrOrphanTunnelWarning with 1 ref, got refs=%v err=%v", refs, err)
	}

	// Signature & port rotation updates port and timestamp
	oldPort := primary.Port
	rotated, _, err := svc.RotateSignatureAndPort(ctx, primary.ID)
	if err != nil || rotated.Port == oldPort || rotated.LastRotatedAt == nil {
		t.Fatalf("RotateSignatureAndPort failed: port=%d->%d err=%v", oldPort, rotated.Port, err)
	}

	// Failover switches node_route to backup when primary goes down
	svc.SetProber(downProber{downID: primary.ID.String()})
	failovers, err := svc.RunHealthAndFailover(ctx)
	if err != nil || failovers != 1 {
		t.Fatalf("expected 1 failover, got %d err=%v", failovers, err)
	}
	nr, _ := ds.GetNodeRoute(ctx, nIR.ID)
	if nr.TunnelID == nil || *nr.TunnelID != backup.ID {
		t.Fatalf("expected node_route failed over to backup %s, got %+v", backup.ID, nr.TunnelID)
	}
}
