package routing

import (
	"context"
	"strings"
	"testing"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/outbounds"
)

type mockRoutingProber struct{}

func (mockRoutingProber) Probe(_ context.Context, ob db.Outbound) outbounds.ProbeResult {
	if strings.Contains(ob.Name, "Dead") {
		return outbounds.ProbeResult{OutboundID: ob.ID.String(), HealthStatus: "down", LatencyMS: 0}
	}
	return outbounds.ProbeResult{OutboundID: ob.ID.String(), HealthStatus: "healthy", LatencyMS: 32, CountryCode: "DE"}
}

func TestRoutingServiceOutboundsPoolsMapAndHostOverride(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	masterKey, _, _ := crypto.ResolveKey("")

	node := &db.Node{Name: "IR-Entry", Host: "1.2.3.4", IsLocal: true}
	if err := ds.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, masterKey)
	hub, _ := nodes.NewHub(ds, ca, nodes.NewAgentServer("local", t.TempDir(), nil))
	svc := NewService(ds, hub, masterKey)
	svc.SetProber(mockRoutingProber{})

	if err := svc.SeedDefaultAddressLists(ctx); err != nil {
		t.Fatalf("SeedDefaultAddressLists: %v", err)
	}

	// Create OVPN outbound with credentials
	ob1, err := svc.CreateOVPNOutbound(ctx, node.ID, "OVPN-DE", "client\nremote 9.9.9.9 1194 udp\nscript-security 2\nup /evil\n", "user1", "pass1", true)
	if err != nil || !ob1.HasCredentials || ob1.TableID != 2001 {
		t.Fatalf("CreateOVPNOutbound failed: ob=%+v err=%v", ob1, err)
	}
	ob1.CountryCode = "DE"
	_ = ds.UpdateOutbound(ctx, ob1)

	// Bulk sub import with one dead outbound
	added, _, err := svc.ImportBulkSubscription(ctx, node.ID, "", "vless://11111111-1111-1111-1111-111111111111@de.ex.com:443#DE-Fast\ntrojan://p@bad.ex.com:443#Dead-NL", true)
	if err != nil || len(added) != 2 {
		t.Fatalf("ImportBulkSubscription failed: added=%d err=%v", len(added), err)
	}

	// RemoveFailedOutbounds removes Dead-NL
	removed, err := svc.RemoveFailedOutbounds(ctx, node.ID)
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 failed outbound removed, got %d err=%v", removed, err)
	}

	// Auto-group pools by country
	pools, err := svc.AutoGroupPoolsByCountry(ctx, node.ID)
	if err != nil || len(pools) == 0 {
		t.Fatalf("AutoGroupPoolsByCountry failed: pools=%d err=%v", len(pools), err)
	}

	// Dynamic Config Host Override
	route := &db.NodeRoute{NodeID: node.ID, ExitType: "pool", DefaultTargetID: &pools[0].ID, IranDirect: true, UDPViaOutbound: true, BlockQUIC: true, ConfigHostOverride: "relay.iran.example"}
	_ = ds.UpsertNodeRoute(ctx, route)
	if got := ResolveNodeClientHost(*node, *route); got != "relay.iran.example" {
		t.Fatalf("expected host override, got %q", got)
	}

	// Visual Routing Map & ApplyNodeRouting
	vmap, err := svc.BuildVisualMapForNode(ctx, node.ID)
	if err != nil || len(vmap.Nodes) < 5 || len(vmap.Edges) < 4 {
		t.Fatalf("BuildVisualMapForNode failed: nodes=%d edges=%d err=%v", len(vmap.Nodes), len(vmap.Edges), err)
	}
	applyResp, err := svc.ApplyNodeRouting(ctx, node.ID)
	if err != nil || !applyResp.OK {
		t.Fatalf("ApplyNodeRouting failed: resp=%+v err=%v", applyResp, err)
	}
}
