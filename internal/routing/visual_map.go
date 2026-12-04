package routing

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/outbounds"
)

// VisualNode represents one React Flow node in the Visual Routing Map.
type VisualNode struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Category string         `json:"category"` // inbound, rule, pool, outbound, exit
	Position map[string]int `json:"position"`
	Data     map[string]any `json:"data"`
}

// VisualEdge represents one directed React Flow edge.
type VisualEdge struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	Label    string `json:"label,omitempty"`
	Animated bool   `json:"animated,omitempty"`
}

// VisualRoutingMap is consumed directly by React Flow in Routing Center UI.
type VisualRoutingMap struct {
	Nodes []VisualNode `json:"nodes"`
	Edges []VisualEdge `json:"edges"`
}

// BuildVisualRoutingMap constructs the graphical routing topology:
// Inbounds (WG/AWG/OVPN) -> Rules/Iran Direct -> Pools -> Outbounds (with Chains) -> Internet/Direct/Block.
func BuildVisualRoutingMap(
	node db.Node,
	route db.NodeRoute,
	obs []db.Outbound,
	pools []db.OutboundPool,
	rules []db.RoutingRule,
) VisualRoutingMap {
	vNodes := []VisualNode{
		{
			ID:       "in-wg",
			Type:     "default",
			Category: "inbound",
			Position: map[string]int{"x": 40, "y": 40},
			Data:     map[string]any{"label": "WireGuard Inbound", "subtitle": node.Host, "kind": "inbound"},
		},
		{
			ID:       "in-awg",
			Type:     "default",
			Category: "inbound",
			Position: map[string]int{"x": 40, "y": 150},
			Data:     map[string]any{"label": "AmneziaWG Inbound", "subtitle": "Obfuscated", "kind": "inbound"},
		},
		{
			ID:       "in-ovpn",
			Type:     "default",
			Category: "inbound",
			Position: map[string]int{"x": 40, "y": 260},
			Data:     map[string]any{"label": "OpenVPN Inbound", "subtitle": "0.0.0.0", "kind": "inbound"},
		},
		{
			ID:       "router-core",
			Type:     "default",
			Category: "rule",
			Position: map[string]int{"x": 300, "y": 150},
			Data: map[string]any{
				"label":       "sing-box + PBR Core",
				"iran_direct": route.IranDirect,
				"block_quic":  route.BlockQUIC,
				"udp_ob":      route.UDPViaOutbound,
				"kind":        "router",
			},
		},
	}

	vEdges := []VisualEdge{
		{ID: "e-wg-core", Source: "in-wg", Target: "router-core", Animated: true},
		{ID: "e-awg-core", Source: "in-awg", Target: "router-core", Animated: true},
		{ID: "e-ovpn-core", Source: "in-ovpn", Target: "router-core", Animated: true},
	}

	vNodes = append(vNodes,
		VisualNode{
			ID: "exit-direct", Type: "output", Category: "exit",
			Position: map[string]int{"x": 960, "y": 40},
			Data:     map[string]any{"label": "Direct / Iran Direct", "kind": "direct"},
		},
		VisualNode{
			ID: "exit-block", Type: "output", Category: "exit",
			Position: map[string]int{"x": 960, "y": 320},
			Data:     map[string]any{"label": "Blackhole / Block", "kind": "block"},
		},
		VisualNode{
			ID: "exit-internet", Type: "output", Category: "exit",
			Position: map[string]int{"x": 960, "y": 170},
			Data:     map[string]any{"label": "Global Internet", "kind": "internet"},
		},
	)

	if route.IranDirect {
		vEdges = append(vEdges, VisualEdge{
			ID: "e-core-ir", Source: "router-core", Target: "exit-direct", Label: "Iran Direct (.ir)",
		})
	}
	if route.BlockQUIC {
		vEdges = append(vEdges, VisualEdge{
			ID: "e-core-quic", Source: "router-core", Target: "exit-block", Label: "Block QUIC 443",
		})
	}

	// Rules layer
	ruleY := 40
	for _, r := range rules {
		if !r.IsEnabled {
			continue
		}
		rid := "rule-" + r.ID.String()[:8]
		vNodes = append(vNodes, VisualNode{
			ID: rid, Type: "default", Category: "rule",
			Position: map[string]int{"x": 510, "y": ruleY},
			Data:     map[string]any{"label": r.Name, "priority": r.Priority, "kind": "rule", "rule_id": r.ID},
		})
		vEdges = append(vEdges, VisualEdge{
			ID: "e-core-" + rid, Source: "router-core", Target: rid, Label: fmt.Sprintf("#%d", r.Priority),
		})
		targetNode := mapTargetNodeID(r.TargetType, r.TargetID)
		vEdges = append(vEdges, VisualEdge{
			ID: "e-" + rid + "-" + targetNode, Source: rid, Target: targetNode, Animated: true,
		})
		ruleY += 85
	}

	// Pools layer
	poolY := 40
	for _, pl := range pools {
		pid := outbounds.PoolTag(pl.ID)
		vNodes = append(vNodes, VisualNode{
			ID: pid, Type: "default", Category: "pool",
			Position: map[string]int{"x": 520, "y": maxInt(ruleY+20, poolY)},
			Data: map[string]any{
				"label":       pl.Name,
				"strategy":    pl.Strategy,
				"kill_switch": pl.KillSwitch,
				"kind":        "pool",
				"pool_id":     pl.ID,
			},
		})
		for _, mid := range pl.MemberIDs {
			oid := outbounds.OutboundTag(mid)
			vEdges = append(vEdges, VisualEdge{
				ID: "e-" + pid + "-" + oid, Source: pid, Target: oid, Animated: true,
			})
		}
		poolY += 95
	}

	// Outbounds layer
	obY := 40
	for _, ob := range obs {
		oid := outbounds.OutboundTag(ob.ID)
		vNodes = append(vNodes, VisualNode{
			ID: oid, Type: "default", Category: "outbound",
			Position: map[string]int{"x": 740, "y": obY},
			Data: map[string]any{
				"label":         ob.Name,
				"outbound_type": ob.Type,
				"country_code":  ob.CountryCode,
				"latency_ms":    ob.LatencyMS,
				"health_status": ob.HealthStatus,
				"iface_name":    ob.IfaceName,
				"kind":          "outbound",
				"outbound_id":   ob.ID,
			},
		})
		if ob.ChainOutboundID != nil && *ob.ChainOutboundID != uuid.Nil {
			nextID := outbounds.OutboundTag(*ob.ChainOutboundID)
			vEdges = append(vEdges, VisualEdge{
				ID: "e-chain-" + oid + "-" + nextID, Source: oid, Target: nextID, Label: "Chain", Animated: true,
			})
		} else if ob.Type == "blackhole" {
			vEdges = append(vEdges, VisualEdge{ID: "e-" + oid + "-blk", Source: oid, Target: "exit-block"})
		} else {
			vEdges = append(vEdges, VisualEdge{ID: "e-" + oid + "-net", Source: oid, Target: "exit-internet", Animated: true})
		}
		obY += 95
	}

	// Default final route edge
	defTarget := mapTargetNodeID(route.ExitType, route.DefaultTargetID)
	vEdges = append(vEdges, VisualEdge{
		ID: "e-default-exit", Source: "router-core", Target: defTarget, Label: "Default Exit", Animated: true,
	})

	return VisualRoutingMap{Nodes: vNodes, Edges: vEdges}
}

func mapTargetNodeID(targetType string, targetID *uuid.UUID) string {
	switch targetType {
	case "block":
		return "exit-block"
	case "outbound":
		if targetID != nil && *targetID != uuid.Nil {
			return outbounds.OutboundTag(*targetID)
		}
	case "pool":
		if targetID != nil && *targetID != uuid.Nil {
			return outbounds.PoolTag(*targetID)
		}
	}
	return "exit-direct"
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
