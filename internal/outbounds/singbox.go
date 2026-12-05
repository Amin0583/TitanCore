package outbounds

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

// SingBoxConfigInput collects all node state needed to synthesize `/etc/titancore/sing-box.json`.
type SingBoxConfigInput struct {
	Route        db.NodeRoute
	Outbounds    []db.Outbound
	Pools        []db.OutboundPool
	Rules        []db.RoutingRule
	AddressLists []db.AddressList
}

// OutboundTag returns the canonical sing-box outbound tag for an Outbound UUID.
func OutboundTag(id uuid.UUID) string { return "ob-" + id.String()[:8] }

// PoolTag returns the canonical sing-box balancer tag for an OutboundPool UUID.
func PoolTag(id uuid.UUID) string { return "pool-" + id.String()[:8] }

// GenerateSingBoxConfig builds a complete sing-box JSON configuration unifying
// OpenVPN/WG/AWG `bind_interface` outbounds, Proxy outbounds, Chaining, Pools, Iran Direct,
// Block QUIC, UDP-via-outbound, Address Lists, and custom JSON inspector overrides.
func GenerateSingBoxConfig(in SingBoxConfigInput) (json.RawMessage, error) {
	obByID := make(map[uuid.UUID]db.Outbound, len(in.Outbounds))
	for _, ob := range in.Outbounds {
		obByID[ob.ID] = ob
	}
	poolByID := make(map[uuid.UUID]db.OutboundPool, len(in.Pools))
	for _, pl := range in.Pools {
		poolByID[pl.ID] = pl
	}
	listByID := make(map[uuid.UUID]db.AddressList, len(in.AddressLists))
	for _, al := range in.AddressLists {
		listByID[al.ID] = al
	}

	inbounds := []map[string]any{
		{
			"type":       "tun",
			"tag":        "sb-tun-in",
			"interface_name": "sb-tun0",
			"inet4_address":  "172.19.0.1/30",
			"auto_route":     false, // PBR rules handle per-subnet/per-user capture cleanly
			"strict_route":   false,
			"stack":          "system",
			"sniff":          true,
		},
		{
			"type":        "mixed",
			"tag":         "sb-probe-in",
			"listen":      "127.0.0.1",
			"listen_port": 10809,
		},
	}

	sbOutbounds := []map[string]any{
		{"type": "direct", "tag": "direct"},
		{"type": "block", "tag": "block"},
		{"type": "dns", "tag": "dns-out"},
	}

	for _, ob := range in.Outbounds {
		entry := buildSingBoxOutbound(ob, obByID)
		if entry != nil {
			sbOutbounds = append(sbOutbounds, entry)
		}
	}

	for _, pl := range in.Pools {
		var memberTags []string
		for _, mid := range pl.MemberIDs {
			m, ok := obByID[mid]
			if !ok {
				continue
			}
			// If KillSwitch is enabled and member is down, exclude; if all excluded, fallback or blackhole handles it
			if pl.KillSwitch && m.HealthStatus == "down" {
				continue
			}
			memberTags = append(memberTags, OutboundTag(mid))
		}
		if len(memberTags) == 0 {
			if pl.KillSwitch {
				memberTags = []string{"block"}
			} else if pl.FallbackOutboundID != nil {
				if _, ok := obByID[*pl.FallbackOutboundID]; ok {
					memberTags = []string{OutboundTag(*pl.FallbackOutboundID)}
				}
			}
			if len(memberTags) == 0 {
				memberTags = []string{"direct"}
			}
		}

		if pl.Strategy == "lowest_ping" || pl.Strategy == "least_load" {
			sbOutbounds = append(sbOutbounds, map[string]any{
				"type":      "urltest",
				"tag":       PoolTag(pl.ID),
				"outbounds": memberTags,
				"url":       "https://cp.cloudflare.com/generate_204",
				"interval":  "30s",
				"tolerance": 30,
			})
		} else {
			sbOutbounds = append(sbOutbounds, map[string]any{
				"type":      "selector",
				"tag":       PoolTag(pl.ID),
				"outbounds": memberTags,
				"default":   memberTags[0],
			})
		}
	}

	routeRules := []map[string]any{
		{"protocol": "dns", "outbound": "dns-out"},
	}

	if in.Route.BlockQUIC {
		routeRules = append(routeRules, map[string]any{
			"network":  "udp",
			"port":     []int{443},
			"outbound": "block",
		})
	}

	if in.Route.IranDirect {
		irRule := map[string]any{
			"geosite":  []string{"ir"},
			"geoip":    []string{"ir"},
			"outbound": "direct",
		}
		var domains, cidrs []string
		for _, entry := range in.Route.IranDirectWhitelist {
			e := strings.TrimSpace(entry)
			if e == "" {
				continue
			}
			if strings.Contains(e, "/") || isLikelyIP(e) {
				cidrs = append(cidrs, e)
			} else {
				domains = append(domains, e)
			}
		}
		if len(domains) > 0 {
			irRule["domain_suffix"] = domains
		}
		if len(cidrs) > 0 {
			irRule["ip_cidr"] = cidrs
		}
		routeRules = append(routeRules, irRule)
	}

	for _, rule := range in.Rules {
		if !rule.IsEnabled {
			continue
		}
		target := resolveTargetTag(rule.TargetType, rule.TargetID, obByID, poolByID)
		sr := map[string]any{"outbound": target}

		domains := append([]string(nil), rule.Match.Domains...)
		cidrs := append([]string(nil), rule.Match.IPs...)
		for _, lid := range rule.Match.AddressListIDs {
			if al, ok := listByID[lid]; ok {
				for _, entry := range al.Entries {
					e := strings.TrimSpace(entry)
					if e == "" {
						continue
					}
					if strings.Contains(e, "/") || isLikelyIP(e) {
						cidrs = append(cidrs, e)
					} else {
						domains = append(domains, e)
					}
				}
			}
		}
		if len(domains) > 0 {
			sr["domain_suffix"] = domains
		}
		if len(rule.Match.GeoSite) > 0 {
			sr["geosite"] = rule.Match.GeoSite
		}
		if len(cidrs) > 0 {
			sr["ip_cidr"] = cidrs
		}
		if len(rule.Match.GeoIP) > 0 {
			sr["geoip"] = rule.Match.GeoIP
		}
		if len(rule.Match.Ports) > 0 {
			sr["port_range"] = rule.Match.Ports
		}
		if rule.Match.Network != "" {
			sr["network"] = rule.Match.Network
		}
		if len(rule.Match.Protocol) > 0 {
			sr["protocol"] = rule.Match.Protocol
		}
		routeRules = append(routeRules, sr)
	}

	finalTag := resolveTargetTag(in.Route.ExitType, in.Route.DefaultTargetID, obByID, poolByID)
	if !in.Route.UDPViaOutbound && finalTag != "direct" && finalTag != "block" {
		routeRules = append(routeRules, map[string]any{
			"network":  "udp",
			"outbound": "direct",
		})
	}

	root := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"tag": "cf-dns", "address": "1.1.1.1"},
				{"tag": "local-dns", "address": "local", "detour": "direct"},
			},
			"rules": []map[string]any{
				{"geosite": []string{"ir"}, "server": "local-dns"},
			},
			"final": "cf-dns",
		},
		"inbounds":  inbounds,
		"outbounds": sbOutbounds,
		"route": map[string]any{
			"rules":                 routeRules,
			"final":                 finalTag,
			"auto_detect_interface": true,
		},
	}

	if len(in.Route.CustomJSONOverride) > 0 && string(in.Route.CustomJSONOverride) != "{}" {
		var patch map[string]any
		if err := json.Unmarshal(in.Route.CustomJSONOverride, &patch); err == nil {
			mergeMaps(root, patch)
		}
	}

	raw, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func buildSingBoxOutbound(ob db.Outbound, obByID map[uuid.UUID]db.Outbound) map[string]any {
	tag := OutboundTag(ob.ID)
	var cfg map[string]any
	_ = json.Unmarshal(ob.ConfigJSON, &cfg)
	if cfg == nil {
		cfg = map[string]any{}
	}

	var out map[string]any
	switch ob.Type {
	case "openvpn_client", "wg_client", "awg_client":
		// ARCHITECTURE.md §3.1: Bind sing-box direct outbound to isolated VPN tunnel interface + fwmark
		out = map[string]any{
			"type":           "direct",
			"tag":            tag,
			"bind_interface": ob.IfaceName,
		}
		if ob.FWMark > 0 {
			out["routing_mark"] = ob.FWMark
		}
	case "direct", "blackhole":
		sbType := "direct"
		if ob.Type == "blackhole" {
			sbType = "block"
		}
		out = map[string]any{"type": sbType, "tag": tag}
	case "socks5":
		out = copyMap(cfg)
		out["type"] = "socks"
		out["tag"] = tag
	case "warp":
		out = map[string]any{
			"type":            "wireguard",
			"tag":             tag,
			"server":          cfg["server"],
			"server_port":     cfg["server_port"],
			"local_address":   []any{cfg["local_address"]},
			"private_key":     cfg["private_key"],
			"peer_public_key": cfg["peer_pub_key"],
			"mtu":             1280,
		}
	default:
		out = copyMap(cfg)
		out["type"] = ob.Type
		out["tag"] = tag
	}

	if ob.ChainOutboundID != nil && *ob.ChainOutboundID != uuid.Nil {
		if _, exists := obByID[*ob.ChainOutboundID]; exists {
			out["detour"] = OutboundTag(*ob.ChainOutboundID)
		}
	}
	return out
}

func resolveTargetTag(targetType string, targetID *uuid.UUID, obByID map[uuid.UUID]db.Outbound, poolByID map[uuid.UUID]db.OutboundPool) string {
	switch targetType {
	case "block":
		return "block"
	case "outbound":
		if targetID != nil {
			if _, ok := obByID[*targetID]; ok {
				return OutboundTag(*targetID)
			}
		}
	case "pool":
		if targetID != nil {
			if _, ok := poolByID[*targetID]; ok {
				return PoolTag(*targetID)
			}
		}
	}
	return "direct"
}

func isLikelyIP(s string) bool {
	if strings.Contains(s, ":") {
		return true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func mergeMaps(dst, src map[string]any) {
	for k, v := range src {
		if vm, ok := v.(map[string]any); ok {
			if dm, ok2 := dst[k].(map[string]any); ok2 {
				mergeMaps(dm, vm)
				continue
			}
		}
		dst[k] = v
	}
}

// ExtractServerHostPort extracts a probeable host:port from an outbound ConfigJSON.
func ExtractServerHostPort(ob db.Outbound) (string, int) {
	var m map[string]any
	_ = json.Unmarshal(ob.ConfigJSON, &m)
	if m == nil {
		return "", 0
	}
	if h, ok := m["server"].(string); ok && h != "" {
		port := 443
		if p, ok := m["server_port"].(float64); ok && p > 0 {
			port = int(p)
		}
		return h, port
	}
	if ep, ok := m["endpoint"].(string); ok && ep != "" {
		if h, pStr, err := net.SplitHostPort(ep); err == nil {
			var p int
			_, _ = fmt.Sscanf(pStr, "%d", &p)
			return h, p
		}
		return ep, 51820
	}
	if rh, ok := m["remote_host"].(string); ok && rh != "" {
		p := 1194
		if rp, ok := m["remote_port"].(string); ok {
			_, _ = fmt.Sscanf(rp, "%d", &p)
		}
		return rh, p
	}
	return "", 0
}
