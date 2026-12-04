package tunnels

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"

	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/protocols"
)

// Supported tunnel methods from SPEC.md §5.2 & ROADMAP.md Phase 6.
var SupportedMethods = map[string]bool{
	"amneziawg": true,
	"awg_wss":   true,
	"spoof":     true,
	"icmp":      true,
	"gost":      true,
	"waterwall": true,
	"gre":       true,
	"ip6gre":    true,
	"ipip":      true,
}

// TwoSidedPlan holds the generated configuration and parameterized commands for Entry and Exit nodes.
type TwoSidedPlan struct {
	IfaceName     string
	EntryConfig   json.RawMessage
	ExitConfig    json.RawMessage
	EntryCommands [][]string
	ExitCommands  [][]string
}

// BuildTwoSidedPlan generates symmetrical Entry + Exit configurations for Normal or Reverse tunnels (IPv4 or IPv6).
func BuildTwoSidedPlan(tun db.Tunnel, entryNode, exitNode db.Node) (TwoSidedPlan, error) {
	if !SupportedMethods[tun.Method] {
		return TwoSidedPlan{}, fmt.Errorf("unsupported tunnel method %q", tun.Method)
	}
	if entryNode.ID == exitNode.ID {
		return TwoSidedPlan{}, errors.New("entry_node_id and exit_node_id must be different")
	}

	short := tun.ID.String()
	if len(short) > 6 {
		short = short[:6]
	}
	iface := "itun-" + short
	if err := protocols.ValidateIfaceName(iface); err != nil {
		return TwoSidedPlan{}, err
	}

	entryAddr := entryNode.Host
	exitAddr := exitNode.Host
	if tun.UseIPv6 {
		if entryNode.IPv6 == "" || exitNode.IPv6 == "" {
			return TwoSidedPlan{}, errors.New("IPv6 transport requested but one of the nodes has no IPv6 address")
		}
		entryAddr = entryNode.IPv6
		exitAddr = exitNode.IPv6
	}
	connectTarget := exitAddr
	if tun.ConnectHost != "" {
		connectTarget = tun.ConnectHost
	}
	if tun.Mode == "reverse" && tun.ConnectHost == "" {
		connectTarget = entryAddr
	}

	var opts map[string]any
	_ = json.Unmarshal(tun.MethodConfig, &opts)
	if opts == nil {
		opts = map[string]any{}
	}

	entryTunnelIP := "10.200.0.1/30"
	exitTunnelIP := "10.200.0.2/30"
	mtu := tun.MTU
	if mtu <= 0 {
		mtu = RecommendedMTUForMethod(tun.Method, 1500)
	}

	switch tun.Method {
	case "gre", "ip6gre", "ipip":
		// Low-latency raw kernel encapsulation (MikroTik-inspired gaming tunnels)
		if net.ParseIP(entryAddr) == nil || net.ParseIP(exitAddr) == nil {
			return TwoSidedPlan{}, errors.New("GRE/IP6GRE/IPIP requires valid IPv4/IPv6 addresses on both nodes")
		}
		ipCmd := "ip"
		modeFlag := tun.Method
		var entryCmds, exitCmds [][]string
		if tun.Method == "ip6gre" {
			entryCmds = [][]string{
				{ipCmd, "-6", "tunnel", "add", iface, "mode", "ip6gre", "remote", exitAddr, "local", entryAddr},
				{ipCmd, "link", "set", iface, "mtu", fmt.Sprintf("%d", mtu), "up"},
				{ipCmd, "addr", "add", entryTunnelIP, "dev", iface},
			}
			exitCmds = [][]string{
				{ipCmd, "-6", "tunnel", "add", iface, "mode", "ip6gre", "remote", entryAddr, "local", exitAddr},
				{ipCmd, "link", "set", iface, "mtu", fmt.Sprintf("%d", mtu), "up"},
				{ipCmd, "addr", "add", exitTunnelIP, "dev", iface},
			}
		} else {
			entryCmds = [][]string{
				{ipCmd, "tunnel", "add", iface, "mode", modeFlag, "remote", exitAddr, "local", entryAddr, "ttl", "255"},
				{ipCmd, "link", "set", iface, "mtu", fmt.Sprintf("%d", mtu), "up"},
				{ipCmd, "addr", "add", entryTunnelIP, "dev", iface},
			}
			exitCmds = [][]string{
				{ipCmd, "tunnel", "add", iface, "mode", modeFlag, "remote", entryAddr, "local", exitAddr, "ttl", "255"},
				{ipCmd, "link", "set", iface, "mtu", fmt.Sprintf("%d", mtu), "up"},
				{ipCmd, "addr", "add", exitTunnelIP, "dev", iface},
			}
		}
		if tun.IranDirect {
			entryCmds = append(entryCmds, []string{ipCmd, "rule", "add", "to", "10.200.0.0/30", "lookup", "main"})
		}
		eJSON, _ := json.Marshal(map[string]any{"method": tun.Method, "iface": iface, "local": entryAddr, "remote": exitAddr, "mtu": mtu, "tunnel_ip": entryTunnelIP})
		xJSON, _ := json.Marshal(map[string]any{"method": tun.Method, "iface": iface, "local": exitAddr, "remote": entryAddr, "mtu": mtu, "tunnel_ip": exitTunnelIP})
		return TwoSidedPlan{IfaceName: iface, EntryConfig: eJSON, ExitConfig: xJSON, EntryCommands: entryCmds, ExitCommands: exitCmds}, nil

	case "amneziawg", "awg_wss", "spoof":
		ePriv, ePub, err := protocols.GenerateWGKeyPair()
		if err != nil {
			return TwoSidedPlan{}, err
		}
		xPriv, xPub, err := protocols.GenerateWGKeyPair()
		if err != nil {
			return TwoSidedPlan{}, err
		}
		obfs, err := protocols.GenerateValidObfsParams()
		if err != nil {
			return TwoSidedPlan{}, err
		}
		transport := "udp"
		if tun.Method == "awg_wss" {
			transport = "wss"
		} else if tun.Method == "spoof" {
			transport = "spoof"
		}
		eJSON, _ := json.Marshal(map[string]any{
			"method": tun.Method, "mode": tun.Mode, "transport": transport, "iface": iface,
			"port": tun.Port, "connect_host": connectTarget, "mtu": mtu, "iran_direct": tun.IranDirect,
			"private_key": ePriv, "peer_public_key": xPub, "tunnel_ip": entryTunnelIP, "obfs": obfs,
		})
		xJSON, _ := json.Marshal(map[string]any{
			"method": tun.Method, "mode": tun.Mode, "transport": transport, "iface": iface,
			"port": tun.Port, "connect_host": connectTarget, "mtu": mtu, "iran_direct": tun.IranDirect,
			"private_key": xPriv, "peer_public_key": ePub, "tunnel_ip": exitTunnelIP, "obfs": obfs,
		})
		return TwoSidedPlan{IfaceName: iface, EntryConfig: eJSON, ExitConfig: xJSON}, nil

	case "gost":
		sub := strOpt(opts, "transport", "wss")
		eJSON, _ := json.Marshal(map[string]any{
			"method": "gost", "transport": sub, "mode": tun.Mode, "port": tun.Port,
			"connect_host": connectTarget, "use_ipv6": tun.UseIPv6, "iran_direct": tun.IranDirect,
		})
		xJSON, _ := json.Marshal(map[string]any{
			"method": "gost", "transport": sub, "mode": tun.Mode, "port": tun.Port,
			"listen": fmt.Sprintf(":%d", tun.Port), "use_ipv6": tun.UseIPv6,
		})
		return TwoSidedPlan{IfaceName: iface, EntryConfig: eJSON, ExitConfig: xJSON}, nil

	case "waterwall":
		sub := strOpt(opts, "transport", "reality")
		eJSON, _ := json.Marshal(map[string]any{
			"method": "waterwall", "transport": sub, "mode": tun.Mode, "port": tun.Port,
			"connect_host": connectTarget, "chacha20": boolOpt(opts, "chacha20"), "xor": boolOpt(opts, "xor"),
			"half_duplex": boolOpt(opts, "half_duplex"), "mux": boolOpt(opts, "mux"), "fec": boolOpt(opts, "fec"),
		})
		xJSON, _ := json.Marshal(map[string]any{
			"method": "waterwall", "transport": sub, "mode": tun.Mode, "port": tun.Port,
			"chacha20": boolOpt(opts, "chacha20"), "xor": boolOpt(opts, "xor"),
			"half_duplex": boolOpt(opts, "half_duplex"), "mux": boolOpt(opts, "mux"), "fec": boolOpt(opts, "fec"),
		})
		return TwoSidedPlan{IfaceName: iface, EntryConfig: eJSON, ExitConfig: xJSON}, nil

	default: // icmp
		eJSON, _ := json.Marshal(map[string]any{"method": "icmp", "mode": tun.Mode, "remote": connectTarget, "mtu": mtu, "tunnel_ip": entryTunnelIP})
		xJSON, _ := json.Marshal(map[string]any{"method": "icmp", "mode": tun.Mode, "remote": entryAddr, "mtu": mtu, "tunnel_ip": exitTunnelIP})
		return TwoSidedPlan{IfaceName: iface, EntryConfig: eJSON, ExitConfig: xJSON}, nil
	}
}

// RecommendedMTUForMethod calculates safe tunnel MTU subtracting encapsulation overhead.
func RecommendedMTUForMethod(method string, pathMTU int) int {
	if pathMTU < 1280 {
		pathMTU = 1280
	}
	overhead := 80
	switch method {
	case "gre", "ipip":
		overhead = 24
	case "ip6gre":
		overhead = 48
	case "amneziawg", "spoof":
		overhead = 120
	case "awg_wss", "gost", "waterwall":
		overhead = 140
	case "icmp":
		overhead = 160
	}
	mtu := pathMTU - overhead
	if mtu < 1200 {
		return 1200
	}
	return mtu
}

// PickRandomTunnelPort selects a random unprivileged tunnel port in [20000..59999].
func PickRandomTunnelPort(exclude int) int {
	for i := 0; i < 10; i++ {
		var b [4]byte
		_, _ = rand.Read(b[:])
		p := 20000 + int(binary.LittleEndian.Uint32(b[:])%40000)
		if p != exclude {
			return p
		}
	}
	return 24443
}

func strOpt(m map[string]any, key, def string) string {
	if v, ok := m[key].(string); ok && v != "" {
		return v
	}
	return def
}

func boolOpt(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}
