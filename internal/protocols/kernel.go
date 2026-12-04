package protocols

import (
	"fmt"
	"strings"
)

// RenderSysctlProfile builds `/etc/sysctl.d/99-titancore.conf` for Turbo, Balanced, or Default kernel networking.
func RenderSysctlProfile(profile string) (string, error) {
	base := []string{
		"# Managed by TitanCore Kernel Optimizer",
		"net.ipv4.ip_forward = 1",
		"net.ipv6.conf.all.forwarding = 1",
	}
	switch strings.ToLower(profile) {
	case "turbo":
		base = append(base,
			"net.core.default_qdisc = fq",
			"net.ipv4.tcp_congestion_control = bbr",
			"net.ipv4.tcp_fastopen = 3",
			"net.ipv4.tcp_mtu_probing = 1",
			"net.core.rmem_max = 67108864",
			"net.core.wmem_max = 67108864",
			"net.ipv4.tcp_rmem = 4096 87380 33554432",
			"net.ipv4.tcp_wmem = 4096 65536 33554432",
			"net.core.somaxconn = 8192",
		)
	case "balanced", "":
		base = append(base,
			"net.core.default_qdisc = fq_codel",
			"net.ipv4.tcp_congestion_control = bbr",
			"net.ipv4.tcp_mtu_probing = 1",
		)
	case "default":
		// Keep IP forwarding enabled while resetting BBR/qdisc overrides to OS defaults.
	default:
		return "", fmt.Errorf("unknown BBR profile %q (expected turbo, balanced, or default)", profile)
	}
	return strings.Join(base, "\n") + "\n", nil
}

// BuildQoSCommands returns parameterized `tc` command invocations for CAKE or HTB gaming/VoIP priority.
func BuildQoSCommands(iface, qosMode string) ([][]string, error) {
	if iface == "" {
		iface = "eth0"
	}
	if err := ValidateIfaceName(iface); err != nil {
		return nil, err
	}
	switch strings.ToLower(qosMode) {
	case "off", "":
		return [][]string{
			{"tc", "qdisc", "del", "dev", iface, "root"},
		}, nil
	case "cake":
		return [][]string{
			{"tc", "qdisc", "replace", "dev", iface, "root", "cake", "diffserv4", "wash", "nat"},
		}, nil
	case "htb":
		return [][]string{
			{"tc", "qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "20"},
			{"tc", "class", "replace", "dev", iface, "parent", "1:", "classid", "1:1", "htb", "rate", "1000mbit"},
			// Priority 1 class for gaming/VoIP/DNS small packets
			{"tc", "class", "replace", "dev", iface, "parent", "1:1", "classid", "1:10", "htb", "rate", "300mbit", "ceil", "1000mbit", "prio", "1"},
			// Default class for bulk traffic
			{"tc", "class", "replace", "dev", iface, "parent", "1:1", "classid", "1:20", "htb", "rate", "700mbit", "ceil", "1000mbit", "prio", "2"},
			// Match small packets (< 256 bytes) into high-priority class 1:10
			{"tc", "filter", "replace", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "u16", "0x0000", "0xff00", "at", "2", "flowid", "1:10"},
		}, nil
	default:
		return nil, fmt.Errorf("unknown QoS mode %q (expected cake, htb, or off)", qosMode)
	}
}
