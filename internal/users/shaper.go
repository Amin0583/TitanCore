package users

import (
	"fmt"
	"net"

	"github.com/titancore/titancore/internal/protocols"
)

// BuildUserTCCommands generates parameterized Linux `tc` HTB shaping commands for a user tunnel IP,
// supporting MikroTik-style Burst (steady rate + higher temporary ceiling & burst buffer).
func BuildUserTCCommands(iface, tunnelIP string, rateMbps, burstMbps, burstTimeSec int) ([][]string, error) {
	if err := protocols.ValidateIfaceName(iface); err != nil {
		return nil, err
	}
	ip := net.ParseIP(tunnelIP)
	if ip == nil {
		return nil, fmt.Errorf("invalid tunnel IP %q", tunnelIP)
	}
	if rateMbps <= 0 {
		return nil, nil
	}
	ceilMbps := rateMbps
	if burstMbps > rateMbps {
		ceilMbps = burstMbps
	}
	if burstTimeSec <= 0 {
		burstTimeSec = 10
	}
	// Burst buffer in KB (capped to [32k .. 16384k] for HTB stability)
	burstKB := ceilMbps * 125 * burstTimeSec / 4
	if burstKB < 32 {
		burstKB = 32
	}
	if burstKB > 16384 {
		burstKB = 16384
	}

	ipParts := ip.To4()
	if ipParts == nil {
		return nil, fmt.Errorf("IPv4 tunnel IP required for tc HTB class: %s", tunnelIP)
	}
	// Deterministic unique HTB minor classid derived from last two IP octets (10..65000)
	minor := int(ipParts[2])*250 + int(ipParts[3]) + 10
	classID := fmt.Sprintf("1:%d", minor)

	return [][]string{
		{"tc", "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "9999"},
		{
			"tc", "class", "replace", "dev", iface, "parent", "1:", "classid", classID,
			"htb",
			"rate", fmt.Sprintf("%dmbit", rateMbps),
			"ceil", fmt.Sprintf("%dmbit", ceilMbps),
			"burst", fmt.Sprintf("%dk", burstKB),
			"cburst", fmt.Sprintf("%dk", burstKB),
		},
		{
			"tc", "filter", "replace", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "1",
			"u32", "match", "ip", "dst", ip.String() + "/32", "flowid", classID,
		},
	}, nil
}
