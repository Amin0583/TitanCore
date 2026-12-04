package protocols

import (
	"context"
	"strings"

	"github.com/titancore/titancore/proto/agentpb"
)

// RunNodeDoctor executes the 1-click Node Doctor diagnostics per SPEC.md §5.1.
func RunNodeDoctor(ctx context.Context, runner CommandRunner) *agentpb.DoctorResponse {
	checks := make([]agentpb.DoctorCheck, 0, 10)

	addBinaryCheck := func(id, name, bin, hint string) {
		p, err := runner.LookPath(bin)
		checks = append(checks, agentpb.DoctorCheck{
			ID:      id,
			Name:    name,
			Passed:  err == nil && p != "",
			Detail:  ternary(err == nil, "Found at "+p, "Binary not installed"),
			FixHint: hint,
		})
	}

	checks = append(checks, agentpb.DoctorCheck{
		ID:     "agent_link",
		Name:   "TitanAgent mTLS Link",
		Passed: true,
		Detail: "Agent responder active",
	})

	// Internet reachability (non-fatal check via ip route or ping)
	_, _, pingErr := runner.Run(ctx, "ping", "-c", "1", "-W", "2", "1.1.1.1")
	checks = append(checks, agentpb.DoctorCheck{
		ID:      "internet",
		Name:    "Node Internet Connectivity",
		Passed:  pingErr == nil,
		Detail:  ternary(pingErr == nil, "1.1.1.1 reachable", "ICMP reachability probe failed"),
		FixHint: "Verify default route and outbound DNS/firewall rules",
	})

	addBinaryCheck("wg_binary", "WireGuard Tools (wg)", "wg", "apt-get install -y wireguard-tools")
	addBinaryCheck("awg_binary", "AmneziaWG Tools (awg)", "awg", "Install amneziawg-tools and kernel module / boringtun")
	addBinaryCheck("openvpn_binary", "OpenVPN Daemon", "openvpn", "apt-get install -y openvpn")
	addBinaryCheck("singbox_binary", "sing-box Routing Engine", "sing-box", "Install sing-box binary (used in Phase 3+)")

	fwdOut, _, fwdErr := runner.Run(ctx, "sysctl", "-n", "net.ipv4.ip_forward")
	fwdOK := fwdErr == nil && strings.TrimSpace(fwdOut) == "1"
	checks = append(checks, agentpb.DoctorCheck{
		ID:      "ip_forward",
		Name:    "IPv4 Forwarding (net.ipv4.ip_forward)",
		Passed:  fwdOK,
		Detail:  ternary(fwdOK, "Enabled (1)", "Disabled or unreadable"),
		FixHint: "Apply Balanced or Turbo BBR kernel profile",
	})

	_, nftErr := runner.LookPath("nft")
	_, iptErr := runner.LookPath("iptables")
	fwOK := nftErr == nil || iptErr == nil
	checks = append(checks, agentpb.DoctorCheck{
		ID:      "firewall",
		Name:    "Firewall Backend (iptables / nftables)",
		Passed:  fwOK,
		Detail:  ternary(fwOK, "Packet filter available", "Neither iptables nor nft found"),
		FixHint: "apt-get install -y iptables nftables",
	})

	tunOK := runner.FileExists("/dev/net/tun")
	checks = append(checks, agentpb.DoctorCheck{
		ID:      "dev_tun",
		Name:    "TUN Device (/dev/net/tun)",
		Passed:  tunOK,
		Detail:  ternary(tunOK, "/dev/net/tun present", "Missing /dev/net/tun"),
		FixHint: "Enable TUN/TAP in VPS control panel or modprobe tun",
	})

	_, _, sdErr := runner.Run(ctx, "systemctl", "--version")
	checks = append(checks, agentpb.DoctorCheck{
		ID:      "systemd",
		Name:    "systemd Service Manager",
		Passed:  sdErr == nil,
		Detail:  ternary(sdErr == nil, "systemd active", "systemd unavailable"),
		FixHint: "Run TitanAgent on a systemd-based Linux host",
	})

	// Core host readiness determines overall healthy flag (missing optional binaries are reported individually)
	healthy := fwdOK && fwOK && tunOK && sdErr == nil
	return &agentpb.DoctorResponse{
		Healthy: healthy,
		Checks:  checks,
	}
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
