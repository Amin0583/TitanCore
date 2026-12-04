package protocols

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type mockRunner struct {
	bins  map[string]string
	files map[string]bool
	cmds  map[string]string
}

func (m *mockRunner) Run(_ context.Context, bin string, args ...string) (string, string, error) {
	key := bin + " " + strings.Join(args, " ")
	if out, ok := m.cmds[key]; ok {
		return out, "", nil
	}
	if bin == "ping" && strings.Contains(key, "1372") {
		return "64 bytes from 1.1.1.1", "", nil
	}
	if bin == "ping" && strings.Contains(key, "1472") {
		return "", "ping: local error: message too long, mtu=1450", errors.New("exit 1")
	}
	return "", "not mocked", errors.New("command failed")
}

func (m *mockRunner) LookPath(bin string) (string, error) {
	if p, ok := m.bins[bin]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}

func (m *mockRunner) FileExists(path string) bool {
	return m.files[path]
}

func (m *mockRunner) ReadFile(_ string) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func TestWireGuardConfigAndDetectMTU(t *testing.T) {
	priv, pub, err := GenerateWGKeyPair()
	if err != nil || priv == "" || pub == "" {
		t.Fatalf("GenerateWGKeyPair failed: err=%v", err)
	}
	cfg := DefaultWGConfig()
	cfg.Enabled = true
	srvConf, err := RenderWGServerConfig(cfg, priv)
	if err != nil {
		t.Fatalf("RenderWGServerConfig failed: %v", err)
	}
	if !strings.Contains(srvConf, "ListenPort = 51820") || !strings.Contains(srvConf, "MASQUERADE") {
		t.Fatalf("unexpected wg server config:\n%s", srvConf)
	}

	runner := &mockRunner{}
	recMTU, pathMTU, _ := DetectPathMTU(context.Background(), runner, "1.1.1.1")
	if pathMTU != 1450 || recMTU != 1370 {
		t.Fatalf("expected pathMTU=1450 recMTU=1370, got path=%d rec=%d", pathMTU, recMTU)
	}
}

func TestAmneziaWGObfsValidationAndGeneration(t *testing.T) {
	for i := 0; i < 20; i++ {
		p, err := GenerateValidObfsParams()
		if err != nil {
			t.Fatalf("GenerateValidObfsParams iteration %d failed: %v", i, err)
		}
		if err := ValidateObfsParams(p); err != nil {
			t.Fatalf("ValidateObfsParams failed on generated params: %v", err)
		}
	}

	// S2 == S1 + 56 must fail
	badS2 := ObfsParams{Jc: 4, Jmin: 40, Jmax: 80, S1: 20, S2: 76, H1: 100, H2: 200, H3: 300, H4: 400}
	if err := ValidateObfsParams(badS2); err == nil {
		t.Fatalf("expected error when S2 == S1 + 56")
	}

	// Duplicate H1..H4 must fail
	badH := ObfsParams{Jc: 4, Jmin: 40, Jmax: 80, S1: 20, S2: 30, H1: 100, H2: 100, H3: 300, H4: 400}
	if err := ValidateObfsParams(badH); err == nil {
		t.Fatalf("expected error on duplicate H1/H2")
	}

	// Jmin > Jmax must fail
	badJ := ObfsParams{Jc: 4, Jmin: 100, Jmax: 80, S1: 20, S2: 30, H1: 100, H2: 200, H3: 300, H4: 400}
	if err := ValidateObfsParams(badJ); err == nil {
		t.Fatalf("expected error when Jmin > Jmax")
	}
}

func TestOpenVPNBindZeroAndVIPAllocation(t *testing.T) {
	cfg := DefaultOVPNConfig()
	cfg.Enabled = true
	srv, err := RenderOVPNServerConfig(cfg, "udp", 1194, "10.9.0.0/24", "shared-udp")
	if err != nil {
		t.Fatalf("RenderOVPNServerConfig failed: %v", err)
	}
	if !strings.Contains(srv, "local 0.0.0.0") {
		t.Fatalf("OpenVPN config MUST bind to 0.0.0.0 per RULES.md #7")
	}

	cli, err := RenderOVPNClientConfig(cfg, "vpn.example.com", "CA", "CERT", "KEY", "TC", true)
	if err != nil {
		t.Fatalf("RenderOVPNClientConfig failed: %v", err)
	}
	if !strings.Contains(cli, "remote vpn.example.com 1194 udp") || !strings.Contains(cli, "remote vpn.example.com 1194 tcp") {
		t.Fatalf("expected simultaneous UDP+TCP remotes in client config:\n%s", cli)
	}

	used := map[int]bool{1195: true, 1196: true}
	port, err := AllocateVIPPort(used)
	if err != nil || port != 1197 {
		t.Fatalf("expected VIP port 1197, got %d err=%v", port, err)
	}

	msg := FormatAuthRejectionReason(cfg, "quota_exceeded")
	if !strings.Contains(msg, "حجم اشتراک") || !strings.Contains(msg, "exhausted") {
		t.Fatalf("unexpected OpenVPN 2.6+ rejection message: %q", msg)
	}
}

func TestKernelProfilesAndNodeDoctor(t *testing.T) {
	turbo, err := RenderSysctlProfile("turbo")
	if err != nil || !strings.Contains(turbo, "tcp_congestion_control = bbr") {
		t.Fatalf("unexpected turbo sysctl: %v", err)
	}
	cmds, err := BuildQoSCommands("eth0", "cake")
	if err != nil || len(cmds) != 1 || cmds[0][0] != "tc" {
		t.Fatalf("unexpected cake QoS commands: %v err=%v", cmds, err)
	}
	if _, err := BuildQoSCommands("eth0; rm -rf /", "cake"); err == nil {
		t.Fatalf("expected shell-injection interface name rejection")
	}

	runner := &mockRunner{
		bins: map[string]string{
			"wg":       "/usr/bin/wg",
			"awg":      "/usr/bin/awg",
			"openvpn":  "/usr/sbin/openvpn",
			"sing-box": "/usr/local/bin/sing-box",
			"iptables": "/usr/sbin/iptables",
		},
		files: map[string]bool{"/dev/net/tun": true},
		cmds: map[string]string{
			"sysctl -n net.ipv4.ip_forward": "1",
			"systemctl --version":           "systemd 255",
			"ping -c 1 -W 2 1.1.1.1":        "64 bytes",
		},
	}
	doc := RunNodeDoctor(context.Background(), runner)
	if !doc.Healthy || len(doc.Checks) != 10 {
		t.Fatalf("expected healthy Node Doctor with 10 checks, got healthy=%v checks=%d", doc.Healthy, len(doc.Checks))
	}
}
