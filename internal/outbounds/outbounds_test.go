package outbounds

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

func TestOVPNSanitizationEnforcesRouteNoPullAndStripsHooks(t *testing.T) {
	malicious := `
client
remote vpn.example.com 1194 udp
script-security 2
up /tmp/evil.sh
down /tmp/evil.sh
route-up /bin/sh
plugin /tmp/evil.so
redirect-gateway def1
dhcp-option DNS 8.8.8.8
dev tun0
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
MOCKCA
-----END CERTIFICATE-----
</ca>
`
	res, iface, err := SanitizeAndRewriteOVPN(malicious, "a1b2c3d4", true)
	if err != nil {
		t.Fatalf("SanitizeAndRewriteOVPN failed: %v", err)
	}
	if iface != "tun-ob-a1b2c3" {
		t.Fatalf("unexpected iface %q", iface)
	}
	for _, forbidden := range []string{"script-security", "/tmp/evil.sh", "plugin", "redirect-gateway", "route-up", "dev tun0"} {
		if strings.Contains(res.SanitizedOVPN, forbidden) {
			t.Fatalf("sanitized config still contains forbidden directive %q:\n%s", forbidden, res.SanitizedOVPN)
		}
	}
	for _, required := range []string{"route-nopull", "dev tun-ob-a1b2c3", "dev-type tun", "auth-user-pass /etc/titancore/outbounds/ovpn-a1b2c3.auth"} {
		if !strings.Contains(res.SanitizedOVPN, required) {
			t.Fatalf("sanitized config missing required directive %q:\n%s", required, res.SanitizedOVPN)
		}
	}
}

func TestWGAndAWGOutboundForcesTableOffAndFWMark(t *testing.T) {
	awgURI := "amneziawg://privKey123@1.2.3.4:51820?publickey=pubKey456&address=10.77.0.2/32&jc=5&jmin=40&jmax=80&s1=20&s2=30&h1=1001&h2=1002&h3=1003&h4=1004#DE-AWG"
	cfg, iface, name, err := ParseWGOrAWGClient(awgURI, "ff0011", 0x3001)
	if err != nil {
		t.Fatalf("ParseWGOrAWGClient failed: %v", err)
	}
	if !cfg.IsAmnezia || iface != "awg-ob-ff0011" || name != "DE-AWG" {
		t.Fatalf("unexpected parse result: awg=%v iface=%s name=%s", cfg.IsAmnezia, iface, name)
	}
	if !strings.Contains(cfg.RenderedConf, "Table = off") || !strings.Contains(cfg.RenderedConf, "FwMark = 12289") {
		t.Fatalf("rendered conf missing Table=off or FwMark:\n%s", cfg.RenderedConf)
	}
}

func TestPBRTableAllocationAndKillSwitchCommands(t *testing.T) {
	existing := []db.Outbound{
		{Type: "openvpn_client", TableID: 2001, FWMark: 0x2001},
		{Type: "wg_client", TableID: 3001, FWMark: 0x3001},
	}
	a1, err := AllocatePBR("openvpn_client", existing)
	if err != nil || a1.TableID != 2002 || a1.FWMark != 0x2002 {
		t.Fatalf("unexpected OVPN PBR alloc: %+v err=%v", a1, err)
	}
	a2, err := AllocatePBR("awg_client", existing)
	if err != nil || a2.TableID != 3002 || a2.FWMark != 0x3002 {
		t.Fatalf("unexpected AWG PBR alloc: %+v err=%v", a2, err)
	}

	ksCmds, err := BuildPBRCommands("tun-ob-1", "10.8.0.2", a1, true, true)
	if err != nil {
		t.Fatalf("BuildPBRCommands failed: %v", err)
	}
	if strings.Join(ksCmds[0], " ") != "ip route replace blackhole default table 2002" {
		t.Fatalf("expected blackhole kill-switch route, got %v", ksCmds[0])
	}
}

func TestChainCycleDetectionAndDeleteProtection(t *testing.T) {
	idA, idB, idC := uuid.New(), uuid.New(), uuid.New()
	items := []db.Outbound{
		{ID: idA, Name: "A", ChainOutboundID: &idB},
		{ID: idB, Name: "B", ChainOutboundID: &idC},
		{ID: idC, Name: "C"},
	}

	// Self-loop A -> A rejected
	if err := ValidateOutboundChain(items, idA, &idA); !errors.Is(err, ErrChainCycle) {
		t.Fatalf("expected ErrChainCycle on self loop, got %v", err)
	}
	// Multi-hop cycle C -> A (since A -> B -> C) rejected
	if err := ValidateOutboundChain(items, idC, &idA); !errors.Is(err, ErrChainCycle) {
		t.Fatalf("expected ErrChainCycle on A->B->C->A, got %v", err)
	}
	// Deleting B while A chains through B is blocked
	if err := CheckOutboundDeleteProtection(items, idB); !errors.Is(err, ErrChainInUse) {
		t.Fatalf("expected ErrChainInUse when deleting chained outbound, got %v", err)
	}
}

func TestBulkSubAndZipImportAndSingBoxConfigGeneration(t *testing.T) {
	sub := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@de.example.com:443?type=ws&security=tls&sni=de.example.com#[DE]-Frankfurt",
		"vless://11111111-1111-1111-1111-111111111111@de.example.com:443?type=ws&security=tls&sni=de.example.com#[DE]-Dup",
		"trojan://pass@nl.example.com:443?sni=nl.example.com#NL-Amsterdam",
	}, "\n")
	b64Sub := base64.StdEncoding.EncodeToString([]byte(sub))
	parsed, skipped, err := ParseBulkSubscription(b64Sub)
	if err != nil || len(parsed) != 2 || skipped != 1 {
		t.Fatalf("unexpected bulk sub result: len=%d skipped=%d err=%v", len(parsed), skipped, err)
	}

	// Safe zip extraction
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	f, _ := zw.Create("germany.ovpn")
	_, _ = f.Write([]byte("client\nremote 1.1.1.1 1194 udp\n"))
	_ = zw.Close()
	files, err := ExtractConfigsFromZip(zipBuf.Bytes())
	if err != nil || len(files) != 1 || files[0].Name != "germany" {
		t.Fatalf("ExtractConfigsFromZip failed: %+v err=%v", files, err)
	}

	// Full sing-box generation
	obOVPN := uuid.New()
	obVLESS := uuid.New()
	poolID := uuid.New()
	listID := uuid.New()

	cfgJSON, err := GenerateSingBoxConfig(SingBoxConfigInput{
		Route: db.NodeRoute{
			ExitType:            "pool",
			DefaultTargetID:     &poolID,
			IranDirect:          true,
			IranDirectWhitelist: []string{"custom.ir"},
			UDPViaOutbound:      true,
			BlockQUIC:           true,
			CustomJSONOverride:  json.RawMessage(`{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}`),
		},
		Outbounds: []db.Outbound{
			{ID: obOVPN, Name: "OVPN-DE", Type: "openvpn_client", IfaceName: "tun-ob-1", FWMark: 0x2001, CountryCode: "DE"},
			{ID: obVLESS, Name: "VLESS-NL", Type: "vless", CountryCode: "NL", ChainOutboundID: &obOVPN, ConfigJSON: json.RawMessage(`{"server":"nl.example.com","server_port":443,"uuid":"u1"}`)},
		},
		Pools: []db.OutboundPool{
			{ID: poolID, Name: "Auto-DE", Strategy: "lowest_ping", MemberIDs: []uuid.UUID{obOVPN, obVLESS}},
		},
		AddressLists: []db.AddressList{
			{ID: listID, Name: "AI-Platforms", Entries: []string{"openai.com", "claude.ai"}},
		},
		Rules: []db.RoutingRule{
			{ID: uuid.New(), Name: "AI via NL", Priority: 10, IsEnabled: true, Match: db.RuleMatch{AddressListIDs: []uuid.UUID{listID}}, TargetType: "outbound", TargetID: &obVLESS},
		},
	})
	if err != nil {
		t.Fatalf("GenerateSingBoxConfig failed: %v", err)
	}
	text := string(cfgJSON)
	for _, want := range []string{`"bind_interface": "tun-ob-1"`, `"detour": "ob-` + obOVPN.String()[:8], `"geosite":`, `"openai.com"`, `"external_controller"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("sing-box JSON missing %s:\n%s", want, text)
		}
	}
}

type staticProber struct{}

func (staticProber) Probe(_ context.Context, ob db.Outbound) ProbeResult {
	lat := 200
	if ob.Name == "Fast" {
		lat = 25
	}
	return ProbeResult{OutboundID: ob.ID.String(), HealthStatus: "healthy", LatencyMS: lat}
}

func TestParallelProbeAutoSort(t *testing.T) {
	items := []db.Outbound{
		{ID: uuid.New(), Name: "Slow", Type: "vless"},
		{ID: uuid.New(), Name: "Fast", Type: "vless"},
	}
	_, sorted := TestOutboundsParallel(context.Background(), items, staticProber{})
	if sorted[0].Name != "Fast" || sorted[0].SortOrder != 1 {
		t.Fatalf("expected Fast outbound sorted first, got %+v", sorted)
	}
}
