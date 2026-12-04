package portal

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPortalZeroDBIsolationAST(t *testing.T) {
	forbidden := []string{
		"database/sql",
		"github.com/jackc/pgx",
		"github.com/redis/go-redis",
		"github.com/titancore/titancore/internal/db",
	}
	dirs := []string{".", filepath.Join("..", "..", "cmd", "portal")}
	fset := token.NewFileSet()

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("ParseFile(%s): %v", e.Name(), err)
			}
			for _, imp := range f.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				for _, bad := range forbidden {
					if strings.HasPrefix(p, bad) {
						t.Fatalf("RULES.md #11 VIOLATION: %s imports forbidden package %s", e.Name(), p)
					}
				}
			}
		}
	}
}

func sampleSnapshot() PortalSnapshot {
	exp := time.Now().UTC().Add(30 * 24 * time.Hour)
	return PortalSnapshot{
		User: PortalUserInfo{
			Username:     "ali_vip1",
			OVPNUsername: "ali_vip1",
			OVPNPassword: "PassWord23",
			SubToken:     "tok123456",
			Status:       "active",
			QuotaBytes:   50 * 1024 * 1024 * 1024,
			UsedBytes:    5 * 1024 * 1024 * 1024,
			ExpiresAt:    &exp,
			ConnLimit:    2,
		},
		Branding: PortalBranding{
			BrandName:   "AliNet VPN",
			SupportText: "Telegram Support",
			SupportURL:  "https://t.me/alinet",
		},
		Nodes: []PortalNodeConfig{
			{
				NodeID:           "n1",
				NodeName:         "DE-01",
				DisplayHost:      "198.51.100.20",
				IsPrimary:        true,
				Protocols:        []string{"wg", "openvpn"},
				WGConf:           "[Interface]\nPrivateKey=priv\n",
				OVPNConf:         "client\nremote 198.51.100.20 1194\n<tls-crypt>\nTC\n</tls-crypt>\n",
				OVPNMikroTikConf: "client\nremote 198.51.100.20 1194\n",
				OVPNCACert:       "CA-CERT",
				OVPNClientCert:   "CLI-CERT",
				OVPNClientKey:    "CLI-KEY",
				WGServerPubKey:   "srvPubKey==",
				WGClientPrivKey:  "cliPrivKey==",
				WGAddress:        "10.8.0.2/32",
				WGPort:           51820,
				WGMTU:            1420,
			},
		},
	}
}

func TestSmartSubUserAgentsAndMikroTikExports(t *testing.T) {
	snap := sampleSnapshot()

	// Format detection checks
	cases := map[string]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0": "browser",
		"HiddifyNext/2.5.0": "base64",
		"clash-verge/v1.7.7": "clash",
		"sing-box 1.10.0":    "singbox",
		"curl/8.5.0":         "base64",
	}
	for ua, want := range cases {
		if got := DetectSubFormat(ua, ""); got != want {
			t.Fatalf("UA %q: expected %s, got %s", ua, want, got)
		}
	}
	if got := DetectSubFormat("Mozilla/5.0 Chrome/130", "plain"); got != "plain" {
		t.Fatalf("expected ?format=plain override, got %s", got)
	}

	// Validate Clash YAML & sing-box JSON & Base64
	clash := RenderClashYAML(snap)
	if !strings.Contains(clash, "proxies:") || !strings.Contains(clash, "type: wireguard") || !strings.Contains(clash, "GEOIP,IR,DIRECT") {
		t.Fatalf("invalid Clash YAML:\n%s", clash)
	}
	sbRaw := RenderSingBoxJSON(snap)
	var sbDoc map[string]any
	if err := json.Unmarshal([]byte(sbRaw), &sbDoc); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	b64 := RenderBase64Subscription(snap)
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || !strings.Contains(string(dec), "wireguard://") {
		t.Fatalf("invalid base64 subscription: %q err=%v", string(dec), err)
	}

	// Validate MikroTik .rsc WireGuard script
	rsc := RenderMikroTikWireGuardRSC(snap, snap.Nodes[0])
	for _, kw := range []string{"/interface wireguard", "/interface wireguard peers", "/ip address", "action=masquerade", "/ip route"} {
		if !strings.Contains(rsc, kw) {
			t.Fatalf("MikroTik .rsc missing %q:\n%s", kw, rsc)
		}
	}

	// Validate MikroTik OpenVPN split-cert ZIP (must NOT contain tls-crypt)
	mkZip, err := RenderMikroTikOpenVPNBundle(snap, snap.Nodes[0])
	if err != nil {
		t.Fatalf("RenderMikroTikOpenVPNBundle: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(mkZip), int64(len(mkZip)))
	if err != nil {
		t.Fatalf("open mkZip: %v", err)
	}
	found := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		found[f.Name] = string(data)
	}
	for _, req := range []string{"ca.crt", "client.crt", "client.key", "client-mikrotik.ovpn", "mikrotik-ovpn-import.rsc"} {
		if _, ok := found[req]; !ok {
			t.Fatalf("MikroTik OVPN bundle missing %s", req)
		}
	}
	if strings.Contains(found["client-mikrotik.ovpn"], "tls-crypt") {
		t.Fatalf("MikroTik OVPN config MUST NOT contain tls-crypt")
	}

	// Serve via portal.NewServer backed by mock HMAC master
	secret := []byte("portal-secret")
	masterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := VerifyRequest(secret, r, body, time.Now().UTC()); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(snap)
	}))
	defer masterSrv.Close()

	portalHandler := NewServer(NewMasterClient(masterSrv.URL, secret))
	req := httptest.NewRequest(http.MethodGet, "/sub/tok123456", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0")
	rec := httptest.NewRecorder()
	portalHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "AliNet VPN") {
		t.Fatalf("expected white-label portal HTML, got %d", rec.Code)
	}
}
