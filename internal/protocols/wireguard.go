package protocols

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WGConfig configures the WireGuard inbound interface on a node.
type WGConfig struct {
	Enabled          bool   `json:"enabled"`
	Interface        string `json:"interface"`
	Port             int    `json:"port"`
	CIDR             string `json:"cidr"`
	MTU              int    `json:"mtu"`
	EndpointOverride string `json:"endpoint_override"`
	DNS              string `json:"dns"`
	AllowedIPs       string `json:"allowed_ips"`
	Keepalive        int    `json:"keepalive"`
}

// DefaultWGConfig returns production-safe defaults for WireGuard.
func DefaultWGConfig() WGConfig {
	return WGConfig{
		Enabled:    false,
		Interface:  "wg0",
		Port:       51820,
		CIDR:       "10.8.0.1/24",
		MTU:        1420,
		DNS:        "1.1.1.1, 1.0.0.1",
		AllowedIPs: "0.0.0.0/0, ::/0",
		Keepalive:  25,
	}
}

// ValidateWGConfig checks interface name, port, CIDR, and MTU bounds.
func ValidateWGConfig(cfg *WGConfig) error {
	if cfg.Interface == "" {
		cfg.Interface = "wg0"
	}
	if err := ValidateIfaceName(cfg.Interface); err != nil {
		return err
	}
	if cfg.Port == 0 {
		cfg.Port = 51820
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid WireGuard port %d", cfg.Port)
	}
	if cfg.CIDR == "" {
		cfg.CIDR = "10.8.0.1/24"
	}
	if _, _, err := net.ParseCIDR(cfg.CIDR); err != nil {
		return fmt.Errorf("invalid WireGuard CIDR %q: %w", cfg.CIDR, err)
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1420
	}
	if cfg.MTU < 1280 || cfg.MTU > 1500 {
		return fmt.Errorf("WireGuard MTU %d out of range [1280..1500]", cfg.MTU)
	}
	if cfg.DNS == "" {
		cfg.DNS = "1.1.1.1, 1.0.0.1"
	}
	if cfg.AllowedIPs == "" {
		cfg.AllowedIPs = "0.0.0.0/0, ::/0"
	}
	if cfg.Keepalive <= 0 {
		cfg.Keepalive = 25
	}
	return nil
}

// GenerateWGKeyPair creates a Curve25519 keypair via wgctrl/wgtypes.
func GenerateWGKeyPair() (privB64, pubB64 string, err error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", "", err
	}
	return priv.String(), priv.PublicKey().String(), nil
}

// RenderWGServerConfig generates `/etc/wireguard/<iface>.conf` with MASQUERADE NAT rules.
func RenderWGServerConfig(cfg WGConfig, privateKey string) (string, error) {
	if err := ValidateWGConfig(&cfg); err != nil {
		return "", err
	}
	if privateKey == "" {
		return "", errors.New("WireGuard private key is required")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", cfg.CIDR)
	fmt.Fprintf(&b, "ListenPort = %d\n", cfg.Port)
	fmt.Fprintf(&b, "PrivateKey = %s\n", privateKey)
	fmt.Fprintf(&b, "MTU = %d\n", cfg.MTU)
	fmt.Fprintf(&b, "PostUp = iptables -A FORWARD -i %%i -j ACCEPT; iptables -t nat -A POSTROUTING -o $(ip -4 route show default | awk '{print $5; exit}') -j MASQUERADE\n")
	fmt.Fprintf(&b, "PostDown = iptables -D FORWARD -i %%i -j ACCEPT; iptables -t nat -D POSTROUTING -o $(ip -4 route show default | awk '{print $5; exit}') -j MASQUERADE\n")
	return b.String(), nil
}

// RenderWGClientConfig generates a standard WireGuard client `.conf`.
func RenderWGClientConfig(cfg WGConfig, serverHost, serverPubKey, clientPrivKey, clientAddress string) string {
	endpointHost := serverHost
	if cfg.EndpointOverride != "" {
		endpointHost = cfg.EndpointOverride
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = %d

[Peer]
PublicKey = %s
Endpoint = %s:%d
AllowedIPs = %s
PersistentKeepalive = %d
`, clientPrivKey, clientAddress, cfg.DNS, cfg.MTU, serverPubKey, endpointHost, cfg.Port, cfg.AllowedIPs, cfg.Keepalive)
}

var pingMTURe = regexp.MustCompile(`mtu\s*[=:]?\s*(\d+)`)

// DetectPathMTU probes path MTU toward targetHost (default 1.1.1.1) and returns (recommendedWGMTU, pathMTU).
func DetectPathMTU(ctx context.Context, runner CommandRunner, targetHost string) (int, int, string) {
	if targetHost == "" {
		targetHost = "1.1.1.1"
	}
	// Step down payload sizes: 1472 -> 1500 path MTU, 1420 -> 1448, 1372 -> 1400, 1252 -> 1280
	for _, payload := range []int{1472, 1452, 1420, 1372, 1320, 1252} {
		out, errOut, err := runner.Run(ctx, "ping", "-c", "1", "-W", "2", "-M", "do", "-s", strconv.Itoa(payload), targetHost)
		if err == nil {
			pathMTU := payload + 28
			rec := clampMTU(pathMTU - 80)
			return rec, pathMTU, fmt.Sprintf("DF probe succeeded at %d bytes (path MTU %d)", payload, pathMTU)
		}
		if m := pingMTURe.FindStringSubmatch(out + " " + errOut); len(m) > 1 {
			if parsed, convErr := strconv.Atoi(m[1]); convErr == nil && parsed >= 1280 {
				return clampMTU(parsed - 80), parsed, fmt.Sprintf("PMTU feedback reported %d", parsed)
			}
		}
	}
	return 1380, 1460, "ICMP DF probe unavailable; using conservative WireGuard MTU 1380"
}

func clampMTU(v int) int {
	if v < 1280 {
		return 1280
	}
	if v > 1460 {
		return 1460
	}
	return v
}
