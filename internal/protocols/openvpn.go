package protocols

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// RejectMessages defines OpenVPN 2.6+ custom authentication rejection messages shown to client apps.
type RejectMessages struct {
	QuotaExceededFA string `json:"quota_exceeded_fa"`
	QuotaExceededEN string `json:"quota_exceeded_en"`
	ExpiredFA       string `json:"expired_fa"`
	ExpiredEN       string `json:"expired_en"`
	DisabledFA      string `json:"disabled_fa"`
	DisabledEN      string `json:"disabled_en"`
}

// OVPNConfig configures OpenVPN Shared (UDP/TCP/both) and optional VIP dedicated-port mode.
type OVPNConfig struct {
	Enabled        bool           `json:"enabled"`
	Mode           string         `json:"mode"`     // shared | vip
	Protocol       string         `json:"protocol"` // udp | tcp | both
	Port           int            `json:"port"`     // primary UDP/TCP port (default 1194)
	TCPPort        int            `json:"tcp_port"` // optional separate TCP port when protocol=both (default same as Port)
	Subnet         string         `json:"subnet"`   // default 10.9.0.0/24
	FallbackHosts  []string       `json:"fallback_hosts"`
	Cipher         string         `json:"cipher"` // AES-256-GCM | AES-128-GCM | CHACHA20-POLY1305
	HMAC           string         `json:"hmac"`   // SHA256 | SHA512
	TLSCrypt       bool           `json:"tls_crypt"`
	DNS            []string       `json:"dns"`
	RejectMessages RejectMessages `json:"reject_messages"`
}

// DefaultOVPNConfig returns TitanCore's OpenVPN defaults (Shared UDP+TCP simultaneous mode, 0.0.0.0 bound).
func DefaultOVPNConfig() OVPNConfig {
	return OVPNConfig{
		Enabled:  false,
		Mode:     "shared",
		Protocol: "both",
		Port:     1194,
		TCPPort:  1194,
		Subnet:   "10.9.0.0/24",
		Cipher:   "AES-256-GCM",
		HMAC:     "SHA256",
		TLSCrypt: true,
		DNS:      []string{"1.1.1.1", "1.0.0.1"},
		RejectMessages: RejectMessages{
			QuotaExceededFA: "حجم اشتراک شما به پایان رسیده است.",
			QuotaExceededEN: "Your subscription data quota is exhausted.",
			ExpiredFA:       "اعتبار زمانی اشتراک شما منقضی شده است.",
			ExpiredEN:       "Your subscription has expired.",
			DisabledFA:      "حساب کاربری شما غیرفعال شده است.",
			DisabledEN:      "Your account has been disabled.",
		},
	}
}

var reservedSystemPorts = map[int]bool{
	22: true, 25: true, 53: true, 80: true, 443: true, 1080: true,
	1194: true, 5432: true, 6379: true, 8080: true, 9443: true,
	41820: true, 51820: true,
}

// ValidateOVPNConfig validates OpenVPN settings and applies safe defaults.
func ValidateOVPNConfig(cfg *OVPNConfig) error {
	if cfg.Mode == "" {
		cfg.Mode = "shared"
	}
	if cfg.Mode != "shared" && cfg.Mode != "vip" {
		return fmt.Errorf("invalid OpenVPN mode %q (expected shared or vip)", cfg.Mode)
	}
	if cfg.Protocol == "" {
		cfg.Protocol = "both"
	}
	if cfg.Protocol != "udp" && cfg.Protocol != "tcp" && cfg.Protocol != "both" {
		return fmt.Errorf("invalid OpenVPN protocol %q (expected udp, tcp, or both)", cfg.Protocol)
	}
	if cfg.Port == 0 {
		cfg.Port = 1194
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid OpenVPN port %d", cfg.Port)
	}
	if cfg.TCPPort == 0 {
		cfg.TCPPort = cfg.Port
	}
	if cfg.TCPPort < 1 || cfg.TCPPort > 65535 {
		return fmt.Errorf("invalid OpenVPN TCP port %d", cfg.TCPPort)
	}
	if cfg.Subnet == "" {
		cfg.Subnet = "10.9.0.0/24"
	}
	if _, _, err := net.ParseCIDR(cfg.Subnet); err != nil {
		return fmt.Errorf("invalid OpenVPN subnet %q: %w", cfg.Subnet, err)
	}
	switch cfg.Cipher {
	case "", "AES-256-GCM":
		cfg.Cipher = "AES-256-GCM"
	case "AES-128-GCM", "CHACHA20-POLY1305":
	default:
		return fmt.Errorf("unsupported OpenVPN cipher %q", cfg.Cipher)
	}
	switch cfg.HMAC {
	case "", "SHA256":
		cfg.HMAC = "SHA256"
	case "SHA512":
	default:
		return fmt.Errorf("unsupported OpenVPN HMAC %q", cfg.HMAC)
	}
	if len(cfg.DNS) == 0 {
		cfg.DNS = []string{"1.1.1.1", "1.0.0.1"}
	}
	return nil
}

// AllocateVIPPort finds the lowest unused port >= 1195 skipping reserved system/panel ports.
func AllocateVIPPort(usedPorts map[int]bool) (int, error) {
	for p := 1195; p <= 65000; p++ {
		if reservedSystemPorts[p] || usedPorts[p] {
			continue
		}
		return p, nil
	}
	return 0, errors.New("no available VIP OpenVPN ports")
}

// AllocateVIPSubnet finds an available dedicated /24 subnet in 10.100..250.X.0/24.
func AllocateVIPSubnet(usedSubnets map[string]bool) (string, error) {
	for a := 100; a <= 250; a++ {
		for b := 0; b <= 254; b++ {
			sub := fmt.Sprintf("10.%d.%d.0/24", a, b)
			if !usedSubnets[sub] {
				return sub, nil
			}
		}
	}
	return "", errors.New("no available VIP OpenVPN subnets")
}

// RenderOVPNServerConfig generates an OpenVPN 2.6+ server config.
// Obeys RULES.md #7: ALWAYS binds to 0.0.0.0 (never writes `local <public_ip>`).
func RenderOVPNServerConfig(cfg OVPNConfig, instanceProto string, port int, subnetCIDR, instanceName string) (string, error) {
	if err := ValidateOVPNConfig(&cfg); err != nil {
		return "", err
	}
	if err := ValidateIfaceName(instanceName); err != nil {
		return "", err
	}
	ip, ipNet, err := net.ParseCIDR(subnetCIDR)
	if err != nil {
		return "", err
	}
	mask := net.IP(ipNet.Mask).String()

	ovpnProto := "udp"
	if instanceProto == "tcp" {
		ovpnProto = "tcp-server"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by TitanCore Agent (bound to 0.0.0.0 per RULES.md #7)\n")
	fmt.Fprintf(&b, "local 0.0.0.0\n")
	fmt.Fprintf(&b, "port %d\n", port)
	fmt.Fprintf(&b, "proto %s\n", ovpnProto)
	fmt.Fprintf(&b, "dev tun-%s\n", instanceName)
	fmt.Fprintf(&b, "dev-type tun\n")
	fmt.Fprintf(&b, "ca /etc/titancore/openvpn/pki/ca.crt\n")
	fmt.Fprintf(&b, "cert /etc/titancore/openvpn/pki/server.crt\n")
	fmt.Fprintf(&b, "key /etc/titancore/openvpn/pki/server.key\n")
	fmt.Fprintf(&b, "dh none\n")
	fmt.Fprintf(&b, "topology subnet\n")
	fmt.Fprintf(&b, "server %s %s\n", ip.String(), mask)
	fmt.Fprintf(&b, "data-ciphers %s:AES-128-GCM:CHACHA20-POLY1305\n", cfg.Cipher)
	fmt.Fprintf(&b, "auth %s\n", cfg.HMAC)
	if cfg.TLSCrypt {
		fmt.Fprintf(&b, "tls-crypt /etc/titancore/openvpn/tc.key\n")
	}
	for _, d := range cfg.DNS {
		fmt.Fprintf(&b, "push \"dhcp-option DNS %s\"\n", d)
	}
	fmt.Fprintf(&b, "push \"redirect-gateway def1 bypass-dhcp\"\n")
	fmt.Fprintf(&b, "keepalive 10 60\n")
	fmt.Fprintf(&b, "persist-key\n")
	fmt.Fprintf(&b, "persist-tun\n")
	if instanceProto == "udp" {
		fmt.Fprintf(&b, "explicit-exit-notify 1\n")
	}
	if cfg.Mode == "vip" {
		fmt.Fprintf(&b, "client-config-dir /etc/titancore/openvpn/ccd-%s\n", instanceName)
		fmt.Fprintf(&b, "ccd-exclusive\n")
	}
	fmt.Fprintf(&b, "management /run/titancore/ovpn-%s.sock unix\n", instanceName)
	fmt.Fprintf(&b, "verb 3\n")
	return b.String(), nil
}

// RenderOVPNClientConfig builds a client `.ovpn` supporting UDP, TCP, or simultaneous UDP+TCP with fallback hosts.
func RenderOVPNClientConfig(
	cfg OVPNConfig,
	primaryHost string,
	caPEM, certPEM, keyPEM, tlsCryptPEM string,
	includeTLSCrypt bool,
) (string, error) {
	if err := ValidateOVPNConfig(&cfg); err != nil {
		return "", err
	}
	hosts := append([]string{primaryHost}, cfg.FallbackHosts...)

	var b strings.Builder
	b.WriteString("client\ndev tun\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n")
	b.WriteString("remote-cert-tls server\n")
	fmt.Fprintf(&b, "data-ciphers %s:AES-128-GCM:CHACHA20-POLY1305\n", cfg.Cipher)
	fmt.Fprintf(&b, "auth %s\n", cfg.HMAC)
	b.WriteString("auth-user-pass\n")

	if cfg.Protocol == "both" {
		b.WriteString("proto udp\n")
		b.WriteString("server-poll-timeout 10\n")
		for _, h := range hosts {
			if h = strings.TrimSpace(h); h == "" {
				continue
			}
			fmt.Fprintf(&b, "remote %s %d udp\n", h, cfg.Port)
			fmt.Fprintf(&b, "remote %s %d tcp\n", h, cfg.TCPPort)
		}
	} else {
		p := cfg.Protocol
		port := cfg.Port
		if p == "tcp" {
			port = cfg.TCPPort
		}
		fmt.Fprintf(&b, "proto %s\n", p)
		for _, h := range hosts {
			if h = strings.TrimSpace(h); h == "" {
				continue
			}
			fmt.Fprintf(&b, "remote %s %d\n", h, port)
		}
		if p == "udp" {
			b.WriteString("explicit-exit-notify 1\n")
		}
	}

	b.WriteString("verb 3\n")
	if caPEM != "" {
		fmt.Fprintf(&b, "<ca>\n%s\n</ca>\n", strings.TrimSpace(caPEM))
	}
	if certPEM != "" {
		fmt.Fprintf(&b, "<cert>\n%s\n</cert>\n", strings.TrimSpace(certPEM))
	}
	if keyPEM != "" {
		fmt.Fprintf(&b, "<key>\n%s\n</key>\n", strings.TrimSpace(keyPEM))
	}
	if includeTLSCrypt && cfg.TLSCrypt && tlsCryptPEM != "" {
		fmt.Fprintf(&b, "<tls-crypt>\n%s\n</tls-crypt>\n", strings.TrimSpace(tlsCryptPEM))
	}
	return b.String(), nil
}

// FormatAuthRejectionReason formats an OpenVPN 2.6+ management `client-deny` message combining FA & EN text.
func FormatAuthRejectionReason(cfg OVPNConfig, reasonCode string) string {
	switch reasonCode {
	case "quota_exceeded":
		return fmt.Sprintf("%s | %s", cfg.RejectMessages.QuotaExceededFA, cfg.RejectMessages.QuotaExceededEN)
	case "expired":
		return fmt.Sprintf("%s | %s", cfg.RejectMessages.ExpiredFA, cfg.RejectMessages.ExpiredEN)
	case "disabled":
		return fmt.Sprintf("%s | %s", cfg.RejectMessages.DisabledFA, cfg.RejectMessages.DisabledEN)
	default:
		return "Authentication failed"
	}
}
