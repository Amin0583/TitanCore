package protocols

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// ObfsParams defines AmneziaWG anti-DPI junk & header obfuscation parameters.
type ObfsParams struct {
	Jc   int    `json:"jc"`
	Jmin int    `json:"jmin"`
	Jmax int    `json:"jmax"`
	S1   int    `json:"s1"`
	S2   int    `json:"s2"`
	H1   uint32 `json:"h1"`
	H2   uint32 `json:"h2"`
	H3   uint32 `json:"h3"`
	H4   uint32 `json:"h4"`
}

// AWGConfig configures an independent AmneziaWG interface (`awg0`) alongside classic WireGuard.
type AWGConfig struct {
	Enabled          bool       `json:"enabled"`
	Interface        string     `json:"interface"`
	Port             int        `json:"port"`
	CIDR             string     `json:"cidr"`
	MTU              int        `json:"mtu"`
	EndpointOverride string     `json:"endpoint_override"`
	DNS              string     `json:"dns"`
	AllowedIPs       string     `json:"allowed_ips"`
	Keepalive        int        `json:"keepalive"`
	Obfs             ObfsParams `json:"obfs"`
}

// DefaultAWGConfig returns valid AmneziaWG defaults with auto-generated obfuscation parameters.
func DefaultAWGConfig() AWGConfig {
	obfs, _ := GenerateValidObfsParams()
	return AWGConfig{
		Enabled:    false,
		Interface:  "awg0",
		Port:       41820,
		CIDR:       "10.77.77.1/24",
		MTU:        1380,
		DNS:        "1.1.1.1, 1.0.0.1",
		AllowedIPs: "0.0.0.0/0, ::/0",
		Keepalive:  25,
		Obfs:       obfs,
	}
}

// GenerateValidObfsParams generates randomized AmneziaWG obfuscation values satisfying all protocol invariants.
func GenerateValidObfsParams() (ObfsParams, error) {
	jc := 4 + randRange(5)       // 4..8 junk packets
	jmin := 40 + randRange(40)   // 40..79
	jmax := jmin + 40 + randRange(120)
	s1 := 20 + randRange(80)
	s2 := 20 + randRange(80)
	for s2 == s1+56 || s1 == s2+56 {
		s2 = 20 + randRange(80)
	}
	hs := make([]uint32, 0, 4)
	seen := make(map[uint32]struct{}, 4)
	for len(hs) < 4 {
		v := randUint32Range(100000, 2000000000)
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			hs = append(hs, v)
		}
	}
	p := ObfsParams{
		Jc:   jc,
		Jmin: jmin,
		Jmax: jmax,
		S1:   s1,
		S2:   s2,
		H1:   hs[0],
		H2:   hs[1],
		H3:   hs[2],
		H4:   hs[3],
	}
	return p, ValidateObfsParams(p)
}

// ValidateObfsParams enforces AmneziaWG constraints from SPEC.md §3.2.
func ValidateObfsParams(p ObfsParams) error {
	if p.Jc < 1 || p.Jc > 128 {
		return fmt.Errorf("Jc (%d) must be in [1..128]", p.Jc)
	}
	if p.Jmin < 0 || p.Jmax > 1280 || p.Jmin > p.Jmax {
		return fmt.Errorf("invalid junk packet bounds Jmin=%d Jmax=%d (require 0 <= Jmin <= Jmax <= 1280)", p.Jmin, p.Jmax)
	}
	if p.S1 < 0 || p.S1 > 1132 || p.S2 < 0 || p.S2 > 1132 {
		return fmt.Errorf("S1/S2 must be in [0..1132]")
	}
	if p.S2 == p.S1+56 {
		return fmt.Errorf("invalid padding sizes: S2 (%d) must not equal S1 + 56 (%d)", p.S2, p.S1+56)
	}
	if p.H1 <= 4 || p.H2 <= 4 || p.H3 <= 4 || p.H4 <= 4 {
		return errors.New("H1..H4 must each be > 4")
	}
	hs := map[uint32]struct{}{p.H1: {}, p.H2: {}, p.H3: {}, p.H4: {}}
	if len(hs) != 4 {
		return errors.New("H1, H2, H3, and H4 must all be distinct")
	}
	return nil
}

// ValidateAWGConfig validates interface, port, CIDR, MTU, and AmneziaWG obfuscation parameters.
func ValidateAWGConfig(cfg *AWGConfig) error {
	if cfg.Interface == "" {
		cfg.Interface = "awg0"
	}
	if err := ValidateIfaceName(cfg.Interface); err != nil {
		return err
	}
	if cfg.Port == 0 {
		cfg.Port = 41820
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid AmneziaWG port %d", cfg.Port)
	}
	if cfg.CIDR == "" {
		cfg.CIDR = "10.77.77.1/24"
	}
	if _, _, err := net.ParseCIDR(cfg.CIDR); err != nil {
		return fmt.Errorf("invalid AmneziaWG CIDR %q: %w", cfg.CIDR, err)
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1380
	}
	if cfg.MTU < 1280 || cfg.MTU > 1500 {
		return fmt.Errorf("AmneziaWG MTU %d out of range [1280..1500]", cfg.MTU)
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
	return ValidateObfsParams(cfg.Obfs)
}

// RenderAWGServerConfig generates `/etc/amnezia/amneziawg/<iface>.conf`.
func RenderAWGServerConfig(cfg AWGConfig, privateKey string) (string, error) {
	if err := ValidateAWGConfig(&cfg); err != nil {
		return "", err
	}
	if privateKey == "" {
		return "", errors.New("AmneziaWG private key is required")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", cfg.CIDR)
	fmt.Fprintf(&b, "ListenPort = %d\n", cfg.Port)
	fmt.Fprintf(&b, "PrivateKey = %s\n", privateKey)
	fmt.Fprintf(&b, "MTU = %d\n", cfg.MTU)
	fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
		cfg.Obfs.Jc, cfg.Obfs.Jmin, cfg.Obfs.Jmax, cfg.Obfs.S1, cfg.Obfs.S2,
		cfg.Obfs.H1, cfg.Obfs.H2, cfg.Obfs.H3, cfg.Obfs.H4)
	fmt.Fprintf(&b, "PostUp = iptables -A FORWARD -i %%i -j ACCEPT; iptables -t nat -A POSTROUTING -o $(ip -4 route show default | awk '{print $5; exit}') -j MASQUERADE\n")
	fmt.Fprintf(&b, "PostDown = iptables -D FORWARD -i %%i -j ACCEPT; iptables -t nat -D POSTROUTING -o $(ip -4 route show default | awk '{print $5; exit}') -j MASQUERADE\n")
	return b.String(), nil
}

// RenderAWGClientConfig generates an AmneziaWG client `.conf` including all obfuscation parameters.
func RenderAWGClientConfig(cfg AWGConfig, serverHost, serverPubKey, clientPrivKey, clientAddress string) string {
	endpointHost := serverHost
	if cfg.EndpointOverride != "" {
		endpointHost = cfg.EndpointOverride
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = %d
Jc = %d
Jmin = %d
Jmax = %d
S1 = %d
S2 = %d
H1 = %d
H2 = %d
H3 = %d
H4 = %d

[Peer]
PublicKey = %s
Endpoint = %s:%d
AllowedIPs = %s
PersistentKeepalive = %d
`, clientPrivKey, clientAddress, cfg.DNS, cfg.MTU,
		cfg.Obfs.Jc, cfg.Obfs.Jmin, cfg.Obfs.Jmax, cfg.Obfs.S1, cfg.Obfs.S2,
		cfg.Obfs.H1, cfg.Obfs.H2, cfg.Obfs.H3, cfg.Obfs.H4,
		serverPubKey, endpointHost, cfg.Port, cfg.AllowedIPs, cfg.Keepalive)
}

func randRange(max int) int {
	if max <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.LittleEndian.Uint32(b[:]) % uint32(max))
}

func randUint32Range(min, max uint32) uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return min + (binary.LittleEndian.Uint32(b[:]) % (max - min))
}
