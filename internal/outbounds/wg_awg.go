package outbounds

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/titancore/titancore/internal/protocols"
)

// WGOutboundConfig holds parsed WireGuard or AmneziaWG client tunnel parameters.
type WGOutboundConfig struct {
	IsAmnezia    bool                  `json:"is_amnezia"`
	PrivateKey   string                `json:"private_key"`
	Address      string                `json:"address"`
	DNS          string                `json:"dns,omitempty"`
	MTU          int                   `json:"mtu,omitempty"`
	PeerPubKey   string                `json:"peer_public_key"`
	PresharedKey string                `json:"preshared_key,omitempty"`
	Endpoint     string                `json:"endpoint"`
	AllowedIPs   string                `json:"allowed_ips,omitempty"`
	Keepalive    int                   `json:"keepalive,omitempty"`
	Reserved     []int                 `json:"reserved,omitempty"`
	Obfs         *protocols.ObfsParams `json:"obfs,omitempty"`
	RenderedConf string                `json:"rendered_conf"`
	KillSwitch   bool                  `json:"kill_switch"`
}

// ParseWGOrAWGClient parses either a wg-quick `.conf` or `wireguard://` / `amneziawg://` URI,
// and forces `Table = off` and `FwMark = <fwmark>` per RULES.md #5.
func ParseWGOrAWGClient(raw, idShort string, fwmark int) (WGOutboundConfig, string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return WGOutboundConfig{}, "", "", errors.New("empty WireGuard/AmneziaWG config")
	}

	var cfg WGOutboundConfig
	var name string
	var err error

	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "wireguard://") || strings.HasPrefix(low, "wg://") ||
		strings.HasPrefix(low, "amneziawg://") || strings.HasPrefix(low, "awg://") {
		cfg, name, err = parseWGURI(trimmed)
	} else {
		cfg, err = parseWGQuickConf(trimmed)
	}
	if err != nil {
		return WGOutboundConfig{}, "", "", err
	}

	if cfg.PrivateKey == "" || cfg.PeerPubKey == "" || cfg.Endpoint == "" {
		return WGOutboundConfig{}, "", "", errors.New("WireGuard/AmneziaWG config requires PrivateKey, PublicKey, and Endpoint")
	}
	if cfg.Address == "" {
		cfg.Address = "10.0.0.2/32"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1380
	}
	if cfg.AllowedIPs == "" {
		cfg.AllowedIPs = "0.0.0.0/0, ::/0"
	}
	if cfg.Keepalive <= 0 {
		cfg.Keepalive = 25
	}
	if cfg.IsAmnezia && cfg.Obfs != nil {
		if err := protocols.ValidateObfsParams(*cfg.Obfs); err != nil {
			return WGOutboundConfig{}, "", "", fmt.Errorf("invalid AmneziaWG obfs params: %w", err)
		}
	}

	prefix := "wg-ob-"
	if cfg.IsAmnezia {
		prefix = "awg-ob-"
	}
	iface := prefix + sanitizeShortID(idShort)
	if err := protocols.ValidateIfaceName(iface); err != nil {
		return WGOutboundConfig{}, "", "", err
	}

	cfg.RenderedConf = renderWGClientConf(cfg, fwmark)
	return cfg, iface, name, nil
}

func parseWGQuickConf(raw string) (WGOutboundConfig, error) {
	var cfg WGOutboundConfig
	var obfs protocols.ObfsParams
	hasObfs := false
	section := ""

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.ToLower(strings.Trim(t, "[]"))
			continue
		}
		if idx := strings.IndexByte(t, '#'); idx >= 0 {
			t = strings.TrimSpace(t[:idx])
		}
		if idx := strings.IndexByte(t, ';'); idx >= 0 {
			t = strings.TrimSpace(t[:idx])
		}
		if t == "" {
			continue
		}
		eq := strings.IndexByte(t, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(t[:eq]))
		val := strings.TrimSpace(t[eq+1:])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				cfg.Address = val
			case "dns":
				cfg.DNS = val
			case "mtu":
				cfg.MTU, _ = strconv.Atoi(val)
			case "jc":
				obfs.Jc, _ = strconv.Atoi(val)
				hasObfs = true
			case "jmin":
				obfs.Jmin, _ = strconv.Atoi(val)
				hasObfs = true
			case "jmax":
				obfs.Jmax, _ = strconv.Atoi(val)
				hasObfs = true
			case "s1":
				obfs.S1, _ = strconv.Atoi(val)
				hasObfs = true
			case "s2":
				obfs.S2, _ = strconv.Atoi(val)
				hasObfs = true
			case "h1":
				v, _ := strconv.ParseUint(val, 10, 32)
				obfs.H1 = uint32(v)
				hasObfs = true
			case "h2":
				v, _ := strconv.ParseUint(val, 10, 32)
				obfs.H2 = uint32(v)
				hasObfs = true
			case "h3":
				v, _ := strconv.ParseUint(val, 10, 32)
				obfs.H3 = uint32(v)
				hasObfs = true
			case "h4":
				v, _ := strconv.ParseUint(val, 10, 32)
				obfs.H4 = uint32(v)
				hasObfs = true
			}
		case "peer":
			switch key {
			case "publickey":
				cfg.PeerPubKey = val
			case "presharedkey":
				cfg.PresharedKey = val
			case "endpoint":
				cfg.Endpoint = val
			case "allowedips":
				cfg.AllowedIPs = val
			case "persistentkeepalive":
				cfg.Keepalive, _ = strconv.Atoi(val)
			}
		}
	}
	if hasObfs {
		cfg.IsAmnezia = true
		cfg.Obfs = &obfs
	}
	return cfg, nil
}

func parseWGURI(raw string) (WGOutboundConfig, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return WGOutboundConfig{}, "", err
	}
	q := u.Query()
	priv, _ := url.PathUnescape(u.User.Username())
	if priv == "" {
		priv = q.Get("privatekey")
	}
	cfg := WGOutboundConfig{
		IsAmnezia:    strings.EqualFold(u.Scheme, "amneziawg") || strings.EqualFold(u.Scheme, "awg"),
		PrivateKey:   priv,
		Address:      firstNonEmpty(q.Get("address"), q.Get("ip"), "10.0.0.2/32"),
		DNS:          q.Get("dns"),
		PeerPubKey:   firstNonEmpty(q.Get("publickey"), q.Get("pk")),
		PresharedKey: firstNonEmpty(q.Get("presharedkey"), q.Get("psk")),
		Endpoint:     u.Host,
		AllowedIPs:   firstNonEmpty(q.Get("allowedips"), "0.0.0.0/0, ::/0"),
	}
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu > 0 {
		cfg.MTU = mtu
	}
	if ka, err := strconv.Atoi(q.Get("keepalive")); err == nil && ka > 0 {
		cfg.Keepalive = ka
	}
	if res := q.Get("reserved"); res != "" {
		for _, p := range strings.Split(res, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
				cfg.Reserved = append(cfg.Reserved, n)
			}
		}
	}
	if q.Get("jc") != "" || cfg.IsAmnezia {
		jc, _ := strconv.Atoi(q.Get("jc"))
		jmin, _ := strconv.Atoi(q.Get("jmin"))
		jmax, _ := strconv.Atoi(q.Get("jmax"))
		s1, _ := strconv.Atoi(q.Get("s1"))
		s2, _ := strconv.Atoi(q.Get("s2"))
		h1, _ := strconv.ParseUint(q.Get("h1"), 10, 32)
		h2, _ := strconv.ParseUint(q.Get("h2"), 10, 32)
		h3, _ := strconv.ParseUint(q.Get("h3"), 10, 32)
		h4, _ := strconv.ParseUint(q.Get("h4"), 10, 32)
		if jc > 0 {
			cfg.IsAmnezia = true
			cfg.Obfs = &protocols.ObfsParams{
				Jc: jc, Jmin: jmin, Jmax: jmax, S1: s1, S2: s2,
				H1: uint32(h1), H2: uint32(h2), H3: uint32(h3), H4: uint32(h4),
			}
		}
	}
	name := strings.TrimSpace(u.Fragment)
	return cfg, name, nil
}

func renderWGClientConf(cfg WGOutboundConfig, fwmark int) string {
	var b strings.Builder
	b.WriteString("# Enforced by TitanCore Outbound Engine (Table = off, FwMark bypass per RULES.md #5)\n")
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", cfg.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", cfg.Address)
	fmt.Fprintf(&b, "MTU = %d\n", cfg.MTU)
	b.WriteString("Table = off\n")
	if fwmark > 0 {
		fmt.Fprintf(&b, "FwMark = %d\n", fwmark)
	}
	if cfg.IsAmnezia && cfg.Obfs != nil {
		fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
			cfg.Obfs.Jc, cfg.Obfs.Jmin, cfg.Obfs.Jmax, cfg.Obfs.S1, cfg.Obfs.S2,
			cfg.Obfs.H1, cfg.Obfs.H2, cfg.Obfs.H3, cfg.Obfs.H4)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", cfg.PeerPubKey)
	if cfg.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", cfg.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", cfg.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", cfg.AllowedIPs)
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", cfg.Keepalive)
	return b.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
