package outbounds

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParsedProxy represents a normalized proxy outbound extracted from a URI or subscription.
type ParsedProxy struct {
	Name        string         `json:"name"`
	Type        string         `json:"type"` // vless, vmess, trojan, shadowsocks, hysteria2, tuic, socks5, http, warp
	Server      string         `json:"server"`
	Port        int            `json:"port"`
	CountryCode string         `json:"country_code,omitempty"`
	Fingerprint string         `json:"fingerprint"`
	Config      map[string]any `json:"config"`
}

// ParseProxyURI parses VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS5, HTTP, and WARP URIs.
func ParseProxyURI(raw string) (ParsedProxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ParsedProxy{}, errors.New("empty proxy URI")
	}
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "vmess://"):
		return parseVMessURI(raw)
	case strings.HasPrefix(low, "vless://"):
		return parseVLESSOrTrojan("vless", raw)
	case strings.HasPrefix(low, "trojan://"):
		return parseVLESSOrTrojan("trojan", raw)
	case strings.HasPrefix(low, "ss://"):
		return parseShadowsocksURI(raw)
	case strings.HasPrefix(low, "hy2://"), strings.HasPrefix(low, "hysteria2://"):
		return parseHysteria2URI(raw)
	case strings.HasPrefix(low, "tuic://"):
		return parseTUICURI(raw)
	case strings.HasPrefix(low, "socks5://"), strings.HasPrefix(low, "socks://"):
		return parseSimpleProxyURI("socks5", raw)
	case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"):
		return parseSimpleProxyURI("http", raw)
	case strings.HasPrefix(low, "warp://"):
		return parseWARPURI(raw)
	default:
		return ParsedProxy{}, fmt.Errorf("unsupported outbound URI scheme")
	}
}

// ParseBulkSubscription decodes base64 or plain multiline subscription payloads and deduplicates entries.
func ParseBulkSubscription(raw string) ([]ParsedProxy, int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, 0, errors.New("empty subscription payload")
	}
	decoded := trimmed
	if !strings.Contains(trimmed, "://") {
		if b, err := decodeB64Flexible(trimmed); err == nil {
			decoded = string(b)
		}
	}

	seen := make(map[string]bool)
	var out []ParsedProxy
	skipped := 0
	for _, line := range strings.Split(strings.ReplaceAll(decoded, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p, err := ParseProxyURI(l)
		if err != nil {
			skipped++
			continue
		}
		if seen[p.Fingerprint] {
			skipped++
			continue
		}
		seen[p.Fingerprint] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, skipped, errors.New("no valid proxy entries found in subscription")
	}
	return out, skipped, nil
}

func parseVLESSOrTrojan(kind, raw string) (ParsedProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedProxy{}, err
	}
	port, _ := strconv.Atoi(u.Port())
	if u.Hostname() == "" || port <= 0 {
		return ParsedProxy{}, fmt.Errorf("invalid %s host/port", kind)
	}
	cred := u.User.Username()
	q := u.Query()
	name := firstNonEmpty(u.Fragment, fmt.Sprintf("%s-%s:%d", kind, u.Hostname(), port))
	cfg := map[string]any{
		"server":      u.Hostname(),
		"server_port": port,
		"network":     firstNonEmpty(q.Get("type"), "tcp"),
		"security":    q.Get("security"),
		"sni":         firstNonEmpty(q.Get("sni"), q.Get("peer")),
		"flow":        q.Get("flow"),
		"fp":          q.Get("fp"),
		"pbk":         q.Get("pbk"),
		"sid":         q.Get("sid"),
		"path":        q.Get("path"),
		"host":        q.Get("host"),
		"serviceName": q.Get("serviceName"),
	}
	if kind == "vless" {
		cfg["uuid"] = cred
	} else {
		cfg["password"] = cred
	}
	return ParsedProxy{
		Name:        name,
		Type:        kind,
		Server:      u.Hostname(),
		Port:        port,
		CountryCode: inferCountryCode(name),
		Fingerprint: fmt.Sprintf("%s|%s|%d|%s|%s", kind, u.Hostname(), port, cred, q.Get("type")),
		Config:      cfg,
	}, nil
}

func parseVMessURI(raw string) (ParsedProxy, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	decoded, err := decodeB64Flexible(body)
	if err != nil {
		return ParsedProxy{}, fmt.Errorf("invalid vmess base64: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return ParsedProxy{}, fmt.Errorf("invalid vmess JSON: %w", err)
	}
	host := fmt.Sprint(m["add"])
	port, _ := strconv.Atoi(fmt.Sprint(m["port"]))
	uuidStr := fmt.Sprint(m["id"])
	if host == "" || port <= 0 || uuidStr == "" {
		return ParsedProxy{}, errors.New("vmess missing add/port/id")
	}
	name := firstNonEmpty(fmt.Sprint(m["ps"]), fmt.Sprintf("vmess-%s:%d", host, port))
	if name == "<nil>" {
		name = fmt.Sprintf("vmess-%s:%d", host, port)
	}
	cfg := map[string]any{
		"server":      host,
		"server_port": port,
		"uuid":        uuidStr,
		"security":    firstNonEmpty(strVal(m["scy"]), "auto"),
		"network":     firstNonEmpty(strVal(m["net"]), "tcp"),
		"tls":         strVal(m["tls"]),
		"sni":         strVal(m["sni"]),
		"host":        strVal(m["host"]),
		"path":        strVal(m["path"]),
	}
	return ParsedProxy{
		Name:        name,
		Type:        "vmess",
		Server:      host,
		Port:        port,
		CountryCode: inferCountryCode(name),
		Fingerprint: fmt.Sprintf("vmess|%s|%d|%s", host, port, uuidStr),
		Config:      cfg,
	}, nil
}

func parseShadowsocksURI(raw string) (ParsedProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedProxy{}, err
	}
	var method, password, host string
	var port int
	if u.User != nil && u.Hostname() != "" && u.Port() != "" {
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
		userRaw := u.User.Username()
		if pw, ok := u.User.Password(); ok {
			method, password = userRaw, pw
		} else if dec, err := decodeB64Flexible(userRaw); err == nil {
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) == 2 {
				method, password = parts[0], parts[1]
			}
		}
	} else {
		// Legacy ss://base64(method:password@host:port)#name
		stripped := strings.TrimPrefix(raw, "ss://")
		if idx := strings.IndexByte(stripped, '#'); idx >= 0 {
			stripped = stripped[:idx]
		}
		dec, err := decodeB64Flexible(stripped)
		if err != nil {
			return ParsedProxy{}, err
		}
		at := strings.LastIndexByte(string(dec), '@')
		if at <= 0 {
			return ParsedProxy{}, errors.New("invalid ss URI")
		}
		creds := strings.SplitN(string(dec[:at]), ":", 2)
		hp := strings.SplitN(string(dec[at+1:]), ":", 2)
		if len(creds) != 2 || len(hp) != 2 {
			return ParsedProxy{}, errors.New("invalid ss host/creds")
		}
		method, password = creds[0], creds[1]
		host = hp[0]
		port, _ = strconv.Atoi(hp[1])
	}
	if host == "" || port <= 0 || method == "" {
		return ParsedProxy{}, errors.New("incomplete shadowsocks URI")
	}
	name := firstNonEmpty(u.Fragment, fmt.Sprintf("ss-%s:%d", host, port))
	return ParsedProxy{
		Name:        name,
		Type:        "shadowsocks",
		Server:      host,
		Port:        port,
		CountryCode: inferCountryCode(name),
		Fingerprint: fmt.Sprintf("ss|%s|%d|%s", host, port, method),
		Config: map[string]any{
			"server":      host,
			"server_port": port,
			"method":      method,
			"password":    password,
		},
	}, nil
}

func parseHysteria2URI(raw string) (ParsedProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedProxy{}, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := firstNonEmpty(u.Fragment, fmt.Sprintf("hy2-%s:%d", u.Hostname(), port))
	return ParsedProxy{
		Name:        name,
		Type:        "hysteria2",
		Server:      u.Hostname(),
		Port:        port,
		CountryCode: inferCountryCode(name),
		Fingerprint: fmt.Sprintf("hy2|%s|%d|%s", u.Hostname(), port, u.User.Username()),
		Config: map[string]any{
			"server":      u.Hostname(),
			"server_port": port,
			"password":    u.User.Username(),
			"sni":         q.Get("sni"),
			"insecure":    q.Get("insecure") == "1",
			"obfs":        q.Get("obfs"),
			"obfs_pw":     q.Get("obfs-password"),
		},
	}, nil
}

func parseTUICURI(raw string) (ParsedProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedProxy{}, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	pw, _ := u.User.Password()
	q := u.Query()
	name := firstNonEmpty(u.Fragment, fmt.Sprintf("tuic-%s:%d", u.Hostname(), port))
	return ParsedProxy{
		Name:        name,
		Type:        "tuic",
		Server:      u.Hostname(),
		Port:        port,
		CountryCode: inferCountryCode(name),
		Fingerprint: fmt.Sprintf("tuic|%s|%d|%s", u.Hostname(), port, u.User.Username()),
		Config: map[string]any{
			"server":             u.Hostname(),
			"server_port":        port,
			"uuid":               u.User.Username(),
			"password":           pw,
			"sni":                q.Get("sni"),
			"congestion_control": firstNonEmpty(q.Get("congestion_control"), "bbr"),
		},
	}, nil
}

func parseSimpleProxyURI(kind, raw string) (ParsedProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedProxy{}, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		if kind == "socks5" {
			port = 1080
		} else if u.Scheme == "https" {
			port = 443
		} else {
			port = 8080
		}
	}
	pw, _ := u.User.Password()
	name := firstNonEmpty(u.Fragment, fmt.Sprintf("%s-%s:%d", kind, u.Hostname(), port))
	return ParsedProxy{
		Name:        name,
		Type:        kind,
		Server:      u.Hostname(),
		Port:        port,
		CountryCode: inferCountryCode(name),
		Fingerprint: fmt.Sprintf("%s|%s|%d|%s", kind, u.Hostname(), port, u.User.Username()),
		Config: map[string]any{
			"server":      u.Hostname(),
			"server_port": port,
			"username":    u.User.Username(),
			"password":    pw,
			"tls":         u.Scheme == "https",
		},
	}, nil
}

func parseWARPURI(raw string) (ParsedProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedProxy{}, err
	}
	q := u.Query()
	host := firstNonEmpty(u.Hostname(), "engage.cloudflareclient.com")
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 2408
	}
	name := firstNonEmpty(u.Fragment, "Cloudflare-WARP")
	return ParsedProxy{
		Name:        name,
		Type:        "warp",
		Server:      host,
		Port:        port,
		CountryCode: "CF",
		Fingerprint: fmt.Sprintf("warp|%s|%d|%s", host, port, q.Get("privatekey")),
		Config: map[string]any{
			"server":        host,
			"server_port":   port,
			"private_key":   q.Get("privatekey"),
			"peer_pub_key":  firstNonEmpty(q.Get("publickey"), "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
			"local_address": firstNonEmpty(q.Get("address"), "172.16.0.2/32"),
			"mtu":           1280,
		},
	}, nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

var knownCountries = []string{"DE", "NL", "FR", "GB", "UK", "US", "FI", "SE", "TR", "AE", "JP", "SG", "CA", "CH", "PL", "IT"}

func inferCountryCode(name string) string {
	up := strings.ToUpper(name)
	for _, cc := range knownCountries {
		if strings.Contains(up, "["+cc+"]") || strings.HasPrefix(up, cc+"-") || strings.Contains(up, " "+cc+" ") || strings.HasSuffix(up, "-"+cc) {
			if cc == "UK" {
				return "GB"
			}
			return cc
		}
	}
	return ""
}
