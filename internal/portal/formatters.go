package portal

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// DetectSubFormat determines whether the requester is a browser or a VPN client app
// and selects browser | base64 | clash | singbox | plain.
func DetectSubFormat(userAgent, formatQuery string) string {
	if q := strings.ToLower(strings.TrimSpace(formatQuery)); q != "" {
		switch q {
		case "base64", "b64", "hiddify":
			return "base64"
		case "clash", "mihomo", "yaml":
			return "clash"
		case "singbox", "sing-box", "json":
			return "singbox"
		case "plain", "raw", "txt":
			return "plain"
		case "html", "browser":
			return "browser"
		}
	}

	ua := strings.ToLower(userAgent)
	switch {
	case strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") || strings.Contains(ua, "stash"):
		return "clash"
	case strings.Contains(ua, "sing-box") || strings.Contains(ua, "sfa") || strings.Contains(ua, "sfi") || strings.Contains(ua, "sfm"):
		return "singbox"
	case strings.Contains(ua, "hiddify") || strings.Contains(ua, "v2ray") || strings.Contains(ua, "nekobox") || strings.Contains(ua, "nekoray") || strings.Contains(ua, "shadowrocket") || strings.Contains(ua, "streisand") || strings.Contains(ua, "curl"):
		return "base64"
	case strings.Contains(ua, "mozilla/") || strings.Contains(ua, "chrome/") || strings.Contains(ua, "safari/") || strings.Contains(ua, "firefox/") || strings.Contains(ua, "edg/"):
		return "browser"
	default:
		return "base64"
	}
}

// BuildSubscriptionHeaders constructs standard subscription headers (`Subscription-Userinfo`, `Profile-Title`, etc.).
func BuildSubscriptionHeaders(snap PortalSnapshot, pageURL string) http.Header {
	h := make(http.Header)
	total := snap.User.QuotaBytes
	if total == 0 {
		total = 0
	}
	expireUnix := int64(0)
	if snap.User.ExpiresAt != nil {
		expireUnix = snap.User.ExpiresAt.Unix()
	}
	half := snap.User.UsedBytes / 2
	h.Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", half, snap.User.UsedBytes-half, total, expireUnix))
	title := snap.Branding.BrandName
	if title == "" {
		title = "TITAN VPN"
	}
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(title+" - "+snap.User.Username)))
	h.Set("Profile-Update-Interval", "12")
	if pageURL != "" {
		h.Set("Profile-Web-Page-Url", pageURL)
	}
	return h
}

func collectProxyURIs(snap PortalSnapshot) []string {
	var uris []string
	for _, ob := range snap.Outbounds {
		if ob.ProxyURI != "" {
			uris = append(uris, ob.ProxyURI)
		}
	}
	if len(uris) == 0 {
		for _, n := range snap.Nodes {
			if n.WGClientPrivKey != "" && n.WGServerPubKey != "" {
				uris = append(uris, fmt.Sprintf("wireguard://%s@%s:%d?publickey=%s&address=%s#%s-WG",
					n.WGClientPrivKey, n.DisplayHost, n.WGPort, n.WGServerPubKey, n.WGAddress, n.NodeName))
			}
		}
	}
	return uris
}

// RenderPlainSubscription returns newline-separated proxy/tunnel URIs.
func RenderPlainSubscription(snap PortalSnapshot) string {
	return strings.Join(collectProxyURIs(snap), "\n")
}

// RenderBase64Subscription returns standard base64-encoded subscription lines (Hiddify/v2rayNG compatible).
func RenderBase64Subscription(snap PortalSnapshot) string {
	return base64.StdEncoding.EncodeToString([]byte(RenderPlainSubscription(snap)))
}

// RenderClashYAML generates a valid Clash/Mihomo YAML configuration.
func RenderClashYAML(snap PortalSnapshot) string {
	var b strings.Builder
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\n")
	b.WriteString("proxies:\n")
	var names []string
	for _, n := range snap.Nodes {
		if n.WGClientPrivKey == "" || n.WGServerPubKey == "" {
			continue
		}
		pName := fmt.Sprintf("TITAN-%s-WG", n.NodeName)
		names = append(names, pName)
		ipOnly := strings.Split(n.WGAddress, "/")[0]
		fmt.Fprintf(&b, "  - name: %q\n    type: wireguard\n    server: %s\n    port: %d\n    ip: %s\n    public-key: %s\n    private-key: %s\n    mtu: %d\n    udp: true\n",
			pName, n.DisplayHost, n.WGPort, ipOnly, n.WGServerPubKey, n.WGClientPrivKey, n.WGMTU)
	}
	if len(names) == 0 {
		b.WriteString("  - name: \"TITAN-Direct\"\n    type: direct\n")
		names = append(names, "TITAN-Direct")
	}
	b.WriteString("proxy-groups:\n")
	fmt.Fprintf(&b, "  - name: %q\n    type: select\n    proxies:\n", snap.Branding.BrandName)
	for _, nm := range names {
		fmt.Fprintf(&b, "      - %q\n", nm)
	}
	b.WriteString("rules:\n")
	b.WriteString("  - GEOIP,IR,DIRECT\n")
	fmt.Fprintf(&b, "  - MATCH,%q\n", snap.Branding.BrandName)
	return b.String()
}

// RenderSingBoxJSON generates a client sing-box JSON profile.
func RenderSingBoxJSON(snap PortalSnapshot) string {
	outbounds := []map[string]any{
		{"type": "direct", "tag": "direct"},
		{"type": "block", "tag": "block"},
	}
	var tags []string
	for _, n := range snap.Nodes {
		if n.WGClientPrivKey == "" || n.WGServerPubKey == "" {
			continue
		}
		tag := "wg-" + n.NodeName
		tags = append(tags, tag)
		outbounds = append(outbounds, map[string]any{
			"type":            "wireguard",
			"tag":             tag,
			"server":          n.DisplayHost,
			"server_port":     n.WGPort,
			"local_address":   []string{n.WGAddress},
			"private_key":     n.WGClientPrivKey,
			"peer_public_key": n.WGServerPubKey,
			"mtu":             n.WGMTU,
		})
	}
	if len(tags) > 0 {
		outbounds = append([]map[string]any{{
			"type":      "selector",
			"tag":       "proxy",
			"outbounds": tags,
			"default":   tags[0],
		}}, outbounds...)
	}
	finalTag := "direct"
	if len(tags) > 0 {
		finalTag = "proxy"
	}
	doc := map[string]any{
		"inbounds": []map[string]any{
			{"type": "tun", "tag": "tun-in", "inet4_address": "172.19.0.1/30", "auto_route": true},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": []map[string]any{
				{"geosite": []string{"ir"}, "geoip": []string{"ir"}, "outbound": "direct"},
			},
			"final": finalTag,
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return string(raw)
}
