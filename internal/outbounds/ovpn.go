package outbounds

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/titancore/titancore/internal/protocols"
)

// dangerousOVPNDirectives lists directives stripped per RULES.md #9 and ARCHITECTURE.md §3.1
// to block arbitrary command execution and prevent OpenVPN from hijacking host routing.
var dangerousOVPNDirectives = map[string]bool{
	"script-security":       true,
	"up":                    true,
	"down":                  true,
	"route-up":              true,
	"route-pre-down":        true,
	"ipchange":              true,
	"client-connect":        true,
	"client-disconnect":     true,
	"learn-address":         true,
	"auth-user-pass-verify": true,
	"tls-verify":            true,
	"plugin":                true,
	"setenv":                true,
	"setenv-safe":           true,
	"management":            true,
	"route":                 true,
	"route-gateway":         true,
	"redirect-gateway":      true,
	"dhcp-option":           true,
	"ifconfig-noexec":       true,
	"route-nopull":          true,
	"dev":                   true,
	"dev-type":              true,
	"auth-user-pass":        true,
	"daemon":                true,
	"log":                   true,
	"log-append":            true,
	"writepid":              true,
	"cd":                    true,
	"chroot":                true,
}

var validRemoteRe = regexp.MustCompile(`(?i)^[a-z0-9._:-]+(\s+\d{1,5}(\s+(udp|tcp|udp4|tcp4|udp6|tcp6))?)?$`)

// OVPNOutboundConfig holds sanitized OpenVPN client outbound details.
type OVPNOutboundConfig struct {
	SanitizedOVPN string `json:"sanitized_ovpn"`
	RemoteHost    string `json:"remote_host"`
	RemotePort    string `json:"remote_port"`
	Username      string `json:"username,omitempty"`
	HasPassword   bool   `json:"has_password,omitempty"`
	KillSwitch    bool   `json:"kill_switch"`
}

// SanitizeAndRewriteOVPN strips dangerous directives, enforces `route-nopull`,
// binds a dedicated `tun-ob-<short>` interface, and returns sanitized config + interface name.
func SanitizeAndRewriteOVPN(raw, idShort string, hasAuth bool) (OVPNOutboundConfig, string, error) {
	if strings.TrimSpace(raw) == "" {
		return OVPNOutboundConfig{}, "", errors.New("empty .ovpn configuration")
	}
	iface := "tun-ob-" + sanitizeShortID(idShort)
	if err := protocols.ValidateIfaceName(iface); err != nil {
		return OVPNOutboundConfig{}, "", err
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines)+8)
	inBlock := false
	hasClient := false
	hasRemote := false
	var remoteHost, remotePort string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			if !inBlock {
				continue
			}
		}

		// Preserve inline certificate/key blocks (<ca>, <cert>, <key>, <tls-auth>, <tls-crypt>)
		if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") {
			tag := strings.ToLower(strings.Trim(trimmed, "<>/"))
			switch tag {
			case "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "dh", "secret", "extra-certs":
				inBlock = !strings.HasPrefix(trimmed, "</")
				kept = append(kept, trimmed)
				continue
			default:
				return OVPNOutboundConfig{}, "", fmt.Errorf("disallowed inline block <%s> in .ovpn", tag)
			}
		}
		if inBlock {
			kept = append(kept, line)
			continue
		}

		if !inBlock {
			if idx := strings.IndexAny(trimmed, "#;"); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[:idx])
				if trimmed == "" {
					continue
				}
			}
		}

		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		dir := strings.ToLower(fields[0])
		if dangerousOVPNDirectives[dir] {
			continue
		}
		if dir == "client" {
			hasClient = true
		}
		if dir == "remote" {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, fields[0]))
			if !validRemoteRe.MatchString(rest) {
				return OVPNOutboundConfig{}, "", fmt.Errorf("invalid remote directive %q", trimmed)
			}
			hasRemote = true
			if remoteHost == "" && len(fields) >= 2 {
				remoteHost = fields[1]
				if len(fields) >= 3 {
					remotePort = fields[2]
				}
			}
		}
		kept = append(kept, trimmed)
	}

	if !hasRemote {
		return OVPNOutboundConfig{}, "", errors.New(".ovpn missing valid remote directive")
	}

	var b strings.Builder
	b.WriteString("# Sanitized by TitanCore Outbound Engine (RULES.md #5 & #9)\n")
	if !hasClient {
		b.WriteString("client\n")
	}
	for _, l := range kept {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "dev %s\n", iface)
	b.WriteString("dev-type tun\n")
	b.WriteString("route-nopull\n")
	b.WriteString("persist-key\n")
	b.WriteString("persist-tun\n")
	fmt.Fprintf(&b, "management /run/titancore/ovpn-ob-%s.sock unix\n", sanitizeShortID(idShort))
	if hasAuth {
		fmt.Fprintf(&b, "auth-user-pass /etc/titancore/outbounds/ovpn-%s.auth\n", sanitizeShortID(idShort))
	}

	return OVPNOutboundConfig{
		SanitizedOVPN: b.String(),
		RemoteHost:    remoteHost,
		RemotePort:    remotePort,
		HasPassword:   hasAuth,
	}, iface, nil
}

func sanitizeShortID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 6 {
			break
		}
	}
	if b.Len() == 0 {
		return "0"
	}
	return strings.ToLower(b.String())
}
