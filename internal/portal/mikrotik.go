package portal

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
)

// RenderMikroTikWireGuardRSC generates a 1-click RouterOS v7 WireGuard setup script (.rsc)
// with Interface, Peer, IP address, Routing, and Masquerade NAT (SPEC.md §7).
func RenderMikroTikWireGuardRSC(snap PortalSnapshot, node PortalNodeConfig) string {
	iface := "wg-titan"
	addr := node.WGAddress
	if addr == "" {
		addr = "10.8.0.2/24"
	}
	mtu := node.WGMTU
	if mtu <= 0 {
		mtu = 1420
	}
	port := node.WGPort
	if port <= 0 {
		port = 51820
	}
	return fmt.Sprintf(`# TitanCore MikroTik RouterOS v7 WireGuard Setup (%s)
# User: %s | Brand: %s
/interface wireguard
add listen-port=13231 mtu=%d name=%s private-key="%s" comment="TitanCore WireGuard"

/interface wireguard peers
add allowed-address=0.0.0.0/0 endpoint-address=%s endpoint-port=%d interface=%s persistent-keepalive=25s public-key="%s"

/ip address
add address=%s interface=%s network=%s

/ip firewall nat
add action=masquerade chain=srcnat out-interface=%s comment="TitanCore WG NAT"

/routing table
add disabled=no fib name=titan-wg

/ip route
add dst-address=0.0.0.0/0 gateway=%s routing-table=titan-wg
`,
		node.NodeName,
		snap.User.Username,
		snap.Branding.BrandName,
		mtu, iface, node.WGClientPrivKey,
		node.DisplayHost, port, iface, node.WGServerPubKey,
		addr, iface, networkOfCIDR(addr),
		iface,
		iface,
	)
}

// RenderMikroTikOpenVPNBundle creates a MikroTik RouterOS v7 compatible OpenVPN ZIP bundle:
// - Split ca.crt, client.crt, client.key (NO tls-crypt, since RouterOS OpenVPN does not support tls-crypt)
// - client-mikrotik.ovpn (without tls-crypt)
// - mikrotik-ovpn-import.rsc (certificate import + ovpn-client + masquerade NAT)
func RenderMikroTikOpenVPNBundle(snap PortalSnapshot, node PortalNodeConfig) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	files := map[string]string{
		"ca.crt":               node.OVPNCACert,
		"client.crt":           node.OVPNClientCert,
		"client.key":           node.OVPNClientKey,
		"client-mikrotik.ovpn": node.OVPNMikroTikConf,
		"mikrotik-ovpn-import.rsc": fmt.Sprintf(`# TitanCore MikroTik RouterOS v7 OpenVPN Setup (%s)
# Upload ca.crt, client.crt, client.key via Files before running /import mikrotik-ovpn-import.rsc
/certificate
import file-name=ca.crt passphrase=""
import file-name=client.crt passphrase=""
import file-name=client.key passphrase=""

/interface ovpn-client
add name=ovpn-titan connect-to=%s port=1194 mode=ip protocol=tcp user="%s" password="%s" certificate=client.crt_0 cipher=aes256-gcm auth=sha256 add-default-route=no comment="TitanCore OpenVPN"

/ip firewall nat
add action=masquerade chain=srcnat out-interface=ovpn-titan comment="TitanCore OVPN NAT"
`, node.NodeName, node.DisplayHost, snap.User.OVPNUsername, snap.User.OVPNPassword),
	}

	for name, content := range files {
		if strings.TrimSpace(content) == "" {
			content = "# placeholder\n"
		}
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(content)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func networkOfCIDR(cidr string) string {
	ipOnly := strings.Split(cidr, "/")[0]
	parts := strings.Split(ipOnly, ".")
	if len(parts) == 4 {
		return fmt.Sprintf("%s.%s.%s.0", parts[0], parts[1], parts[2])
	}
	return "10.8.0.0"
}
