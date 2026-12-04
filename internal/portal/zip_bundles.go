package portal

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
)

// BuildConfigsZip packages all WG, AWG, and OpenVPN configs into a single .zip archive
// to protect mobile file extensions (SPEC.md §7).
func BuildConfigsZip(snap PortalSnapshot, hideIP bool) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	for _, n := range snap.Nodes {
		prefix := sanitizeFileSeg(n.NodeName)
		if n.WGConf != "" {
			if err := addZipFile(zw, prefix+"-wireguard.conf", maybeMaskIP(n.WGConf, n.DisplayHost, hideIP)); err != nil {
				return nil, err
			}
		}
		if n.AWGConf != "" {
			if err := addZipFile(zw, prefix+"-amneziawg.conf", maybeMaskIP(n.AWGConf, n.DisplayHost, hideIP)); err != nil {
				return nil, err
			}
		}
		if n.OVPNConf != "" {
			if err := addZipFile(zw, prefix+"-openvpn.ovpn", maybeMaskIP(n.OVPNConf, n.DisplayHost, hideIP)); err != nil {
				return nil, err
			}
		}
	}
	creds := fmt.Sprintf("Username: %s\nPassword: %s\n", snap.User.OVPNUsername, snap.User.OVPNPassword)
	if err := addZipFile(zw, "openvpn-credentials.txt", creds); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildLinuxNetworkManagerZip packages NetworkManager-friendly .ovpn + .conf files and a helper import script.
func BuildLinuxNetworkManagerZip(snap PortalSnapshot) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	var script strings.Builder
	script.WriteString("#!/usr/bin/env bash\nset -e\n")
	for _, n := range snap.Nodes {
		prefix := sanitizeFileSeg(n.NodeName)
		if n.WGConf != "" {
			fname := prefix + "-wg0.conf"
			if err := addZipFile(zw, fname, n.WGConf); err != nil {
				return nil, err
			}
			fmt.Fprintf(&script, "nmcli connection import type wireguard file \"%s\" || true\n", fname)
		}
		if n.OVPNConf != "" {
			fname := prefix + ".ovpn"
			if err := addZipFile(zw, fname, n.OVPNConf); err != nil {
				return nil, err
			}
			fmt.Fprintf(&script, "nmcli connection import type openvpn file \"%s\" || true\n", fname)
		}
	}
	if err := addZipFile(zw, "import-networkmanager.sh", script.String()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func addZipFile(zw *zip.Writer, name, content string) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = w.Write([]byte(content))
	return err
}

func maybeMaskIP(content, host string, hideIP bool) string {
	if !hideIP || host == "" {
		return content
	}
	return strings.ReplaceAll(content, host, "HIDDEN-SERVER-IP")
}

func sanitizeFileSeg(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "node"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}
