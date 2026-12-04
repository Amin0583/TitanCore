package protocols

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
)

// IfaceNameRegex restricts network interface names per ARCHITECTURE.md §6 to prevent shell injection.
var IfaceNameRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,15}$`)

// ValidateIfaceName ensures a network interface name matches strict allowlist characters.
func ValidateIfaceName(name string) error {
	if !IfaceNameRegex.MatchString(name) {
		return fmt.Errorf("invalid interface name %q (must match ^[a-zA-Z0-9._-]{1,15}$)", name)
	}
	return nil
}

// CommandRunner executes system binaries safely using parameterized argument arrays (RULES.md #8).
type CommandRunner interface {
	Run(ctx context.Context, bin string, args ...string) (stdout string, stderr string, err error)
	LookPath(bin string) (string, error)
	FileExists(path string) bool
	ReadFile(path string) ([]byte, error)
}

// OSRunner executes real host OS commands via exec.CommandContext.
type OSRunner struct{}

func (OSRunner) Run(ctx context.Context, bin string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func (OSRunner) LookPath(bin string) (string, error) {
	return exec.LookPath(bin)
}

func (OSRunner) FileExists(path string) bool {
	return fileExistsOS(path)
}

func (OSRunner) ReadFile(path string) ([]byte, error) {
	return readFileOS(path)
}

// KeyBackupBundle stores a node's cryptographic protocol identities for Zero-Config-Change Node Rebuild.
type KeyBackupBundle struct {
	WGPrivateKey  string `json:"wg_private_key,omitempty"`
	WGPublicKey   string `json:"wg_public_key,omitempty"`
	AWGPrivateKey string `json:"awg_private_key,omitempty"`
	AWGPublicKey  string `json:"awg_public_key,omitempty"`
	OVPNCACert    string `json:"ovpn_ca_cert,omitempty"`
	OVPNCAKey     string `json:"ovpn_ca_key,omitempty"`
	OVPNServerCrt string `json:"ovpn_server_crt,omitempty"`
	OVPNServerKey string `json:"ovpn_server_key,omitempty"`
	OVPNTLSCrypt  string `json:"ovpn_tls_crypt,omitempty"`
	OVPNDHPEM     string `json:"ovpn_dh_pem,omitempty"`
}

var ErrInvalidProtocol = errors.New("unsupported protocol")
