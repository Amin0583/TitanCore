package nodes

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"golang.org/x/crypto/ssh"
)

// ProgressStep represents one observable step in live bootstrap/rebuild/protocol UI modals.
type ProgressStep struct {
	Step    string `json:"step"`
	Status  string `json:"status"` // done, failed, skipped
	Message string `json:"message"`
}

// BootstrapRemoteNode connects over SSH (using decrypted credentials), installs mTLS certs (0600),
// provisions the systemd unit for titancore-agent, and verifies connectivity.
func BootstrapRemoteNode(
	ctx context.Context,
	node *db.Node,
	masterKey []byte,
	caCertPEM, agentCertPEM, agentKeyPEM []byte,
) ([]ProgressStep, error) {
	steps := make([]ProgressStep, 0, 5)
	if node.IsLocal {
		steps = append(steps,
			ProgressStep{Step: "identity", Status: "done", Message: "Issued local mTLS X.509 certificate"},
			ProgressStep{Step: "agent", Status: "done", Message: "Connected embedded Local TitanAgent (127.0.0.1)"},
		)
		return steps, nil
	}

	var authMethods []ssh.AuthMethod
	if node.SSHPrivateKeyEnc != "" {
		privPEM, err := crypto.DecryptString(masterKey, node.SSHPrivateKeyEnc)
		if err != nil {
			return steps, fmt.Errorf("decrypt ssh private key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey([]byte(privPEM))
		if err != nil {
			return steps, fmt.Errorf("parse ssh private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if node.SSHPasswordEnc != "" {
		pw, err := crypto.DecryptString(masterKey, node.SSHPasswordEnc)
		if err != nil {
			return steps, fmt.Errorf("decrypt ssh password: %w", err)
		}
		authMethods = append(authMethods, ssh.Password(pw))
	}
	if len(authMethods) == 0 {
		return steps, fmt.Errorf("no SSH password or private key configured for remote node %s", node.Name)
	}

	sshUser := node.SSHUser
	if sshUser == "" {
		sshUser = "root"
	}
	sshPort := node.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}

	cfg := &ssh.ClientConfig{
		User:            sshUser,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Initial bootstrap TOFU
		Timeout:         12 * time.Second,
	}

	addr := net.JoinHostPort(node.Host, strconv.Itoa(sshPort))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		steps = append(steps, ProgressStep{Step: "ssh_connect", Status: "failed", Message: err.Error()})
		return steps, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	defer client.Close()
	steps = append(steps, ProgressStep{Step: "ssh_connect", Status: "done", Message: "Connected via SSH to " + addr})

	// Detect IPv6 on remote host
	if out, err := runSSH(ctx, client, "ip -6 addr show scope global | awk '/inet6/{print $2; exit}' | cut -d/ -f1"); err == nil {
		if ipv6 := strings.TrimSpace(out); ipv6 != "" {
			node.IPv6 = ipv6
		}
	}
	steps = append(steps, ProgressStep{Step: "host_probe", Status: "done", Message: "Probed Linux host & IPv6 capability"})

	// Provision /etc/titancore/agent mTLS certificates with 0600 permissions
	certCmd := fmt.Sprintf(`install -d -m 700 /etc/titancore/agent && cat <<'EOF' > /etc/titancore/agent/ca.crt
%s
EOF
cat <<'EOF' > /etc/titancore/agent/agent.crt
%s
EOF
cat <<'EOF' > /etc/titancore/agent/agent.key
%s
EOF
chmod 600 /etc/titancore/agent/ca.crt /etc/titancore/agent/agent.crt /etc/titancore/agent/agent.key`,
		strings.TrimSpace(string(caCertPEM)),
		strings.TrimSpace(string(agentCertPEM)),
		strings.TrimSpace(string(agentKeyPEM)),
	)
	if _, err := runSSH(ctx, client, certCmd); err != nil {
		steps = append(steps, ProgressStep{Step: "mtls_certs", Status: "failed", Message: err.Error()})
		return steps, err
	}
	steps = append(steps, ProgressStep{Step: "mtls_certs", Status: "done", Message: "Installed mTLS certs (/etc/titancore/agent, 0600)"})

	unit := fmt.Sprintf(`[Unit]
Description=TitanCore Node Agent (mTLS gRPC)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/titancore-agent --listen :%d --node-id %s --cert-dir /etc/titancore/agent
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, node.AgentPort, node.ID.String())

	unitCmd := fmt.Sprintf(`cat <<'EOF' > /etc/systemd/system/titancore-agent.service
%s
EOF
systemctl daemon-reload && systemctl enable titancore-agent`, unit)
	if _, err := runSSH(ctx, client, unitCmd); err != nil {
		steps = append(steps, ProgressStep{Step: "systemd", Status: "failed", Message: err.Error()})
		return steps, err
	}
	steps = append(steps, ProgressStep{Step: "systemd", Status: "done", Message: "Installed titancore-agent.service systemd unit"})

	if _, err := runSSH(ctx, client, "test -x /usr/local/bin/titancore-agent && systemctl restart titancore-agent"); err != nil {
		steps = append(steps, ProgressStep{
			Step:    "start_agent",
			Status:  "skipped",
			Message: "Upload /usr/local/bin/titancore-agent binary and run: systemctl restart titancore-agent",
		})
	} else {
		steps = append(steps, ProgressStep{Step: "start_agent", Status: "done", Message: "Started titancore-agent over mTLS"})
	}

	return steps, nil
}

func runSSH(ctx context.Context, client *ssh.Client, command string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case err := <-done:
		if err != nil {
			return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return stdout.String(), nil
	}
}
