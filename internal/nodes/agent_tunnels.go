package nodes

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/proto/agentpb"
)

// ApplyTunnelSide writes one side (entry or exit) of an inter-node tunnel config (0600)
// and executes parameterized ip/systemd commands on Linux hosts.
func (a *AgentServer) ApplyTunnelSide(ctx context.Context, req *agentpb.TunnelSideRequest) (*agentpb.TunnelSideResponse, error) {
	if req.IfaceName != "" {
		if err := protocols.ValidateIfaceName(req.IfaceName); err != nil {
			return &agentpb.TunnelSideResponse{OK: false, Message: err.Error()}, nil
		}
	}
	steps := []string{fmt.Sprintf("Validating %s tunnel (%s side, mode=%s)", req.Method, req.Role, req.Mode)}
	tunDir := filepath.Join(a.dataDir, "tunnels")
	short := req.TunnelID
	if len(short) > 6 {
		short = short[:6]
	}

	if req.Action == "remove" {
		if _, err := a.runner.LookPath("ip"); err == nil && req.IfaceName != "" {
			_, _, _ = a.runner.Run(ctx, "ip", "link", "del", req.IfaceName)
		}
		a.applySystemdAction(ctx, "titancore-tun-"+short, "stop", &steps)
		return &agentpb.TunnelSideResponse{OK: true, Message: "Tunnel side removed", Steps: steps}, nil
	}

	confPath := filepath.Join(tunDir, fmt.Sprintf("tun-%s-%s.json", short, req.Role))
	if err := crypto.WriteSecretFile(confPath, req.ConfigJSON); err != nil {
		return &agentpb.TunnelSideResponse{OK: false, Message: err.Error(), Steps: steps}, nil
	}
	steps = append(steps, "Wrote tunnel config (0600) to "+confPath)

	if len(req.Commands) > 0 {
		if _, err := a.runner.LookPath("ip"); err == nil {
			for _, cmd := range req.Commands {
				if len(cmd) > 0 {
					_, _, _ = a.runner.Run(ctx, cmd[0], cmd[1:]...)
				}
			}
			steps = append(steps, fmt.Sprintf("Applied %d kernel tunnel/ip commands", len(req.Commands)))
		} else {
			steps = append(steps, "Prepared kernel tunnel commands (non-Linux host)")
		}
	}

	return &agentpb.TunnelSideResponse{
		OK:      true,
		Message: fmt.Sprintf("Configured %s (%s side)", req.Method, req.Role),
		Steps:   steps,
	}, nil
}
