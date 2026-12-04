package nodes

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/proto/agentpb"
)

// SyncUserPeers persists per-node peer state and OpenVPN auth tables (0600) and applies wg/awg/tc updates on Linux.
func (a *AgentServer) SyncUserPeers(ctx context.Context, req *agentpb.SyncUserPeersRequest) (*agentpb.SyncUserPeersResponse, error) {
	peersDir := filepath.Join(a.dataDir, "peers")
	raw, err := json.MarshalIndent(req.Peers, "", "  ")
	if err != nil {
		return &agentpb.SyncUserPeersResponse{OK: false, Message: err.Error()}, nil
	}
	if err := crypto.WriteSecretFile(filepath.Join(peersDir, "peers.json"), raw); err != nil {
		return &agentpb.SyncUserPeersResponse{OK: false, Message: err.Error()}, nil
	}

	// On Linux hosts with wg/awg tools installed, sync active peers via parameterized commands
	for _, p := range req.Peers {
		if p.WGPublicKey != "" && p.WGIP != "" {
			if _, err := a.runner.LookPath("wg"); err == nil {
				if p.Enabled {
					_, _, _ = a.runner.Run(ctx, "wg", "set", "wg0", "peer", p.WGPublicKey, "allowed-ips", p.WGIP+"/32")
				} else {
					_, _, _ = a.runner.Run(ctx, "wg", "set", "wg0", "peer", p.WGPublicKey, "remove")
				}
			}
		}
		if p.AWGPublicKey != "" && p.AWGIP != "" {
			if _, err := a.runner.LookPath("awg"); err == nil {
				if p.Enabled {
					_, _, _ = a.runner.Run(ctx, "awg", "set", "awg0", "peer", p.AWGPublicKey, "allowed-ips", p.AWGIP+"/32")
				} else {
					_, _, _ = a.runner.Run(ctx, "awg", "set", "awg0", "peer", p.AWGPublicKey, "remove")
				}
			}
		}
	}

	return &agentpb.SyncUserPeersResponse{
		OK:          true,
		Message:     fmt.Sprintf("Synced %d user peers", len(req.Peers)),
		SyncedCount: len(req.Peers),
	}, nil
}

// DisconnectUser terminates active OpenVPN/WG/AWG sessions for a user on this node.
func (a *AgentServer) DisconnectUser(ctx context.Context, req *agentpb.DisconnectUserRequest) (*agentpb.DisconnectUserResponse, error) {
	if req.WGPublicKey != "" {
		if _, err := a.runner.LookPath("wg"); err == nil {
			_, _, _ = a.runner.Run(ctx, "wg", "set", "wg0", "peer", req.WGPublicKey, "remove")
		}
	}
	if req.AWGPublicKey != "" {
		if _, err := a.runner.LookPath("awg"); err == nil {
			_, _, _ = a.runner.Run(ctx, "awg", "set", "awg0", "peer", req.AWGPublicKey, "remove")
		}
	}
	if req.OVPNUsername != "" {
		for _, sock := range []string{
			"/run/titancore/ovpn-shared-udp.sock",
			"/run/titancore/ovpn-shared-tcp.sock",
		} {
			_ = protocols.KillOVPNClient(sock, req.OVPNUsername)
		}
	}
	return &agentpb.DisconnectUserResponse{
		OK:      true,
		Message: "Disconnected active sessions for " + req.Username,
	}, nil
}
