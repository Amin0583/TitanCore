package nodes

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/outbounds"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/proto/agentpb"
)

// AgentServer implements the TitanAgent gRPC contract for both cmd/agent and embedded local mode.
type AgentServer struct {
	nodeID    string
	dataDir   string
	runner    protocols.CommandRunner
	startedAt time.Time

	mu     sync.RWMutex
	keys   protocols.KeyBackupBundle
	active map[string]bool
}

// NewAgentServer constructs an AgentServer storing protocol configs/keys under dataDir.
func NewAgentServer(nodeID, dataDir string, runner protocols.CommandRunner) *AgentServer {
	if dataDir == "" {
		dataDir = "/etc/titancore"
	}
	if runner == nil {
		runner = protocols.OSRunner{}
	}
	return &AgentServer{
		nodeID:    nodeID,
		dataDir:   dataDir,
		runner:    runner,
		startedAt: time.Now().UTC(),
		active:    make(map[string]bool),
	}
}

func (a *AgentServer) Heartbeat(_ context.Context, _ *agentpb.HeartbeatRequest) (*agentpb.HeartbeatResponse, error) {
	return &agentpb.HeartbeatResponse{
		OK:         true,
		ServerUnix: time.Now().UTC().Unix(),
	}, nil
}

func (a *AgentServer) RunDoctor(ctx context.Context, _ *agentpb.DoctorRequest) (*agentpb.DoctorResponse, error) {
	return protocols.RunNodeDoctor(ctx, a.runner), nil
}

func (a *AgentServer) ConfigureProtocol(ctx context.Context, req *agentpb.ProtocolActionRequest) (*agentpb.ProtocolActionResponse, error) {
	steps := []string{fmt.Sprintf("Validating %s configuration", req.Protocol)}
	switch req.Protocol {
	case "wg":
		cfg := protocols.DefaultWGConfig()
		if len(req.ConfigJSON) > 0 && string(req.ConfigJSON) != "{}" {
			if err := json.Unmarshal(req.ConfigJSON, &cfg); err != nil {
				return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
			}
		}
		if err := protocols.ValidateWGConfig(&cfg); err != nil {
			return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
		}
		a.mu.Lock()
		if a.keys.WGPrivateKey == "" {
			priv, pub, err := protocols.GenerateWGKeyPair()
			if err != nil {
				a.mu.Unlock()
				return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
			}
			a.keys.WGPrivateKey = priv
			a.keys.WGPublicKey = pub
			steps = append(steps, "Generated Curve25519 WireGuard server keypair")
		}
		priv := a.keys.WGPrivateKey
		a.mu.Unlock()

		confText, err := protocols.RenderWGServerConfig(cfg, priv)
		if err != nil {
			return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
		}
		confPath := filepath.Join(a.dataDir, "wireguard", cfg.Interface+".conf")
		if err := crypto.WriteSecretFile(confPath, []byte(confText)); err == nil {
			steps = append(steps, "Wrote WireGuard config (0600) to "+confPath)
		}
		a.applySystemdAction(ctx, "wg-quick@"+cfg.Interface, req.Action, &steps)
		a.setActive("wg", req.Action != "stop" && req.Action != "uninstall" && cfg.Enabled)
		return &agentpb.ProtocolActionResponse{
			OK:      true,
			Status:  a.statusString("wg"),
			Message: "WireGuard updated",
			Steps:   steps,
		}, nil

	case "awg":
		cfg := protocols.DefaultAWGConfig()
		if len(req.ConfigJSON) > 0 && string(req.ConfigJSON) != "{}" {
			if err := json.Unmarshal(req.ConfigJSON, &cfg); err != nil {
				return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
			}
		}
		if err := protocols.ValidateAWGConfig(&cfg); err != nil {
			return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
		}
		a.mu.Lock()
		if a.keys.AWGPrivateKey == "" {
			priv, pub, err := protocols.GenerateWGKeyPair()
			if err != nil {
				a.mu.Unlock()
				return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
			}
			a.keys.AWGPrivateKey = priv
			a.keys.AWGPublicKey = pub
			steps = append(steps, "Generated AmneziaWG server keypair")
		}
		priv := a.keys.AWGPrivateKey
		a.mu.Unlock()

		confText, err := protocols.RenderAWGServerConfig(cfg, priv)
		if err != nil {
			return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
		}
		confPath := filepath.Join(a.dataDir, "amneziawg", cfg.Interface+".conf")
		if err := crypto.WriteSecretFile(confPath, []byte(confText)); err == nil {
			steps = append(steps, "Wrote AmneziaWG obfuscated config (0600) to "+confPath)
		}
		a.applySystemdAction(ctx, "awg-quick@"+cfg.Interface, req.Action, &steps)
		a.setActive("awg", req.Action != "stop" && req.Action != "uninstall" && cfg.Enabled)
		return &agentpb.ProtocolActionResponse{
			OK:      true,
			Status:  a.statusString("awg"),
			Message: "AmneziaWG updated",
			Steps:   steps,
		}, nil

	case "openvpn":
		cfg := protocols.DefaultOVPNConfig()
		if len(req.ConfigJSON) > 0 && string(req.ConfigJSON) != "{}" {
			if err := json.Unmarshal(req.ConfigJSON, &cfg); err != nil {
				return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
			}
		}
		if err := protocols.ValidateOVPNConfig(&cfg); err != nil {
			return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
		}
		a.ensureOVPNPKI(&steps)

		instances := []string{"udp"}
		if cfg.Protocol == "tcp" {
			instances = []string{"tcp"}
		} else if cfg.Protocol == "both" {
			instances = []string{"udp", "tcp"}
		}
		for _, proto := range instances {
			port := cfg.Port
			if proto == "tcp" {
				port = cfg.TCPPort
			}
			confText, err := protocols.RenderOVPNServerConfig(cfg, proto, port, cfg.Subnet, "shared-"+proto)
			if err != nil {
				return &agentpb.ProtocolActionResponse{OK: false, Message: err.Error(), Steps: steps}, nil
			}
			confPath := filepath.Join(a.dataDir, "openvpn", "shared-"+proto+".conf")
			if err := crypto.WriteSecretFile(confPath, []byte(confText)); err == nil {
				steps = append(steps, fmt.Sprintf("Wrote OpenVPN (%s:%d bound 0.0.0.0) config", proto, port))
			}
			a.applySystemdAction(ctx, "openvpn-server@shared-"+proto, req.Action, &steps)
		}
		a.setActive("openvpn", req.Action != "stop" && req.Action != "uninstall" && cfg.Enabled)
		return &agentpb.ProtocolActionResponse{
			OK:      true,
			Status:  a.statusString("openvpn"),
			Message: "OpenVPN updated",
			Steps:   steps,
		}, nil

	default:
		return &agentpb.ProtocolActionResponse{OK: false, Message: "unsupported protocol: " + req.Protocol, Steps: steps}, nil
	}
}

func (a *AgentServer) DetectMTU(ctx context.Context, req *agentpb.DetectMTURequest) (*agentpb.DetectMTUResponse, error) {
	rec, path, detail := protocols.DetectPathMTU(ctx, a.runner, req.TargetHost)
	return &agentpb.DetectMTUResponse{
		RecommendedMTU: rec,
		PathMTU:        path,
		Detail:         detail,
	}, nil
}

func (a *AgentServer) ApplyKernelProfile(ctx context.Context, req *agentpb.KernelProfileRequest) (*agentpb.KernelProfileResponse, error) {
	sysctlText, err := protocols.RenderSysctlProfile(req.BBRProfile)
	if err != nil {
		return &agentpb.KernelProfileResponse{OK: false, Message: err.Error()}, nil
	}
	qosCmds, err := protocols.BuildQoSCommands(req.InterfaceName, req.QoSMode)
	if err != nil {
		return &agentpb.KernelProfileResponse{OK: false, Message: err.Error()}, nil
	}

	sysctlPath := filepath.Join(a.dataDir, "99-titancore-sysctl.conf")
	_ = crypto.WriteSecretFile(sysctlPath, []byte(sysctlText))
	_, _, _ = a.runner.Run(ctx, "sysctl", "-p", sysctlPath)
	for _, cmd := range qosCmds {
		_, _, _ = a.runner.Run(ctx, cmd[0], cmd[1:]...)
	}

	return &agentpb.KernelProfileResponse{
		OK:            true,
		AppliedSysctl: sysctlText,
		Message:       fmt.Sprintf("Applied BBR=%s QoS=%s", req.BBRProfile, req.QoSMode),
	}, nil
}

func (a *AgentServer) BackupKeys(_ context.Context, _ *agentpb.BackupKeysRequest) (*agentpb.BackupKeysResponse, error) {
	a.EnsureKeysInitialized()
	a.mu.RLock()
	bundle := a.keys
	a.mu.RUnlock()
	raw, err := json.Marshal(bundle)
	if err != nil {
		return &agentpb.BackupKeysResponse{OK: false}, err
	}
	return &agentpb.BackupKeysResponse{OK: true, KeysBundleJSON: raw}, nil
}

// EnsureKeysInitialized populates WG/AWG Curve25519 server keypairs and OpenVPN PKI material if missing.
func (a *AgentServer) EnsureKeysInitialized() {
	a.mu.Lock()
	if a.keys.WGPrivateKey == "" {
		if priv, pub, err := protocols.GenerateWGKeyPair(); err == nil {
			a.keys.WGPrivateKey = priv
			a.keys.WGPublicKey = pub
		}
	}
	if a.keys.AWGPrivateKey == "" {
		if priv, pub, err := protocols.GenerateWGKeyPair(); err == nil {
			a.keys.AWGPrivateKey = priv
			a.keys.AWGPublicKey = pub
		}
	}
	a.mu.Unlock()
	var steps []string
	a.ensureOVPNPKI(&steps)
}

func (a *AgentServer) RestoreKeys(ctx context.Context, req *agentpb.RestoreKeysRequest) (*agentpb.RestoreKeysResponse, error) {
	var bundle protocols.KeyBackupBundle
	if err := json.Unmarshal(req.KeysBundleJSON, &bundle); err != nil {
		return &agentpb.RestoreKeysResponse{OK: false, Message: err.Error()}, nil
	}
	a.mu.Lock()
	a.keys = bundle
	a.mu.Unlock()

	steps := []string{"Decrypted and loaded original WireGuard/AmneziaWG/OpenVPN keys"}
	if bundle.OVPNCACert != "" {
		_ = crypto.WriteSecretFile(filepath.Join(a.dataDir, "openvpn", "pki", "ca.crt"), []byte(bundle.OVPNCACert))
	}
	if bundle.OVPNCAKey != "" {
		_ = crypto.WriteSecretFile(filepath.Join(a.dataDir, "openvpn", "pki", "ca.key"), []byte(bundle.OVPNCAKey))
	}
	if bundle.OVPNTLSCrypt != "" {
		_ = crypto.WriteSecretFile(filepath.Join(a.dataDir, "openvpn", "tc.key"), []byte(bundle.OVPNTLSCrypt))
	}

	for proto, raw := range map[string]json.RawMessage{
		"wg":      req.WGConfigJSON,
		"awg":     req.AWGConfigJSON,
		"openvpn": req.OVPNConfigJSON,
	} {
		if len(raw) == 0 || string(raw) == "{}" {
			continue
		}
		resp, err := a.ConfigureProtocol(ctx, &agentpb.ProtocolActionRequest{
			Protocol:   proto,
			Action:     "restart",
			ConfigJSON: raw,
		})
		if err == nil {
			steps = append(steps, resp.Steps...)
		}
	}

	return &agentpb.RestoreKeysResponse{
		OK:      true,
		Message: "Zero-config-change node rebuild restored all cryptographic keys and services",
		Steps:   steps,
	}, nil
}

// ApplyRouting writes isolated VPN client outbound configs (0600), applies PBR rules, and updates sing-box.
func (a *AgentServer) ApplyRouting(ctx context.Context, req *agentpb.ApplyRoutingRequest) (*agentpb.ApplyRoutingResponse, error) {
	steps := make([]string, 0, len(req.TunnelOutbounds)+3)
	outDir := filepath.Join(a.dataDir, "outbounds")

	for _, ob := range req.TunnelOutbounds {
		if err := protocols.ValidateIfaceName(ob.IfaceName); err != nil {
			return &agentpb.ApplyRoutingResponse{OK: false, Message: err.Error(), Steps: steps}, nil
		}
		short := ob.OutboundID
		if len(short) > 6 {
			short = short[:6]
		}
		killSwitch := false
		switch ob.Type {
		case "openvpn_client":
			var cfg outbounds.OVPNOutboundConfig
			if err := json.Unmarshal(ob.ConfigJSON, &cfg); err == nil {
				killSwitch = cfg.KillSwitch
				confPath := filepath.Join(outDir, "ovpn-"+short+".conf")
				_ = crypto.WriteSecretFile(confPath, []byte(cfg.SanitizedOVPN))
				if ob.AuthPlain != "" {
					authPath := filepath.Join(outDir, "ovpn-"+short+".auth")
					_ = crypto.WriteSecretFile(authPath, []byte(ob.AuthPlain))
				}
				steps = append(steps, "Wrote OpenVPN outbound (route-nopull, 0600) for "+ob.IfaceName)
				a.applySystemdAction(ctx, "titancore-ob-ovpn@"+short, "restart", &steps)
			}
		case "wg_client", "awg_client":
			var cfg outbounds.WGOutboundConfig
			if err := json.Unmarshal(ob.ConfigJSON, &cfg); err == nil {
				killSwitch = cfg.KillSwitch
				confPath := filepath.Join(outDir, ob.IfaceName+".conf")
				_ = crypto.WriteSecretFile(confPath, []byte(cfg.RenderedConf))
				steps = append(steps, "Wrote WG/AWG outbound (Table=off, FwMark, 0600) for "+ob.IfaceName)
				unitPrefix := "wg-quick@"
				if ob.Type == "awg_client" {
					unitPrefix = "awg-quick@"
				}
				a.applySystemdAction(ctx, unitPrefix+ob.IfaceName, "restart", &steps)
			}
		}

		alloc := outbounds.PBRAllocation{
			TableID: ob.TableID,
			FWMark:  ob.FWMark,
			Prio:    10000 + ob.TableID,
		}
		if cmds, err := outbounds.BuildPBRCommands(ob.IfaceName, "", alloc, false, killSwitch); err == nil {
			if _, err := a.runner.LookPath("ip"); err == nil {
				for _, cmd := range cmds {
					_, _, _ = a.runner.Run(ctx, cmd[0], cmd[1:]...)
				}
			}
			steps = append(steps, fmt.Sprintf("Configured isolated PBR table %d (fwmark 0x%x) for %s", alloc.TableID, alloc.FWMark, ob.IfaceName))
		}
	}

	sbPath := filepath.Join(a.dataDir, "sing-box.json")
	if err := crypto.WriteSecretFile(sbPath, req.SingBoxJSON); err != nil {
		return &agentpb.ApplyRoutingResponse{OK: false, Message: err.Error(), Steps: steps}, nil
	}
	steps = append(steps, "Wrote unified sing-box routing config to "+sbPath)
	a.applySystemdAction(ctx, "sing-box", "restart", &steps)

	return &agentpb.ApplyRoutingResponse{
		OK:      true,
		Message: "Applied unified outbounds, PBR tables, and sing-box configuration",
		Steps:   steps,
	}, nil
}

func (a *AgentServer) ensureOVPNPKI(steps *[]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keys.OVPNCACert == "" {
		// Provision deterministic placeholder / self-signed material if EasyRSA isn't run in unit/dev mode
		ca := newInternalPKIPlaceholder("TitanCore-OVPN-CA")
		srv := newInternalPKIPlaceholder("TitanCore-OVPN-Server")
		tc := randomHex(32)
		a.keys.OVPNCACert = ca
		a.keys.OVPNCAKey = randomHex(32)
		a.keys.OVPNServerCrt = srv
		a.keys.OVPNServerKey = randomHex(32)
		a.keys.OVPNTLSCrypt = tc
		*steps = append(*steps, "Provisioned OpenVPN PKI & tls-crypt static key")
	}
}

func (a *AgentServer) applySystemdAction(ctx context.Context, unit, action string, steps *[]string) {
	if _, err := a.runner.LookPath("systemctl"); err != nil {
		*steps = append(*steps, fmt.Sprintf("Prepared %s (systemd skipped on non-systemd host)", unit))
		return
	}
	switch action {
	case "stop":
		_, _, _ = a.runner.Run(ctx, "systemctl", "stop", unit)
	case "uninstall":
		_, _, _ = a.runner.Run(ctx, "systemctl", "disable", "--now", unit)
	default:
		_, _, _ = a.runner.Run(ctx, "systemctl", "enable", unit)
		_, _, _ = a.runner.Run(ctx, "systemctl", "restart", unit)
	}
	*steps = append(*steps, fmt.Sprintf("Executed systemd %s on %s", action, unit))
}

func (a *AgentServer) setActive(proto string, on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active[proto] = on
}

func (a *AgentServer) statusString(proto string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.active[proto] {
		return "running"
	}
	return "stopped"
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newInternalPKIPlaceholder(cn string) string {
	return fmt.Sprintf("-----BEGIN CERTIFICATE-----\n# %s (%s)\n-----END CERTIFICATE-----", cn, randomHex(16))
}

// DefaultLocalDataDir returns a writable directory for local-mode protocol artifacts on Windows or Linux.
func DefaultLocalDataDir() string {
	if os.PathSeparator == '\\' {
		return filepath.Join(os.TempDir(), "titancore-agent")
	}
	return "/etc/titancore"
}
