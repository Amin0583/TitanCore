package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/proto/agentpb"
)

var (
	ErrMigrationRequired = errors.New("node has active users; specify migrate_to_node_id for safe deletion")
	ErrSameMigrationNode = errors.New("migrate_to_node_id must differ from the deleted node")
)

// Service manages multi-node lifecycle, mTLS certs, encrypted key backups, rebuilds, and safe deletion.
type Service struct {
	store     db.Store
	hub       *Hub
	ca        *InternalCA
	masterKey []byte
}

// NewService constructs the multi-node orchestration service.
func NewService(store db.Store, hub *Hub, ca *InternalCA, masterKey []byte) *Service {
	return &Service{
		store:     store,
		hub:       hub,
		ca:        ca,
		masterKey: masterKey,
	}
}

// CreateNodeInput captures node creation fields (local 127.0.0.1 or remote SSH VPS).
type CreateNodeInput struct {
	Name           string `json:"name"`
	Host           string `json:"host"`
	AgentPort      int    `json:"agent_port"`
	IsLocal        bool   `json:"is_local"`
	SSHUser        string `json:"ssh_user"`
	SSHPort        int    `json:"ssh_port"`
	SSHPassword    string `json:"ssh_password"`
	SSHPrivateKey  string `json:"ssh_private_key"`
	MaxUsers       int    `json:"max_users"`
	AutoSpillover  *bool  `json:"auto_spillover"`
	TelegramAlerts *bool  `json:"telegram_alerts"`
}

// CreateNode validates input, encrypts SSH secrets with AES-256-GCM, issues mTLS client cert, and saves the node.
func (s *Service) CreateNode(ctx context.Context, in CreateNodeInput) (*db.Node, error) {
	name := strings.TrimSpace(in.Name)
	host := strings.TrimSpace(in.Host)
	if name == "" {
		return nil, errors.New("node name is required")
	}
	if in.IsLocal || host == "127.0.0.1" || strings.EqualFold(host, "localhost") {
		in.IsLocal = true
		if host == "" {
			host = "127.0.0.1"
		}
	}
	if host == "" {
		return nil, errors.New("node host is required")
	}
	if in.AgentPort <= 0 {
		in.AgentPort = 9443
	}
	if in.SSHPort <= 0 {
		in.SSHPort = 22
	}
	if in.SSHUser == "" {
		in.SSHUser = "root"
	}

	var pwEnc, keyEnc string
	var err error
	if in.SSHPassword != "" {
		if pwEnc, err = crypto.EncryptString(s.masterKey, in.SSHPassword); err != nil {
			return nil, err
		}
	}
	if in.SSHPrivateKey != "" {
		if keyEnc, err = crypto.EncryptString(s.masterKey, in.SSHPrivateKey); err != nil {
			return nil, err
		}
	}

	id := uuid.New()
	certPEM, _, err := s.ca.IssueCert("node-"+id.String(), []string{host, "127.0.0.1", "localhost"})
	if err != nil {
		return nil, err
	}

	wgJSON, _ := json.Marshal(protocols.DefaultWGConfig())
	awgJSON, _ := json.Marshal(protocols.DefaultAWGConfig())
	ovpnJSON, _ := json.Marshal(protocols.DefaultOVPNConfig())

	autoSpill := true
	if in.AutoSpillover != nil {
		autoSpill = *in.AutoSpillover
	}
	tgAlert := true
	if in.TelegramAlerts != nil {
		tgAlert = *in.TelegramAlerts
	}

	node := &db.Node{
		ID:               id,
		Name:             name,
		Host:             host,
		AgentPort:        in.AgentPort,
		IsLocal:          in.IsLocal,
		SSHUser:          in.SSHUser,
		SSHPort:          in.SSHPort,
		SSHPasswordEnc:   pwEnc,
		SSHPrivateKeyEnc: keyEnc,
		MaxUsers:         in.MaxUsers,
		AutoSpillover:    autoSpill,
		TelegramAlerts:   tgAlert,
		Status:           "pending",
		WGConfig:         wgJSON,
		AWGConfig:        awgJSON,
		OVPNConfig:       ovpnJSON,
		BBRProfile:       "balanced",
		QoSMode:          "cake",
		ClientCertPEM:    string(certPEM),
	}
	if err := s.store.CreateNode(ctx, node); err != nil {
		return nil, err
	}
	return node, nil
}

// BootstrapNode provisions the node agent (local in-process or remote SSH) and returns step-by-step progress.
func (s *Service) BootstrapNode(ctx context.Context, nodeID uuid.UUID) (*db.Node, []ProgressStep, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	certPEM, keyPEM, err := s.ca.IssueCert("node-"+node.ID.String(), []string{node.Host, "127.0.0.1", "localhost"})
	if err != nil {
		return nil, nil, err
	}
	node.ClientCertPEM = string(certPEM)

	steps, err := BootstrapRemoteNode(ctx, node, s.masterKey, s.ca.CertPEM, certPEM, keyPEM)
	if err != nil {
		_ = s.store.UpdateNode(ctx, node)
		return node, steps, err
	}

	now := time.Now().UTC()
	node.Status = "online"
	node.AgentVersion = "0.2.0"
	node.LastSeenAt = &now
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return nil, steps, err
	}
	return node, steps, nil
}

// RunDoctor executes 1-click Node Doctor diagnostics on the target node's TitanAgent.
func (s *Service) RunDoctor(ctx context.Context, nodeID uuid.UUID) (*agentpb.DoctorResponse, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	client, err := s.hub.ClientForNode(node)
	if err != nil {
		return nil, err
	}
	return client.RunDoctor(ctx, &agentpb.DoctorRequest{NodeID: node.ID.String()})
}

// ConfigureProtocol validates & applies WG/AWG/OpenVPN changes on the agent and backs up encrypted keys to Master.
func (s *Service) ConfigureProtocol(ctx context.Context, nodeID uuid.UUID, proto, action string, rawCfg json.RawMessage) (*db.Node, *agentpb.ProtocolActionResponse, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	client, err := s.hub.ClientForNode(node)
	if err != nil {
		return nil, nil, err
	}

	resp, err := client.ConfigureProtocol(ctx, &agentpb.ProtocolActionRequest{
		Protocol:   proto,
		Action:     action,
		ConfigJSON: rawCfg,
	})
	if err != nil {
		return nil, nil, err
	}
	if !resp.OK {
		return node, resp, errors.New(resp.Message)
	}

	switch proto {
	case "wg":
		node.WGConfig = rawCfg
	case "awg":
		node.AWGConfig = rawCfg
	case "openvpn":
		node.OVPNConfig = rawCfg
	}

	// Backup encrypted cryptographic keys onto Master after protocol configuration
	if bk, err := client.BackupKeys(ctx, &agentpb.BackupKeysRequest{NodeID: node.ID.String()}); err == nil && bk.OK {
		if enc, err := crypto.EncryptString(s.masterKey, string(bk.KeysBundleJSON)); err == nil {
			node.EncryptedKeysBackup = enc
		}
	}

	now := time.Now().UTC()
	node.Status = "online"
	node.LastSeenAt = &now
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return nil, resp, err
	}
	return node, resp, nil
}

// DetectMTU runs path MTU discovery on the node for WireGuard optimization.
func (s *Service) DetectMTU(ctx context.Context, nodeID uuid.UUID, targetHost string) (*agentpb.DetectMTUResponse, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	client, err := s.hub.ClientForNode(node)
	if err != nil {
		return nil, err
	}
	return client.DetectMTU(ctx, &agentpb.DetectMTURequest{TargetHost: targetHost})
}

// ApplyKernelProfile configures BBR (turbo/balanced/default) + QoS (cake/htb/off) on the node.
func (s *Service) ApplyKernelProfile(ctx context.Context, nodeID uuid.UUID, bbrProfile, qosMode, iface string) (*db.Node, *agentpb.KernelProfileResponse, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	client, err := s.hub.ClientForNode(node)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.ApplyKernelProfile(ctx, &agentpb.KernelProfileRequest{
		BBRProfile:    bbrProfile,
		QoSMode:       qosMode,
		InterfaceName: iface,
	})
	if err != nil {
		return nil, nil, err
	}
	if !resp.OK {
		return node, resp, errors.New(resp.Message)
	}
	node.BBRProfile = bbrProfile
	node.QoSMode = qosMode
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return nil, resp, err
	}
	return node, resp, nil
}

// RebuildNode performs Zero-Config-Change Node Rebuild (SPEC.md §5.1):
// optionally updates host IP / SSH creds, restores encrypted WG/AWG/OpenVPN keys, and restarts services.
func (s *Service) RebuildNode(ctx context.Context, nodeID uuid.UUID, newHost, newSSHPassword string) (*db.Node, []ProgressStep, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	if node.EncryptedKeysBackup == "" {
		return nil, nil, errors.New("no encrypted key backup stored for this node yet; configure a protocol first")
	}
	plainKeys, err := crypto.DecryptString(s.masterKey, node.EncryptedKeysBackup)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt node key backup: %w", err)
	}

	steps := []ProgressStep{{Step: "decrypt_backup", Status: "done", Message: "Decrypted Master WG/AWG/OpenVPN key backup"}}
	if newHost = strings.TrimSpace(newHost); newHost != "" {
		if net.ParseIP(newHost) == nil && strings.ContainsAny(newHost, " /\\") {
			return nil, steps, errors.New("invalid new_host value")
		}
		node.Host = newHost
		s.hub.CloseNodeConn(node.ID)
	}
	if newSSHPassword != "" {
		pwEnc, err := crypto.EncryptString(s.masterKey, newSSHPassword)
		if err != nil {
			return nil, steps, err
		}
		node.SSHPasswordEnc = pwEnc
	}

	node.Status = "rebuilding"
	_ = s.store.UpdateNode(ctx, node)

	if !node.IsLocal {
		certPEM, keyPEM, err := s.ca.IssueCert("node-"+node.ID.String(), []string{node.Host, "127.0.0.1", "localhost"})
		if err != nil {
			return nil, steps, err
		}
		node.ClientCertPEM = string(certPEM)
		bootSteps, err := BootstrapRemoteNode(ctx, node, s.masterKey, s.ca.CertPEM, certPEM, keyPEM)
		steps = append(steps, bootSteps...)
		if err != nil {
			return node, steps, err
		}
	}

	client, err := s.hub.ClientForNode(node)
	if err != nil {
		return node, steps, err
	}
	restoreResp, err := client.RestoreKeys(ctx, &agentpb.RestoreKeysRequest{
		NodeID:         node.ID.String(),
		KeysBundleJSON: json.RawMessage(plainKeys),
		WGConfigJSON:   node.WGConfig,
		AWGConfigJSON:  node.AWGConfig,
		OVPNConfigJSON: node.OVPNConfig,
	})
	if err != nil {
		return node, steps, err
	}
	for _, st := range restoreResp.Steps {
		steps = append(steps, ProgressStep{Step: "restore", Status: "done", Message: st})
	}

	now := time.Now().UTC()
	node.Status = "online"
	node.LastSeenAt = &now
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return node, steps, err
	}
	return node, steps, nil
}

// SafeDeleteNode enforces mandatory user migration before tearing down a node (SPEC.md §5.1).
func (s *Service) SafeDeleteNode(ctx context.Context, nodeID uuid.UUID, migrateToNodeID *uuid.UUID) (int, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return 0, err
	}
	migrated := 0
	if node.AssignedUsers > 0 {
		if migrateToNodeID == nil || *migrateToNodeID == uuid.Nil {
			return 0, ErrMigrationRequired
		}
		if *migrateToNodeID == nodeID {
			return 0, ErrSameMigrationNode
		}
		migrated, err = s.store.MigrateNodeUsers(ctx, nodeID, *migrateToNodeID)
		if err != nil {
			return 0, err
		}
	}
	s.hub.CloseNodeConn(nodeID)
	if err := s.store.DeleteNode(ctx, nodeID); err != nil {
		return migrated, err
	}
	return migrated, nil
}

// EnsureDefaultLocalNode guarantees at least one online local Master node with initialized protocol keys
// and default direct-egress routing exists on first startup so user/outbound creation works immediately.
func (s *Service) EnsureDefaultLocalNode(ctx context.Context, hostHint string) (*db.Node, error) {
	existing, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return &existing[0], nil
	}

	host := strings.TrimSpace(hostHint)
	if host == "" || strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}

	id := uuid.New()
	certPEM, _, err := s.ca.IssueCert("node-"+id.String(), []string{host, "127.0.0.1", "localhost"})
	if err != nil {
		return nil, err
	}

	wgCfg := protocols.DefaultWGConfig()
	awgCfg := protocols.DefaultAWGConfig()
	ovpnCfg := protocols.DefaultOVPNConfig()
	wgJSON, _ := json.Marshal(wgCfg)
	awgJSON, _ := json.Marshal(awgCfg)
	ovpnJSON, _ := json.Marshal(ovpnCfg)

	now := time.Now().UTC()
	node := &db.Node{
		ID:             id,
		Name:           "Master-Node",
		Host:           host,
		AgentPort:      9443,
		IsLocal:        true,
		SSHUser:        "root",
		SSHPort:        22,
		AutoSpillover:  true,
		TelegramAlerts: true,
		Status:         "online",
		AgentVersion:   "0.2.0",
		LastSeenAt:     &now,
		WGConfig:       wgJSON,
		AWGConfig:      awgJSON,
		OVPNConfig:     ovpnJSON,
		BBRProfile:     "balanced",
		QoSMode:        "cake",
		ClientCertPEM:  string(certPEM),
	}

	if s.hub != nil {
		if client, err := s.hub.ClientForNode(node); err == nil {
			if bk, err := client.BackupKeys(ctx, &agentpb.BackupKeysRequest{NodeID: node.ID.String()}); err == nil && bk.OK {
				if enc, err := crypto.EncryptString(s.masterKey, string(bk.KeysBundleJSON)); err == nil {
					node.EncryptedKeysBackup = enc
				}
			}
		}
	}

	if err := s.store.CreateNode(ctx, node); err != nil {
		return nil, err
	}
	_ = s.store.UpsertNodeRoute(ctx, &db.NodeRoute{
		NodeID:         node.ID,
		ExitType:       "direct",
		IranDirect:     true,
		UDPViaOutbound: true,
	})
	return node, nil
}
