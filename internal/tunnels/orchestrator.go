package tunnels

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/proto/agentpb"
)

var (
	ErrOrphanTunnelWarning = errors.New("tunnel is referenced by active node routes; confirm force=true to deactivate or delete")
)

// TunnelProbeResult captures latency, packet loss, and speed metrics for a tunnel.
type TunnelProbeResult struct {
	HealthStatus string
	LatencyMS    int
	PacketLoss   float64
	SpeedMbps    float64
}

// TunnelProber abstracts tunnel health probes for mockable unit testing on Windows.
type TunnelProber interface {
	Probe(ctx context.Context, tun db.Tunnel, entry, exit db.Node) TunnelProbeResult
}

type tcpTunnelProber struct{}

func (tcpTunnelProber) Probe(ctx context.Context, tun db.Tunnel, entry, exit db.Node) TunnelProbeResult {
	host := exit.Host
	if tun.Mode == "reverse" {
		host = entry.Host
	}
	if tun.ConnectHost != "" {
		host = tun.ConnectHost
	}
	port := tun.Port
	if port <= 0 {
		port = exit.AgentPort
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 2 * time.Second}
	var okCount, totalLat int
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = c.Close()
			okCount++
			totalLat += int(time.Since(t0).Milliseconds())
		}
	}
	if okCount == 0 {
		return TunnelProbeResult{HealthStatus: "down", PacketLoss: 100}
	}
	loss := float64(3-okCount) * 100.0 / 3.0
	lat := totalLat / okCount
	if lat < 1 {
		lat = 1
	}
	status := "healthy"
	if loss > 10 || lat > 350 {
		status = "degraded"
	}
	return TunnelProbeResult{HealthStatus: status, LatencyMS: lat, PacketLoss: loss}
}

// TunnelInput holds parameters for creating or updating an automated Inter-Node Tunnel.
type TunnelInput struct {
	Name           string          `json:"name"`
	Method         string          `json:"method"`
	EntryNodeID    uuid.UUID       `json:"entry_node_id"`
	ExitNodeID     uuid.UUID       `json:"exit_node_id"`
	Mode           string          `json:"mode"` // normal, reverse
	UseIPv6        bool            `json:"use_ipv6"`
	Port           int             `json:"port"`
	ConnectHost    string          `json:"connect_host"`
	MTU            int             `json:"mtu"` // 0 = auto-MTU
	IranDirect     *bool           `json:"iran_direct"`
	RotateInterval string          `json:"rotate_interval"` // none, 6h, daily, weekly
	BackupTunnelID *uuid.UUID      `json:"backup_tunnel_id,omitempty"`
	MethodConfig   json.RawMessage `json:"method_config"`
}

// Service orchestrates two-sided tunnels, Auto-MTU, failover, signature/port rotation, and orphan guards.
type Service struct {
	store  db.Store
	hub    *nodes.Hub
	prober TunnelProber
}

func NewService(store db.Store, hub *nodes.Hub) *Service {
	return &Service{store: store, hub: hub, prober: tcpTunnelProber{}}
}

func (s *Service) SetProber(p TunnelProber) { s.prober = p }

// CreateAndProvision creates a tunnel, discovers Auto-MTU if unset, and configures both Entry & Exit agents.
func (s *Service) CreateAndProvision(ctx context.Context, in TunnelInput) (*db.Tunnel, []nodes.ProgressStep, error) {
	if in.Name == "" {
		return nil, nil, errors.New("tunnel name is required")
	}
	entry, err := s.store.GetNodeByID(ctx, in.EntryNodeID)
	if err != nil {
		return nil, nil, fmt.Errorf("entry node not found: %w", err)
	}
	exit, err := s.store.GetNodeByID(ctx, in.ExitNodeID)
	if err != nil {
		return nil, nil, fmt.Errorf("exit node not found: %w", err)
	}

	port := in.Port
	if port <= 0 {
		port = PickRandomTunnelPort(0)
	}
	iranDir := true
	if in.IranDirect != nil {
		iranDir = *in.IranDirect
	}

	steps := []nodes.ProgressStep{{Step: "init", Status: "done", Message: fmt.Sprintf("Validated %s tunnel %s <-> %s", in.Method, entry.Name, exit.Name)}}

	mtu := in.MTU
	if mtu <= 0 {
		pathMTU := 1500
		if s.hub != nil {
			if cli, err := s.hub.ClientForNode(entry); err == nil {
				if det, err := cli.DetectMTU(ctx, &agentpb.DetectMTURequest{TargetHost: exit.Host}); err == nil && det.PathMTU >= 1280 {
					pathMTU = det.PathMTU
				}
			}
		}
		mtu = RecommendedMTUForMethod(in.Method, pathMTU)
		steps = append(steps, nodes.ProgressStep{Step: "auto_mtu", Status: "done", Message: fmt.Sprintf("Auto-MTU calculated: %d (path %d)", mtu, pathMTU)})
	}

	tun := &db.Tunnel{
		ID:             uuid.New(),
		Name:           in.Name,
		Method:         in.Method,
		EntryNodeID:    entry.ID,
		ExitNodeID:     exit.ID,
		Mode:           in.Mode,
		UseIPv6:        in.UseIPv6,
		Port:           port,
		ConnectHost:    in.ConnectHost,
		MTU:            mtu,
		IranDirect:     iranDir,
		RotateInterval: in.RotateInterval,
		BackupTunnelID: in.BackupTunnelID,
		MethodConfig:   in.MethodConfig,
		IsActive:       true,
		HealthStatus:   "healthy",
		Stability24h:   100,
	}

	plan, err := BuildTwoSidedPlan(*tun, *entry, *exit)
	if err != nil {
		return nil, steps, err
	}

	if err := s.pushBothSides(ctx, *tun, *entry, *exit, plan, "apply", &steps); err != nil {
		return nil, steps, err
	}

	if err := s.store.CreateTunnel(ctx, tun); err != nil {
		return nil, steps, err
	}
	return tun, steps, nil
}

// RotateSignatureAndPort rotates tunnel port and obfuscation parameters across both Entry and Exit nodes.
func (s *Service) RotateSignatureAndPort(ctx context.Context, tunnelID uuid.UUID) (*db.Tunnel, []nodes.ProgressStep, error) {
	tun, err := s.store.GetTunnelByID(ctx, tunnelID)
	if err != nil {
		return nil, nil, err
	}
	entry, err := s.store.GetNodeByID(ctx, tun.EntryNodeID)
	if err != nil {
		return nil, nil, err
	}
	exit, err := s.store.GetNodeByID(ctx, tun.ExitNodeID)
	if err != nil {
		return nil, nil, err
	}

	oldPort := tun.Port
	tun.Port = PickRandomTunnelPort(oldPort)
	plan, err := BuildTwoSidedPlan(*tun, *entry, *exit)
	if err != nil {
		return nil, nil, err
	}
	steps := []nodes.ProgressStep{{Step: "rotate", Status: "done", Message: fmt.Sprintf("Rotated port %d -> %d & regenerated obfuscation signature", oldPort, tun.Port)}}
	if err := s.pushBothSides(ctx, *tun, *entry, *exit, plan, "apply", &steps); err != nil {
		return nil, steps, err
	}
	now := time.Now().UTC()
	tun.LastRotatedAt = &now
	if err := s.store.UpdateTunnel(ctx, tun); err != nil {
		return nil, steps, err
	}
	return tun, steps, nil
}

// RunHealthAndFailover probes active tunnels, updates Speed/Loss/24h-Stability,
// and triggers automatic failover to BackupTunnelID on node_routes when primary goes down.
func (s *Service) RunHealthAndFailover(ctx context.Context) (failoverCount int, err error) {
	list, err := s.store.ListTunnels(ctx)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	for i := range list {
		tun := &list[i]
		if !tun.IsActive {
			continue
		}
		entry, err1 := s.store.GetNodeByID(ctx, tun.EntryNodeID)
		exit, err2 := s.store.GetNodeByID(ctx, tun.ExitNodeID)
		if err1 != nil || err2 != nil {
			continue
		}
		res := s.prober.Probe(ctx, *tun, *entry, *exit)
		tun.HealthStatus = res.HealthStatus
		tun.LatencyMS = res.LatencyMS
		tun.PacketLoss = res.PacketLoss
		if res.SpeedMbps > 0 {
			tun.SpeedMbps = res.SpeedMbps
		}
		// Exponential moving average for 24h stability score
		sampleScore := 100.0
		if res.HealthStatus == "down" {
			sampleScore = 0
		} else if res.HealthStatus == "degraded" {
			sampleScore = 60
		}
		tun.Stability24h = 0.9*tun.Stability24h + 0.1*sampleScore
		tun.LastCheckedAt = &now
		_ = s.store.UpdateTunnel(ctx, tun)

		if res.HealthStatus == "down" {
			// Check node_routes referencing this tunnel for failover
			refs, _ := s.store.ListNodeRoutesReferencingTunnel(ctx, tun.ID)
			for _, nr := range refs {
				backupID := nr.BackupTunnelID
				if backupID == nil {
					backupID = tun.BackupTunnelID
				}
				if backupID != nil && *backupID != uuid.Nil && *backupID != tun.ID {
					nr.TunnelID = backupID
					if nr.ExitType == "tunnel" {
						nr.DefaultTargetID = backupID
					}
					_ = s.store.UpsertNodeRoute(ctx, &nr)
					failoverCount++
				}
			}
		}
	}
	return failoverCount, nil
}

// DeactivateOrDelete checks for active node_route references (orphan-tunnel warning) unless force=true.
func (s *Service) DeactivateOrDelete(ctx context.Context, tunnelID uuid.UUID, deleteRecord, force bool) ([]uuid.UUID, error) {
	tun, err := s.store.GetTunnelByID(ctx, tunnelID)
	if err != nil {
		return nil, err
	}
	refs, _ := s.store.ListNodeRoutesReferencingTunnel(ctx, tunnelID)
	if len(refs) > 0 && !force {
		ids := make([]uuid.UUID, 0, len(refs))
		for _, r := range refs {
			ids = append(ids, r.NodeID)
		}
		return ids, ErrOrphanTunnelWarning
	}

	entry, err1 := s.store.GetNodeByID(ctx, tun.EntryNodeID)
	exit, err2 := s.store.GetNodeByID(ctx, tun.ExitNodeID)
	if err1 == nil && err2 == nil {
		if plan, perr := BuildTwoSidedPlan(*tun, *entry, *exit); perr == nil {
			var steps []nodes.ProgressStep
			_ = s.pushBothSides(ctx, *tun, *entry, *exit, plan, "remove", &steps)
		}
	}

	if deleteRecord {
		return nil, s.store.DeleteTunnel(ctx, tunnelID)
	}
	tun.IsActive = false
	return nil, s.store.UpdateTunnel(ctx, tun)
}

func (s *Service) pushBothSides(ctx context.Context, tun db.Tunnel, entry, exit db.Node, plan TwoSidedPlan, action string, steps *[]nodes.ProgressStep) error {
	if s.hub == nil {
		return nil
	}
	for _, side := range []struct {
		role string
		node db.Node
		cfg  json.RawMessage
		cmds [][]string
	}{
		{"exit", exit, plan.ExitConfig, plan.ExitCommands},
		{"entry", entry, plan.EntryConfig, plan.EntryCommands},
	} {
		cli, err := s.hub.ClientForNode(&side.node)
		if err != nil {
			return err
		}
		resp, err := cli.ApplyTunnelSide(ctx, &agentpb.TunnelSideRequest{
			TunnelID:   tun.ID.String(),
			Role:       side.role,
			Method:     tun.Method,
			Mode:       tun.Mode,
			IfaceName:  plan.IfaceName,
			Action:     action,
			ConfigJSON: side.cfg,
			Commands:   side.cmds,
		})
		if err != nil {
			return err
		}
		if !resp.OK {
			return errors.New(resp.Message)
		}
		for _, st := range resp.Steps {
			*steps = append(*steps, nodes.ProgressStep{Step: side.role, Status: "done", Message: fmt.Sprintf("[%s] %s", side.node.Name, st)})
		}
	}
	return nil
}
