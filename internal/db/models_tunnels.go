package db

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Tunnel represents an automated two-sided Inter-Node Tunnel (Entry <-> Exit).
type Tunnel struct {
	ID             uuid.UUID       `json:"id"`
	Name           string          `json:"name"`
	Method         string          `json:"method"` // amneziawg, awg_wss, spoof, icmp, gost, waterwall, gre, ip6gre, ipip
	EntryNodeID    uuid.UUID       `json:"entry_node_id"`
	ExitNodeID     uuid.UUID       `json:"exit_node_id"`
	Mode           string          `json:"mode"` // normal, reverse
	UseIPv6        bool            `json:"use_ipv6"`
	Port           int             `json:"port"`
	ConnectHost    string          `json:"connect_host"`
	MTU            int             `json:"mtu"`
	IranDirect     bool            `json:"iran_direct"`
	RotateInterval string          `json:"rotate_interval"` // none, 6h, daily, weekly
	LastRotatedAt  *time.Time      `json:"last_rotated_at,omitempty"`
	BackupTunnelID *uuid.UUID      `json:"backup_tunnel_id,omitempty"`
	MethodConfig   json.RawMessage `json:"method_config"`
	IsActive       bool            `json:"is_active"`
	HealthStatus   string          `json:"health_status"`
	LatencyMS      int             `json:"latency_ms"`
	PacketLoss     float64         `json:"packet_loss"`
	SpeedMbps      float64         `json:"speed_mbps"`
	Stability24h   float64         `json:"stability_24h"`
	LastCheckedAt  *time.Time      `json:"last_checked_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}
