package db

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Outbound represents any unified exit target on a node (.ovpn, WG, AWG, Proxy, Direct, Blackhole).
type Outbound struct {
	ID               uuid.UUID       `json:"id"`
	NodeID           uuid.UUID       `json:"node_id"`
	Name             string          `json:"name"`
	Type             string          `json:"type"`
	ConfigJSON       json.RawMessage `json:"config_json"`
	CredentialsEnc   string          `json:"-"`
	HasCredentials   bool            `json:"has_credentials"`
	ChainOutboundID  *uuid.UUID      `json:"chain_outbound_id,omitempty"`
	CountryCode      string          `json:"country_code"`
	ExitIP           string          `json:"exit_ip"`
	IfaceName        string          `json:"iface_name"`
	TableID          int             `json:"table_id"`
	FWMark           int             `json:"fwmark"`
	IsVisibleToUsers bool            `json:"is_visible_to_users"`
	IsDefault        bool            `json:"is_default"`
	SortOrder        int             `json:"sort_order"`
	HealthStatus     string          `json:"health_status"`
	LatencyMS        int             `json:"latency_ms"`
	JitterMS         int             `json:"jitter_ms"`
	SpeedMbps        float64         `json:"speed_mbps"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// OutboundPool represents a load-balancing group of outbounds with fallback and optional Kill-Switch.
type OutboundPool struct {
	ID                 uuid.UUID   `json:"id"`
	NodeID             uuid.UUID   `json:"node_id"`
	Name               string      `json:"name"`
	Strategy           string      `json:"strategy"` // lowest_ping, least_load, sticky, random, round_robin
	StickyTTLSec       int         `json:"sticky_ttl_sec"`
	MemberIDs          []uuid.UUID `json:"member_ids"`
	FallbackOutboundID *uuid.UUID  `json:"fallback_outbound_id,omitempty"`
	KillSwitch         bool        `json:"kill_switch"`
	IsAuto             bool        `json:"is_auto"`
	CountryCode        string      `json:"country_code"`
	IsVisibleToUsers   bool        `json:"is_visible_to_users"`
	IsDefault          bool        `json:"is_default"`
	CreatedAt          time.Time   `json:"created_at"`
	UpdatedAt          time.Time   `json:"updated_at"`
}

// NodeRoute holds per-node routing preferences, Iran Direct, UDP/QUIC toggles, and host overrides.
type NodeRoute struct {
	NodeID              uuid.UUID       `json:"node_id"`
	ExitType            string          `json:"exit_type"` // direct, outbound, pool, tunnel, block
	DefaultTargetID     *uuid.UUID      `json:"default_target_id,omitempty"`
	TunnelID            *uuid.UUID      `json:"tunnel_id,omitempty"`
	BackupTunnelID      *uuid.UUID      `json:"backup_tunnel_id,omitempty"`
	IranDirect          bool            `json:"iran_direct"`
	IranDirectWhitelist []string        `json:"iran_direct_whitelist"`
	UDPViaOutbound      bool            `json:"udp_via_outbound"`
	BlockQUIC           bool            `json:"block_quic"`
	ConfigHostOverride  string          `json:"config_host_override"`
	CustomJSONOverride  json.RawMessage `json:"custom_json_override"`
	Note                string          `json:"note"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// AddressList is a reusable MikroTik-inspired named group of domains/IPs/CIDRs.
type AddressList struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"` // domain, ip, mixed
	Entries   []string  `json:"entries"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RuleMatch defines traffic matching criteria for a RoutingRule.
type RuleMatch struct {
	AddressListIDs []uuid.UUID `json:"address_list_ids,omitempty"`
	Domains        []string    `json:"domains,omitempty"`
	GeoSite        []string    `json:"geosite,omitempty"`
	IPs            []string    `json:"ips,omitempty"`
	GeoIP          []string    `json:"geoip,omitempty"`
	Ports          []string    `json:"ports,omitempty"`
	Network        string      `json:"network,omitempty"`  // tcp, udp, ""
	Protocol       []string    `json:"protocol,omitempty"` // http, tls, quic, bittorrent
}

// RoutingRule maps matched traffic to an outbound, pool, direct, or block target.
type RoutingRule struct {
	ID         uuid.UUID  `json:"id"`
	NodeID     *uuid.UUID `json:"node_id,omitempty"`
	Name       string     `json:"name"`
	Priority   int        `json:"priority"`
	IsEnabled  bool       `json:"is_enabled"`
	Match      RuleMatch  `json:"match"`
	TargetType string     `json:"target_type"` // outbound, pool, direct, block
	TargetID   *uuid.UUID `json:"target_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}
