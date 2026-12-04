package db

import (
	"time"

	"github.com/google/uuid"
)

// WalletTransaction records a dual-account reseller balance or GiB quota ledger entry.
type WalletTransaction struct {
	ID            uuid.UUID  `json:"id"`
	AdminID       uuid.UUID  `json:"admin_id"`
	ActorAdminID  *uuid.UUID `json:"actor_admin_id,omitempty"`
	ActorUsername string     `json:"actor_username"`
	Kind          string     `json:"kind"`   // topup_request, deposit, deduction, quota_purchase, quota_grant, adjustment
	Status        string     `json:"status"` // pending, approved, rejected, completed
	Amount        float64    `json:"amount"`
	QuotaBytes    int64      `json:"quota_bytes"`
	PricePerGB    float64    `json:"price_per_gb"`
	BalanceAfter  float64    `json:"balance_after"`
	QuotaAfter    int64      `json:"quota_after"`
	TXRef         string     `json:"tx_ref"`
	Note          string     `json:"note"`
	AdminNote     string     `json:"admin_note"`
	ReviewedBy    *uuid.UUID `json:"reviewed_by,omitempty"`
	ReviewedAt    *time.Time `json:"reviewed_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// WalletFilter filters wallet ledger queries by tenant, kind, account type, or status.
type WalletFilter struct {
	AdminID     *uuid.UUID
	Kind        string
	Status      string
	AccountType string // "", "money", "quota"
	Limit       int
}

// Announcement represents a Super Admin banner/notice shown to resellers and admins.
type Announcement struct {
	ID            uuid.UUID  `json:"id"`
	Title         string     `json:"title"`
	Body          string     `json:"body"`
	Severity      string     `json:"severity"` // info, warning, critical
	TargetAdminID *uuid.UUID `json:"target_admin_id,omitempty"`
	IsPinned      bool       `json:"is_pinned"`
	IsActive      bool       `json:"is_active"`
	CreatedBy     *uuid.UUID `json:"created_by,omitempty"`
	CreatedByName string     `json:"created_by_name"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// NetwatchRule defines a MikroTik-inspired periodic Ping/TCP/HTTP probe with automatic triggers.
type NetwatchRule struct {
	ID               uuid.UUID  `json:"id"`
	Name             string     `json:"name"`
	TargetType       string     `json:"target_type"` // node, tunnel, outbound, host
	TargetID         string     `json:"target_id"`
	ProbeType        string     `json:"probe_type"` // ping, tcp, http
	ProbeTarget      string     `json:"probe_target"`
	IntervalSec      int        `json:"interval_sec"`
	TimeoutMS        int        `json:"timeout_ms"`
	FailThreshold    int        `json:"fail_threshold"`
	ConsecutiveFails int        `json:"consecutive_fails"`
	Actions          []string   `json:"actions"` // failover, restart_interface, telegram_alert, webhook
	WebhookURL       string     `json:"webhook_url"`
	BackupTargetID   string     `json:"backup_target_id"`
	IsEnabled        bool       `json:"is_enabled"`
	LastState        string     `json:"last_state"` // unknown, up, down
	LastLatencyMS    int        `json:"last_latency_ms"`
	LastError        string     `json:"last_error"`
	LastCheckedAt    *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// ConnectionLog records user connect/disconnect/rejection session telemetry for the Logs viewer & health scoring.
type ConnectionLog struct {
	ID          int64      `json:"id"`
	UserID      uuid.UUID  `json:"user_id"`
	Username    string     `json:"username"`
	NodeID      *uuid.UUID `json:"node_id,omitempty"`
	Protocol    string     `json:"protocol"`
	Event       string     `json:"event"` // connect, disconnect, rejected, kicked
	PublicIP    string     `json:"public_ip"`
	TunnelIP    string     `json:"tunnel_ip"`
	ISP         string     `json:"isp"`
	Province    string     `json:"province"`
	Country     string     `json:"country"`
	RXBytes     int64      `json:"rx_bytes"`
	TXBytes     int64      `json:"tx_bytes"`
	DurationSec int        `json:"duration_sec"`
	Detail      string     `json:"detail"`
	CreatedAt   time.Time  `json:"created_at"`
}
