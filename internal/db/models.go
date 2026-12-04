package db

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Guardrails defines the 8-way reseller user creation limits (min/max for quota, duration, speed, devices).
type Guardrails struct {
	MinQuotaGB      float64 `json:"min_quota_gb"`
	MaxQuotaGB      float64 `json:"max_quota_gb"`
	MinDurationDays int     `json:"min_duration_days"`
	MaxDurationDays int     `json:"max_duration_days"`
	MinSpeedMbps    int     `json:"min_speed_mbps"`
	MaxSpeedMbps    int     `json:"max_speed_mbps"`
	MinDevices      int     `json:"min_devices"`
	MaxDevices      int     `json:"max_devices"`
}

// Role defines an RBAC role with granular permission keys.
type Role struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Admin represents a panel administrator or reseller account.
type Admin struct {
	ID                   uuid.UUID  `json:"id"`
	Username             string     `json:"username"`
	PasswordHash         string     `json:"-"`
	RoleID               uuid.UUID  `json:"role_id"`
	RoleName             string     `json:"role_name,omitempty"`
	IsSuper              bool       `json:"is_super"`
	IsActive             bool       `json:"is_active"`
	TOTPSecretEnc        string     `json:"-"`
	TOTPEnabled          bool       `json:"totp_enabled"`
	TelegramChatID       string     `json:"telegram_chat_id"`
	QuotaBytes           int64      `json:"quota_bytes"`
	UsedBytes            int64      `json:"used_bytes"`
	LifetimeUsedBytes    int64      `json:"lifetime_used_bytes"`
	MaxUsers             int        `json:"max_users"`
	Guardrails           Guardrails `json:"guardrails"`
	AllowedNodes         []string   `json:"allowed_nodes"`
	AllowedProtocols     []string   `json:"allowed_protocols"`
	AllowedOutbounds     []string   `json:"allowed_outbounds"`
	UsernamePrefix       string     `json:"username_prefix"`
	BrandName            string     `json:"brand_name"`
	SupportText          string     `json:"support_text"`
	SupportURL           string     `json:"support_url"`
	CustomSubDomain      string     `json:"custom_sub_domain"`
	PricePerGB           float64    `json:"price_per_gb"`
	AllowNegativeBalance bool       `json:"allow_negative_balance"`
	DebtLimit            float64    `json:"debt_limit"`
	BalanceAmount        float64    `json:"balance_amount"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// AdminPasskey represents a registered WebAuthn FIDO2 credential for an admin.
type AdminPasskey struct {
	ID              uuid.UUID  `json:"id"`
	AdminID         uuid.UUID  `json:"admin_id"`
	CredentialID    []byte     `json:"-"`
	CredentialIDB64 string     `json:"credential_id"`
	PublicKey       []byte     `json:"-"`
	AttestationType string     `json:"attestation_type"`
	AAGUID          []byte     `json:"-"`
	SignCount       uint32     `json:"sign_count"`
	Transports      []string   `json:"transports"`
	BackupEligible  bool       `json:"backup_eligible"`
	BackupState     bool       `json:"backup_state"`
	Name            string     `json:"name"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
}

// APIKey represents a scoped REST API key inheriting its owner admin's role and tenant boundaries.
type APIKey struct {
	ID         uuid.UUID  `json:"id"`
	AdminID    uuid.UUID  `json:"admin_id"`
	Name       string     `json:"name"`
	KeyPrefix  string     `json:"key_prefix"`
	KeyHash    string     `json:"-"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// AuditLog records security and administrative actions.
type AuditLog struct {
	ID            int64           `json:"id"`
	ActorAdminID  *uuid.UUID      `json:"actor_admin_id,omitempty"`
	ActorUsername string          `json:"actor_username"`
	Action        string          `json:"action"`
	TargetType    string          `json:"target_type"`
	TargetID      string          `json:"target_id"`
	IPAddress     string          `json:"ip_address"`
	UserAgent     string          `json:"user_agent"`
	Details       json.RawMessage `json:"details"`
	CreatedAt     time.Time       `json:"created_at"`
}

// Node represents a managed VPN node (local 127.0.0.1 or remote Linux VPS).
type Node struct {
	ID                  uuid.UUID       `json:"id"`
	Name                string          `json:"name"`
	Host                string          `json:"host"`
	AgentPort           int             `json:"agent_port"`
	IsLocal             bool            `json:"is_local"`
	SSHUser             string          `json:"ssh_user"`
	SSHPort             int             `json:"ssh_port"`
	SSHPasswordEnc      string          `json:"-"`
	SSHPrivateKeyEnc    string          `json:"-"`
	IPv6                string          `json:"ipv6"`
	MaxUsers            int             `json:"max_users"`
	AssignedUsers       int             `json:"assigned_users"`
	AutoSpillover       bool            `json:"auto_spillover"`
	TelegramAlerts      bool            `json:"telegram_alerts"`
	Status              string          `json:"status"`
	AgentVersion        string          `json:"agent_version"`
	WGConfig            json.RawMessage `json:"wg_config"`
	AWGConfig           json.RawMessage `json:"awg_config"`
	OVPNConfig          json.RawMessage `json:"ovpn_config"`
	BBRProfile          string          `json:"bbr_profile"`
	QoSMode             string          `json:"qos_mode"`
	EncryptedKeysBackup string          `json:"-"`
	HasKeyBackup        bool            `json:"has_key_backup"`
	ClientCertPEM       string          `json:"-"`
	LastSeenAt          *time.Time      `json:"last_seen_at,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}
