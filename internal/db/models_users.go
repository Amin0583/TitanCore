package db

import (
	"time"

	"github.com/google/uuid"
)

// DaySchedule defines allowed connection hours for one day of the week (supports overnight spans).
type DaySchedule struct {
	Enabled   bool   `json:"enabled"`
	StartHHMM string `json:"start_hhmm"` // e.g. "22:00"
	EndHHMM   string `json:"end_hhmm"`   // e.g. "06:00"
}

// UserSchedule defines optional per-day allowed usage hours (Saturday..Friday).
type UserSchedule struct {
	Enabled bool                   `json:"enabled"`
	Days    map[string]DaySchedule `json:"days"` // sat, sun, mon, tue, wed, thu, fri
}

// User represents a VPN subscriber owned by an Admin/Reseller tenant.
type User struct {
	ID                  uuid.UUID    `json:"id"`
	AdminID             uuid.UUID    `json:"admin_id"`
	Username            string       `json:"username"`
	OVPNUsername        string       `json:"ovpn_username"`
	OVPNPasswordEnc     string       `json:"-"`
	SubToken            string       `json:"sub_token"`
	DownloadPasswordEnc string       `json:"-"`
	Status              string       `json:"status"`
	QuotaBytes          int64        `json:"quota_bytes"`
	UsedBytes           int64        `json:"used_bytes"`
	LifetimeUsedBytes   int64        `json:"lifetime_used_bytes"`
	DailyQuotaBytes     int64        `json:"daily_quota_bytes"`
	DailyUsedBytes      int64        `json:"daily_used_bytes"`
	LastDailyResetAt    time.Time    `json:"last_daily_reset_at"`
	ResetCycle          string       `json:"reset_cycle"` // none, daily, monthly
	LastPeriodicResetAt time.Time    `json:"last_periodic_reset_at"`
	ExpiresAt           *time.Time   `json:"expires_at,omitempty"`
	DisabledAt          *time.Time   `json:"disabled_at,omitempty"`
	PausedSeconds       int64        `json:"paused_seconds"`
	ConnLimit           int          `json:"conn_limit"`
	SpeedLimitMbps      int          `json:"speed_limit_mbps"`
	BurstLimitMbps      int          `json:"burst_limit_mbps"`
	BurstTimeSec        int          `json:"burst_time_sec"`
	FUPBytes            int64        `json:"fup_bytes"`
	FUPSpeedMbps        int          `json:"fup_speed_mbps"`
	FairUsageEnabled    bool         `json:"fair_usage_enabled"`
	DomesticFreeEnabled bool         `json:"domestic_free_enabled"`
	Schedule            UserSchedule `json:"schedule"`
	SelectedOutboundID  *uuid.UUID   `json:"selected_outbound_id,omitempty"`
	CooldownUntil       *time.Time   `json:"cooldown_until,omitempty"`
	Note                string       `json:"note"`
	IsOnline            bool         `json:"is_online"`
	Bindings            []UserNodeBinding `json:"bindings,omitempty"`
	CreatedAt           time.Time    `json:"created_at"`
	UpdatedAt           time.Time    `json:"updated_at"`
}

// UserNodeBinding binds a user to a specific node and protocol set with dedicated WG/AWG/VIP creds.
type UserNodeBinding struct {
	ID               uuid.UUID `json:"id"`
	UserID           uuid.UUID `json:"user_id"`
	NodeID           uuid.UUID `json:"node_id"`
	IsPrimary        bool      `json:"is_primary"`
	Protocols        []string  `json:"protocols"` // wg, awg, openvpn
	WGPrivateKeyEnc  string    `json:"-"`
	WGPublicKey      string    `json:"wg_public_key,omitempty"`
	WGIP             string    `json:"wg_ip,omitempty"`
	AWGPrivateKeyEnc string    `json:"-"`
	AWGPublicKey     string    `json:"awg_public_key,omitempty"`
	AWGIP            string    `json:"awg_ip,omitempty"`
	OVPNVIPPort      int       `json:"ovpn_vip_port,omitempty"`
	OVPNVIPSubnet    string    `json:"ovpn_vip_subnet,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// UserDevice tracks a user's active or historical device session.
type UserDevice struct {
	ID         uuid.UUID `json:"id"`
	UserID     uuid.UUID `json:"user_id"`
	NodeID     uuid.UUID `json:"node_id"`
	Protocol   string    `json:"protocol"`
	DeviceID   string    `json:"device_id"`
	ClientApp  string    `json:"client_app"`
	OS         string    `json:"os"`
	PublicIP   string    `json:"public_ip"`
	TunnelIP   string    `json:"tunnel_ip"`
	ISP        string    `json:"isp"`
	Province   string    `json:"province"`
	Country    string    `json:"country"`
	RXBytes    int64     `json:"rx_bytes"`
	TXBytes    int64     `json:"tx_bytes"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IsOnline   bool      `json:"is_online"`
}

// UserUsageSample stores time-bucketed usage for 24h/7d/30d charts.
type UserUsageSample struct {
	ID            int64     `json:"id"`
	UserID        uuid.UUID `json:"user_id"`
	BucketAt      time.Time `json:"bucket_at"`
	RXBytes       int64     `json:"rx_bytes"`
	TXBytes       int64     `json:"tx_bytes"`
	BillableBytes int64     `json:"billable_bytes"`
}
