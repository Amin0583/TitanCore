package portal

import "time"

// PortalSnapshot is the complete DB-free DTO returned by Master over internal HMAC API to titancore-portal.
type PortalSnapshot struct {
	User              PortalUserInfo     `json:"user"`
	Branding          PortalBranding     `json:"branding"`
	GoldenHours       PortalGoldenHours  `json:"golden_hours"`
	Nodes             []PortalNodeConfig `json:"nodes"`
	Outbounds         []PortalOutbound   `json:"outbounds"`
	Devices           []PortalDevice     `json:"devices"`
	UsageSamples      []PortalUsagePoint `json:"usage_samples"`
	PasswordProtected bool               `json:"password_protected"`
	GeneratedAt       time.Time          `json:"generated_at"`
}

type PortalUserInfo struct {
	Username           string     `json:"username"`
	OVPNUsername       string     `json:"ovpn_username"`
	OVPNPassword       string     `json:"ovpn_password,omitempty"`
	SubToken           string     `json:"sub_token"`
	Status             string     `json:"status"`
	QuotaBytes         int64      `json:"quota_bytes"`
	UsedBytes          int64      `json:"used_bytes"`
	DailyQuotaBytes    int64      `json:"daily_quota_bytes"`
	DailyUsedBytes     int64      `json:"daily_used_bytes"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	ConnLimit          int        `json:"conn_limit"`
	IsOnline           bool       `json:"is_online"`
	SelectedOutboundID string     `json:"selected_outbound_id,omitempty"`
}

type PortalBranding struct {
	BrandName       string `json:"brand_name"`
	SupportText     string `json:"support_text"`
	SupportURL      string `json:"support_url"`
	CustomSubDomain string `json:"custom_sub_domain"`
}

type PortalGoldenHours struct {
	Enabled    bool    `json:"enabled"`
	ActiveNow  bool    `json:"active_now"`
	StartHHMM  string  `json:"start_hhmm"`
	EndHHMM    string  `json:"end_hhmm"`
	Multiplier float64 `json:"multiplier"`
}

type PortalNodeConfig struct {
	NodeID           string   `json:"node_id"`
	NodeName         string   `json:"node_name"`
	DisplayHost      string   `json:"display_host"`
	IsPrimary        bool     `json:"is_primary"`
	Protocols        []string `json:"protocols"`
	WGConf           string   `json:"wg_conf,omitempty"`
	AWGConf          string   `json:"awg_conf,omitempty"`
	OVPNConf         string   `json:"ovpn_conf,omitempty"`
	OVPNMikroTikConf string   `json:"ovpn_mikrotik_conf,omitempty"`
	OVPNCACert       string   `json:"ovpn_ca_cert,omitempty"`
	OVPNClientCert   string   `json:"ovpn_client_cert,omitempty"`
	OVPNClientKey    string   `json:"ovpn_client_key,omitempty"`
	WGServerPubKey   string   `json:"wg_server_pub_key,omitempty"`
	WGClientPrivKey  string   `json:"wg_client_priv_key,omitempty"`
	WGAddress        string   `json:"wg_address,omitempty"`
	WGPort           int      `json:"wg_port,omitempty"`
	WGMTU            int      `json:"wg_mtu,omitempty"`
}

type PortalOutbound struct {
	ID           string `json:"id"`
	NodeID       string `json:"node_id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"` // outbound, pool
	CountryCode  string `json:"country_code"`
	HealthStatus string `json:"health_status"`
	LatencyMS    int    `json:"latency_ms"`
	IsDefault    bool   `json:"is_default"`
	ProxyURI     string `json:"proxy_uri,omitempty"`
}

type PortalDevice struct {
	Protocol   string    `json:"protocol"`
	ClientApp  string    `json:"client_app"`
	OS         string    `json:"os"`
	PublicIP   string    `json:"public_ip"`
	TunnelIP   string    `json:"tunnel_ip"`
	ISP        string    `json:"isp"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IsOnline   bool      `json:"is_online"`
}

type PortalUsagePoint struct {
	BucketAt      time.Time `json:"bucket_at"`
	RXBytes       int64     `json:"rx_bytes"`
	TXBytes       int64     `json:"tx_bytes"`
	BillableBytes int64     `json:"billable_bytes"`
}
