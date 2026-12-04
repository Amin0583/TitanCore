package db

import (
	"time"

	"github.com/google/uuid"
)

// DomainSSL tracks managed TLS domains (Panel, Shared Sub, Reseller Sub) & encrypted PEM material.
type DomainSSL struct {
	ID           uuid.UUID  `json:"id"`
	Domain       string     `json:"domain"`
	Purpose      string     `json:"purpose"` // panel, shared_sub, reseller_sub
	AdminID      *uuid.UUID `json:"admin_id,omitempty"`
	IsDefaultSub bool       `json:"is_default_sub"`
	Status       string     `json:"status"`   // pending, active, error
	Provider     string     `json:"provider"` // letsencrypt, custom_pem
	CertPEMEnc   string     `json:"-"`
	KeyPEMEnc    string     `json:"-"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	AutoRenew    bool       `json:"auto_renew"`
	LastError    string     `json:"last_error"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// WebhookEndpoint defines a signed outgoing HTTP webhook subscriber (e.g., Mirza Pro or sales bots).
type WebhookEndpoint struct {
	ID              uuid.UUID  `json:"id"`
	AdminID         uuid.UUID  `json:"admin_id"`
	Name            string     `json:"name"`
	URL             string     `json:"url"`
	SecretEnc       string     `json:"-"`
	Events          []string   `json:"events"`
	IsEnabled       bool       `json:"is_enabled"`
	LastStatusCode  int        `json:"last_status_code"`
	LastError       string     `json:"last_error"`
	LastDeliveredAt *time.Time `json:"last_delivered_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// UpdaterRun records control-plane 1-click update executions.
type UpdaterRun struct {
	ID          uuid.UUID `json:"id"`
	Channel     string    `json:"channel"` // stable, beta
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	Status      string    `json:"status"` // running, completed, failed
	Output      string    `json:"output"`
	CreatedAt   time.Time `json:"created_at"`
}

// HistoryPurgePreview counts rows matching a Gregorian/Jalali date range without altering active quotas.
type HistoryPurgePreview struct {
	AuditLogsCount       int64 `json:"audit_logs_count"`
	ConnectionLogsCount  int64 `json:"connection_logs_count"`
	UsageSamplesCount    int64 `json:"usage_samples_count"`
	TotalAffectedRecords int64 `json:"total_affected_records"`
}
