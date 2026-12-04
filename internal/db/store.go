package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrNotFound indicates a requested record does not exist or is not visible to the tenant.
	ErrNotFound = errors.New("record not found")
	// ErrConflict indicates a unique constraint violation (e.g., duplicate username or role name).
	ErrConflict = errors.New("record conflict")
)

// Store abstracts persistence operations across PostgreSQL 16 and the local in-memory store.
type Store interface {
	Mode() string
	Close() error

	// Roles
	CreateRole(ctx context.Context, role *Role) error
	GetRoleByID(ctx context.Context, id uuid.UUID) (*Role, error)
	GetRoleByName(ctx context.Context, name string) (*Role, error)
	ListRoles(ctx context.Context) ([]Role, error)
	UpdateRole(ctx context.Context, role *Role) error
	DeleteRole(ctx context.Context, id uuid.UUID) error
	CountAdminsByRole(ctx context.Context, roleID uuid.UUID) (int, error)

	// Admins
	CreateAdmin(ctx context.Context, admin *Admin) error
	GetAdminByID(ctx context.Context, id uuid.UUID) (*Admin, error)
	GetAdminByUsername(ctx context.Context, username string) (*Admin, error)
	ListAdmins(ctx context.Context) ([]Admin, error)
	CountAdmins(ctx context.Context) (int, error)
	UpdateAdmin(ctx context.Context, admin *Admin) error
	DeleteAdmin(ctx context.Context, id uuid.UUID) error

	// Passkeys
	CreatePasskey(ctx context.Context, pk *AdminPasskey) error
	ListPasskeysByAdmin(ctx context.Context, adminID uuid.UUID) ([]AdminPasskey, error)
	GetPasskeyByCredentialID(ctx context.Context, credID []byte) (*AdminPasskey, error)
	UpdatePasskeySignCount(ctx context.Context, id uuid.UUID, signCount uint32) error
	DeletePasskey(ctx context.Context, adminID, passkeyID uuid.UUID) error

	// API Keys (tenant-scoped via admin_id)
	CreateAPIKey(ctx context.Context, key *APIKey) error
	ListAPIKeys(ctx context.Context, adminID *uuid.UUID) ([]APIKey, error)
	GetAPIKeyByID(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*APIKey, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error)
	RevokeAPIKey(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error
	TouchAPIKey(ctx context.Context, id uuid.UUID) error

	// Audit Logs
	InsertAuditLog(ctx context.Context, entry *AuditLog) error
	ListAuditLogs(ctx context.Context, actorAdminID *uuid.UUID, limit int) ([]AuditLog, error)

	// System Settings
	GetSetting(ctx context.Context, key string) (json.RawMessage, error)
	SetSetting(ctx context.Context, key string, value json.RawMessage) error

	// Nodes (Phase 2)
	CreateNode(ctx context.Context, node *Node) error
	GetNodeByID(ctx context.Context, id uuid.UUID) (*Node, error)
	ListNodes(ctx context.Context) ([]Node, error)
	UpdateNode(ctx context.Context, node *Node) error
	DeleteNode(ctx context.Context, id uuid.UUID) error
	AssignUserSlot(ctx context.Context, nodeID uuid.UUID, userRef string) error
	MigrateNodeUsers(ctx context.Context, fromNodeID, toNodeID uuid.UUID) (int, error)

	// Outbounds, Pools & Routing (Phase 3)
	CreateOutbound(ctx context.Context, ob *Outbound) error
	GetOutboundByID(ctx context.Context, id uuid.UUID) (*Outbound, error)
	ListOutboundsByNode(ctx context.Context, nodeID uuid.UUID) ([]Outbound, error)
	UpdateOutbound(ctx context.Context, ob *Outbound) error
	DeleteOutbound(ctx context.Context, id uuid.UUID) error

	CreateOutboundPool(ctx context.Context, pool *OutboundPool) error
	GetOutboundPoolByID(ctx context.Context, id uuid.UUID) (*OutboundPool, error)
	ListOutboundPoolsByNode(ctx context.Context, nodeID uuid.UUID) ([]OutboundPool, error)
	UpdateOutboundPool(ctx context.Context, pool *OutboundPool) error
	DeleteOutboundPool(ctx context.Context, id uuid.UUID) error

	GetNodeRoute(ctx context.Context, nodeID uuid.UUID) (*NodeRoute, error)
	UpsertNodeRoute(ctx context.Context, route *NodeRoute) error

	CreateAddressList(ctx context.Context, list *AddressList) error
	GetAddressListByID(ctx context.Context, id uuid.UUID) (*AddressList, error)
	ListAddressLists(ctx context.Context) ([]AddressList, error)
	UpdateAddressList(ctx context.Context, list *AddressList) error
	DeleteAddressList(ctx context.Context, id uuid.UUID) error

	CreateRoutingRule(ctx context.Context, rule *RoutingRule) error
	GetRoutingRuleByID(ctx context.Context, id uuid.UUID) (*RoutingRule, error)
	ListRoutingRules(ctx context.Context, nodeID *uuid.UUID) ([]RoutingRule, error)
	UpdateRoutingRule(ctx context.Context, rule *RoutingRule) error
	DeleteRoutingRule(ctx context.Context, id uuid.UUID) error

	// Users, Bindings, Devices & Usage Samples (Phase 4)
	CreateUser(ctx context.Context, user *User) error
	GetUserByID(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserBySubToken(ctx context.Context, token string) (*User, error)
	ListUsers(ctx context.Context, tenantAdminID *uuid.UUID) ([]User, error)
	CountUsersByAdmin(ctx context.Context, adminID uuid.UUID) (int, error)
	UpdateUser(ctx context.Context, user *User) error
	DeleteUser(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error

	ReplaceUserBindings(ctx context.Context, userID uuid.UUID, bindings []UserNodeBinding) error
	ListUserBindings(ctx context.Context, userID uuid.UUID) ([]UserNodeBinding, error)
	ListBindingsByNode(ctx context.Context, nodeID uuid.UUID) ([]UserNodeBinding, error)

	UpsertUserDevice(ctx context.Context, dev *UserDevice) error
	ListUserDevices(ctx context.Context, userID uuid.UUID) ([]UserDevice, error)
	MarkUserDevicesOffline(ctx context.Context, userID uuid.UUID) error

	InsertUsageSample(ctx context.Context, sample *UserUsageSample) error
	ListUsageSamples(ctx context.Context, userID uuid.UUID, since time.Time) ([]UserUsageSample, error)

	// Inter-Node Tunnels (Phase 6)
	CreateTunnel(ctx context.Context, tun *Tunnel) error
	GetTunnelByID(ctx context.Context, id uuid.UUID) (*Tunnel, error)
	ListTunnels(ctx context.Context) ([]Tunnel, error)
	UpdateTunnel(ctx context.Context, tun *Tunnel) error
	DeleteTunnel(ctx context.Context, id uuid.UUID) error
	ListNodeRoutesReferencingTunnel(ctx context.Context, tunnelID uuid.UUID) ([]NodeRoute, error)

	// Dual-Account Reseller Wallet, Announcements, Netwatch & Observability Logs (Phase 7)
	AdjustAdminWalletAtomic(ctx context.Context, adminID uuid.UUID, fn func(admin *Admin) (WalletTransaction, error)) (*WalletTransaction, error)
	CreateWalletTransaction(ctx context.Context, tx *WalletTransaction) error
	GetWalletTransactionByID(ctx context.Context, id uuid.UUID) (*WalletTransaction, error)
	ProcessTopUpRequestAtomic(ctx context.Context, txID uuid.UUID, approve bool, reviewerID uuid.UUID, adminNote string) (*WalletTransaction, error)
	ListWalletTransactions(ctx context.Context, filter WalletFilter) ([]WalletTransaction, error)

	CreateAnnouncement(ctx context.Context, a *Announcement) error
	ListAnnouncements(ctx context.Context, targetAdminID *uuid.UUID, onlyActive bool) ([]Announcement, error)
	UpdateAnnouncement(ctx context.Context, a *Announcement) error
	DeleteAnnouncement(ctx context.Context, id uuid.UUID) error

	CreateNetwatchRule(ctx context.Context, rule *NetwatchRule) error
	GetNetwatchRuleByID(ctx context.Context, id uuid.UUID) (*NetwatchRule, error)
	ListNetwatchRules(ctx context.Context) ([]NetwatchRule, error)
	UpdateNetwatchRule(ctx context.Context, rule *NetwatchRule) error
	DeleteNetwatchRule(ctx context.Context, id uuid.UUID) error

	InsertConnectionLog(ctx context.Context, entry *ConnectionLog) error
	ListConnectionLogs(ctx context.Context, userID *uuid.UUID, limit int) ([]ConnectionLog, error)
	ListAllDevices(ctx context.Context) ([]UserDevice, error)
	ListAllUsageSamples(ctx context.Context, since time.Time) ([]UserUsageSample, error)

	// SSL Domains, Outgoing Webhooks, Updater Runs & Maintenance (Phase 8)
	CreateDomainSSL(ctx context.Context, d *DomainSSL) error
	GetDomainSSLByID(ctx context.Context, id uuid.UUID) (*DomainSSL, error)
	ListDomainsSSL(ctx context.Context) ([]DomainSSL, error)
	UpdateDomainSSL(ctx context.Context, d *DomainSSL) error
	SetDefaultSharedSubDomain(ctx context.Context, id uuid.UUID) error
	DeleteDomainSSL(ctx context.Context, id uuid.UUID) error

	CreateWebhook(ctx context.Context, wh *WebhookEndpoint) error
	GetWebhookByID(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*WebhookEndpoint, error)
	ListWebhooks(ctx context.Context, tenantAdminID *uuid.UUID) ([]WebhookEndpoint, error)
	UpdateWebhook(ctx context.Context, wh *WebhookEndpoint) error
	DeleteWebhook(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error

	InsertUpdaterRun(ctx context.Context, run *UpdaterRun) error
	ListUpdaterRuns(ctx context.Context, limit int) ([]UpdaterRun, error)

	ListAllSettings(ctx context.Context) (map[string]json.RawMessage, error)
	CountHistoryInRange(ctx context.Context, start, end time.Time) (*HistoryPurgePreview, error)
	PurgeHistoryInRange(ctx context.Context, start, end time.Time) (*HistoryPurgePreview, error)
	PruneLogs(ctx context.Context, maxAuditRows, maxConnRows int) (int64, error)
}
