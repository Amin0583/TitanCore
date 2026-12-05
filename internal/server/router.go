package server

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/titancore/titancore/internal/audit"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/backup"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/monitoring"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/rbac"
	"github.com/titancore/titancore/internal/routing"
	"github.com/titancore/titancore/internal/ssl"
	"github.com/titancore/titancore/internal/telegram"
	"github.com/titancore/titancore/internal/tunnels"
	"github.com/titancore/titancore/internal/users"
	"github.com/titancore/titancore/internal/wallet"
	"github.com/titancore/titancore/internal/webhooks"
)

// Options configures optional standalone UI serving and /sub proxy on titancore-api.
type Options struct {
	WebDir    string
	PortalURL string
}

// Server wires all HTTP routes and middlewares.
type Server struct {
	store        db.Store
	cache        cache.Store
	auth         *auth.Service
	rbac         *rbac.Service
	nodes        *nodes.Service
	routing      *routing.Service
	tunnels      *tunnels.Service
	users        *users.Service
	wallet       *wallet.Service
	monitoring   *monitoring.Service
	ssl          *ssl.Service
	telegram     *telegram.Service
	webhooks     *webhooks.Service
	backup       *backup.Service
	updater      *backup.UpdaterService
	audit        *audit.Logger
	portalSecret []byte
	webDir       string
	portalProxy  http.Handler
}

// New constructs a configured HTTP handler for titancore-api.
func New(store db.Store, cacheStore cache.Store, authSvc *auth.Service, rbacSvc *rbac.Service, nodesSvc *nodes.Service, routingSvc *routing.Service, tunnelsSvc *tunnels.Service, usersSvc *users.Service, walletSvc *wallet.Service, monSvc *monitoring.Service, sslSvc *ssl.Service, tgSvc *telegram.Service, whSvc *webhooks.Service, bakSvc *backup.Service, upSvc *backup.UpdaterService, auditLog *audit.Logger, portalSecret []byte) http.Handler {
	return NewWithOptions(store, cacheStore, authSvc, rbacSvc, nodesSvc, routingSvc, tunnelsSvc, usersSvc, walletSvc, monSvc, sslSvc, tgSvc, whSvc, bakSvc, upSvc, auditLog, portalSecret, Options{})
}

// NewWithOptions constructs titancore-api with optional standalone Web UI hosting and /sub reverse proxy.
func NewWithOptions(store db.Store, cacheStore cache.Store, authSvc *auth.Service, rbacSvc *rbac.Service, nodesSvc *nodes.Service, routingSvc *routing.Service, tunnelsSvc *tunnels.Service, usersSvc *users.Service, walletSvc *wallet.Service, monSvc *monitoring.Service, sslSvc *ssl.Service, tgSvc *telegram.Service, whSvc *webhooks.Service, bakSvc *backup.Service, upSvc *backup.UpdaterService, auditLog *audit.Logger, portalSecret []byte, opts Options) http.Handler {
	if len(portalSecret) == 0 && authSvc != nil {
		portalSecret = authSvc.MasterKey()
	}
	var portalProxy http.Handler
	if strings.TrimSpace(opts.PortalURL) != "" {
		if target, err := url.Parse(opts.PortalURL); err == nil {
			rp := httputil.NewSingleHostReverseProxy(target)
			origDir := rp.Director
			rp.Director = func(req *http.Request) {
				origHost := req.Host
				origDir(req)
				req.Host = origHost
				if ip := clientIP(req); ip != "" {
					req.Header.Set("X-Real-IP", ip)
				}
			}
			portalProxy = rp
		}
	}
	s := &Server{
		store:        store,
		cache:        cacheStore,
		auth:         authSvc,
		rbac:         rbacSvc,
		nodes:        nodesSvc,
		routing:      routingSvc,
		tunnels:      tunnelsSvc,
		users:        usersSvc,
		wallet:       walletSvc,
		monitoring:   monSvc,
		ssl:          sslSvc,
		telegram:     tgSvc,
		webhooks:     whSvc,
		backup:       bakSvc,
		updater:      upSvc,
		audit:        auditLog,
		portalSecret: portalSecret,
		webDir:       strings.TrimSpace(opts.WebDir),
		portalProxy:  portalProxy,
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(securityHeadersMiddleware)
	r.Use(s.secretPanelPathMiddleware)

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "titancore-api",
			"storage": s.store.Mode(),
		})
	})
	r.Get("/.well-known/acme-challenge/{token}", s.handleACMEChallenge)
	r.Get("/api-docs", s.handleAPIDocsHTML)
	r.Get("/api/openapi.json", s.handleOpenAPIJSON)

	// Internal HMAC-authenticated API strictly for isolated titancore-portal (RULES.md #11)
	r.Route("/internal/v1/portal", func(ir chi.Router) {
		ir.Use(s.requirePortalHMAC)
		ir.Get("/sub/{token}", s.handlePortalInternalSnapshot)
		ir.Post("/sub/{token}/verify-password", s.handlePortalVerifyPassword)
		ir.Post("/sub/{token}/outbound", s.handlePortalSwitchOutbound)
	})

	r.Route("/api/v1", func(api chi.Router) {
		// Public auth endpoints (behind secret panel path)
		api.Post("/auth/login", s.handleLogin)
		api.Post("/auth/mfa/totp", s.handleVerifyTOTP)
		api.Post("/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
		api.Post("/auth/passkey/login/finish", s.handlePasskeyLoginFinish)

		// Authenticated endpoints
		api.Group(func(priv chi.Router) {
			priv.Use(s.requireAuth)

			priv.Post("/auth/logout", s.handleLogout)
			priv.Get("/auth/me", s.handleMe)
			priv.Post("/auth/totp/setup", s.handleTOTPSetup)
			priv.Post("/auth/totp/enable", s.handleTOTPEnable)
			priv.Post("/auth/totp/disable", s.handleTOTPDisable)
			priv.Get("/auth/passkeys", s.handlePasskeyList)
			priv.Post("/auth/passkey/register/begin", s.handlePasskeyRegisterBegin)
			priv.Post("/auth/passkey/register/finish", s.handlePasskeyRegisterFinish)
			priv.Delete("/auth/passkeys/{id}", s.handlePasskeyDelete)

			priv.Get("/security/posture", s.handleSecurityPosture)
			priv.With(s.requireSuperAdmin).Patch("/security/settings", s.handleUpdateSecuritySettings)
			priv.With(s.requireSuperAdmin).Post("/security/panel-path/randomize", s.handleRandomizePanelPath)

			priv.Get("/permissions", s.handlePermissionCatalog)
			priv.With(s.requirePermission("roles.manage")).Get("/roles", s.handleListRoles)
			priv.With(s.requirePermission("roles.manage")).Post("/roles", s.handleCreateRole)
			priv.With(s.requirePermission("roles.manage")).Patch("/roles/{id}", s.handleUpdateRole)
			priv.With(s.requirePermission("roles.manage")).Delete("/roles/{id}", s.handleDeleteRole)

			priv.Get("/admins", s.handleListAdmins)
			priv.Get("/admins/{id}", s.handleGetAdmin)
			priv.With(s.requireSuperAdmin).Post("/admins", s.handleCreateAdmin)
			priv.With(s.requireSuperAdmin).Patch("/admins/{id}", s.handleUpdateAdmin)
			priv.With(s.requireSuperAdmin).Delete("/admins/{id}", s.handleDeleteAdmin)
			priv.With(s.requireSuperAdmin).Post("/admins/bulk/preview", s.handleBulkAdminPreview)
			priv.With(s.requireSuperAdmin).Post("/admins/bulk/apply", s.handleBulkAdminApply)

			priv.With(s.requirePermission("menu.api_keys")).Get("/api-keys", s.handleListAPIKeys)
			priv.With(s.requirePermission("menu.api_keys")).Get("/api-keys/{id}", s.handleGetAPIKey)
			priv.With(s.requirePermission("menu.api_keys")).Post("/api-keys", s.handleCreateAPIKey)
			priv.With(s.requirePermission("menu.api_keys")).Delete("/api-keys/{id}", s.handleRevokeAPIKey)

			priv.With(s.requirePermission("audit.view")).Get("/audit-logs", s.handleListAuditLogs)

			// Multi-Node Hub & Client Protocols (Phase 2)
			priv.With(s.requirePermission("menu.nodes")).Get("/nodes", s.handleListNodes)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes", s.handleCreateNode)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes/{id}/bootstrap", s.handleBootstrapNode)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes/{id}/doctor", s.handleNodeDoctor)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes/{id}/protocols/{proto}", s.handleConfigureProtocol)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes/{id}/protocols/wg/detect-mtu", s.handleDetectMTU)
			priv.With(s.requirePermission("menu.nodes")).Get("/nodes/awg/generate-obfs", s.handleGenerateAWGObfs)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes/{id}/kernel", s.handleApplyKernelProfile)
			priv.With(s.requirePermission("menu.nodes")).Post("/nodes/{id}/rebuild", s.handleRebuildNode)
			priv.With(s.requirePermission("menu.nodes")).Delete("/nodes/{id}", s.handleDeleteNode)

			// Unified Outbounds & Routing Engine (Phase 3)
			priv.With(s.requirePermission("menu.routing")).Get("/nodes/{id}/outbounds", s.handleListOutbounds)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/outbounds", s.handleCreateOutbound)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/outbounds/import-zip", s.handleImportZipOutbounds)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/outbounds/import-sub", s.handleImportSubOutbounds)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/outbounds/test-all", s.handleTestAllOutbounds)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/outbounds/remove-failed", s.handleRemoveFailedOutbounds)
			priv.With(s.requirePermission("menu.routing")).Patch("/outbounds/{id}/chain", s.handleChainOutbound)
			priv.With(s.requirePermission("menu.routing")).Delete("/outbounds/{id}", s.handleDeleteOutbound)

			priv.With(s.requirePermission("menu.routing")).Get("/nodes/{id}/pools", s.handleListPools)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/pools", s.handleCreatePool)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/pools/auto-country", s.handleAutoCountryPools)
			priv.With(s.requirePermission("menu.routing")).Delete("/pools/{id}", s.handleDeletePool)

			priv.With(s.requirePermission("menu.routing")).Get("/nodes/{id}/route", s.handleGetNodeRoute)
			priv.With(s.requirePermission("menu.routing")).Put("/nodes/{id}/route", s.handleUpsertNodeRoute)
			priv.With(s.requirePermission("menu.routing")).Post("/nodes/{id}/route/apply", s.handleApplyNodeRoute)
			priv.With(s.requirePermission("menu.routing")).Get("/nodes/{id}/route/json", s.handleInspectNodeJSON)
			priv.With(s.requirePermission("menu.routing")).Get("/nodes/{id}/route/map", s.handleNodeVisualMap)

			priv.With(s.requirePermission("menu.routing")).Get("/address-lists", s.handleListAddressLists)
			priv.With(s.requirePermission("menu.routing")).Post("/address-lists", s.handleCreateAddressList)
			priv.With(s.requirePermission("menu.routing")).Patch("/address-lists/{id}", s.handleUpdateAddressList)
			priv.With(s.requirePermission("menu.routing")).Delete("/address-lists/{id}", s.handleDeleteAddressList)

			priv.With(s.requirePermission("menu.routing")).Get("/routing-rules", s.handleListRoutingRules)
			priv.With(s.requirePermission("menu.routing")).Post("/routing-rules", s.handleCreateRoutingRule)
			priv.With(s.requirePermission("menu.routing")).Patch("/routing-rules/{id}", s.handleUpdateRoutingRule)
			priv.With(s.requirePermission("menu.routing")).Delete("/routing-rules/{id}", s.handleDeleteRoutingRule)

			priv.With(s.requirePermission("menu.routing")).Post("/routing/iran-direct/sync", s.handleSyncIranDirect)

			// Inter-Node Tunnels (Phase 6)
			priv.With(s.requirePermission("menu.routing")).Get("/tunnels", s.handleListTunnels)
			priv.With(s.requirePermission("menu.routing")).Post("/tunnels", s.handleCreateTunnel)
			priv.With(s.requirePermission("menu.routing")).Post("/tunnels/{id}/rotate", s.handleRotateTunnel)
			priv.With(s.requirePermission("menu.routing")).Post("/tunnels/health-check", s.handleTunnelHealthCheck)
			priv.With(s.requirePermission("menu.routing")).Post("/tunnels/{id}/deactivate", s.handleDeactivateTunnel)
			priv.With(s.requirePermission("menu.routing")).Delete("/tunnels/{id}", s.handleDeleteTunnel)

			// User Lifecycle, Accounting & Shaping (Phase 4)
			priv.With(s.requirePermission("menu.users")).Get("/users", s.handleListUsers)
			priv.With(s.requirePermission("menu.users")).Get("/users/{id}", s.handleGetUser)
			priv.With(s.requirePermission("users.create")).Post("/users", s.handleCreateUser)
			priv.With(s.requirePermission("users.edit")).Patch("/users/{id}", s.handleUpdateUser)
			priv.With(s.requirePermission("users.delete")).Delete("/users/{id}", s.handleDeleteUser)
			priv.With(s.requirePermission("users.toggle_status")).Post("/users/{id}/status", s.handleToggleUserStatus)
			priv.With(s.requirePermission("users.edit")).Post("/users/{id}/revoke", s.handleRevokeUser)
			priv.With(s.requirePermission("users.reset_usage")).Post("/users/{id}/reset-usage", s.handleResetUserUsage)
			priv.With(s.requirePermission("users.edit")).Post("/users/{id}/disconnect", s.handleDisconnectUser)
			priv.With(s.requirePermission("users.edit")).Post("/users/bulk", s.handleBulkUsers)
			priv.With(s.requirePermission("users.view_config")).Get("/users/{id}/devices", s.handleListUserDevices)
			priv.With(s.requirePermission("users.view_config")).Get("/users/{id}/usage", s.handleListUserUsage)
			priv.Get("/traffic-settings", s.handleGetTrafficSettings)
			priv.With(s.requireSuperAdmin).Put("/traffic-settings", s.handleUpdateTrafficSettings)

			// Dual-Account Reseller Wallet & Announcements (Phase 7)
			priv.Get("/wallet/settings", s.handleGetWalletSettings)
			priv.With(s.requireSuperAdmin).Put("/wallet/settings", s.handleUpdateWalletSettings)
			priv.With(s.requirePermission("menu.wallet")).Get("/wallet/summary", s.handleWalletSummary)
			priv.With(s.requireSuperAdmin).Post("/wallet/adjust", s.handleWalletAdjust)
			priv.With(s.requirePermission("menu.wallet")).Post("/wallet/purchase-quota", s.handlePurchaseQuota)
			priv.With(s.requirePermission("menu.wallet")).Post("/wallet/topup-requests", s.handleRequestTopUp)
			priv.With(s.requireSuperAdmin).Post("/wallet/topup-requests/{id}/approve", s.handleReviewTopUp(true))
			priv.With(s.requireSuperAdmin).Post("/wallet/topup-requests/{id}/reject", s.handleReviewTopUp(false))
			priv.With(s.requirePermission("menu.wallet")).Get("/wallet/ledger", s.handleListWalletLedger)
			priv.Get("/announcements", s.handleListAnnouncements)
			priv.With(s.requireSuperAdmin).Post("/announcements", s.handleCreateAnnouncement)
			priv.With(s.requireSuperAdmin).Delete("/announcements/{id}", s.handleDeleteAnnouncement)

			// Observability, Netwatch, Live Torch & 4-Tab Logs (Phase 7)
			priv.Get("/monitoring/dashboard", s.handleMonitoringDashboard)
			priv.Get("/monitoring/resources", s.handleMonitoringResources)
			priv.Get("/ws/resources", s.handleWSResources)
			priv.With(s.requirePermission("menu.nodes")).Get("/monitoring/torch", s.handleLiveTorchSnapshot)
			priv.With(s.requirePermission("menu.nodes")).Get("/ws/torch", s.handleWSTorch)

			priv.With(s.requirePermission("menu.nodes")).Get("/netwatch", s.handleListNetwatch)
			priv.With(s.requirePermission("menu.nodes")).Post("/netwatch", s.handleCreateNetwatch)
			priv.With(s.requirePermission("menu.nodes")).Patch("/netwatch/{id}", s.handleUpdateNetwatch)
			priv.With(s.requirePermission("menu.nodes")).Delete("/netwatch/{id}", s.handleDeleteNetwatch)
			priv.With(s.requirePermission("menu.nodes")).Post("/netwatch/run", s.handleRunNetwatch)

			priv.With(s.requirePermission("menu.logs")).Get("/logs/connections", s.handleListConnectionLogs)
			priv.With(s.requirePermission("menu.logs")).Get("/logs/system", s.handleListSystemLogs)
			priv.With(s.requirePermission("menu.logs")).Get("/logs/nodes/{id}", s.handleListRemoteNodeLogs)

			// Automated SSL, Telegram Bot, Outgoing Webhooks, Backup/Restore, Jalali Purge & Updater (Phase 8)
			priv.With(s.requireSuperAdmin).Get("/ssl/domains", s.handleListSSLDomains)
			priv.With(s.requireSuperAdmin).Post("/ssl/domains", s.handleAddSSLDomain)
			priv.With(s.requireSuperAdmin).Post("/ssl/domains/{id}/issue", s.handleIssueSSL)
			priv.With(s.requireSuperAdmin).Post("/ssl/domains/{id}/pem", s.handleUploadCustomPEM)
			priv.With(s.requireSuperAdmin).Post("/ssl/domains/{id}/default-sub", s.handleSetDefaultSubDomain)
			priv.With(s.requireSuperAdmin).Delete("/ssl/domains/{id}", s.handleDeleteSSLDomain)
			priv.With(s.requireSuperAdmin).Post("/ssl/renew-due", s.handleRenewDueSSL)

			priv.With(s.requireSuperAdmin).Get("/telegram/config", s.handleGetTelegramConfig)
			priv.With(s.requireSuperAdmin).Put("/telegram/config", s.handleSaveTelegramConfig)
			priv.With(s.requireSuperAdmin).Post("/telegram/webhook", s.handleTelegramWebhookUpdate)
			priv.With(s.requireSuperAdmin).Post("/telegram/daily-summary", s.handleTelegramSendSummary)

			priv.With(s.requirePermission("menu.api_keys")).Get("/webhooks", s.handleListWebhooks)
			priv.With(s.requirePermission("menu.api_keys")).Post("/webhooks", s.handleCreateWebhook)
			priv.With(s.requirePermission("menu.api_keys")).Post("/webhooks/{id}/test", s.handleTestWebhook)
			priv.With(s.requirePermission("menu.api_keys")).Delete("/webhooks/{id}", s.handleDeleteWebhook)

			priv.With(s.requireSuperAdmin).Get("/backup/download", s.handleDownloadBackup)
			priv.With(s.requireSuperAdmin).Post("/backup/restore", s.handleRestoreBackup)
			priv.With(s.requireSuperAdmin).Get("/settings/export", s.handleExportSettings)
			priv.With(s.requireSuperAdmin).Post("/settings/import", s.handleImportSettings)
			priv.With(s.requireSuperAdmin).Post("/maintenance/purge/preview", s.handlePurgePreview)
			priv.With(s.requireSuperAdmin).Post("/maintenance/purge", s.handlePurgeExecute)
			priv.With(s.requireSuperAdmin).Post("/maintenance/prune-logs", s.handlePruneLogs)

			priv.With(s.requireSuperAdmin).Get("/updater/history", s.handleListUpdaterHistory)
			priv.With(s.requireSuperAdmin).Post("/updater/run", s.handleRunUpdater)
		})
	})

	if s.portalProxy != nil {
		r.Handle("/sub/*", s.portalProxy)
	}
	if s.webDir != "" {
		r.NotFound(s.serveWebSPA)
	}

	return r
}

func (s *Server) serveWebSPA(w http.ResponseWriter, r *http.Request) {
	if s.webDir == "" {
		http.NotFound(w, r)
		return
	}
	cleanRel := strings.TrimPrefix(filepath.Clean("/"+r.URL.Path), string(filepath.Separator))
	if cleanRel != "" && cleanRel != "." {
		candidate := filepath.Join(s.webDir, cleanRel)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			http.ServeFile(w, r, candidate)
			return
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/internal/") {
		http.NotFound(w, r)
		return
	}
	indexPath := filepath.Join(s.webDir, "index.html")
	if _, err := os.Stat(indexPath); err != nil {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, indexPath)
}
