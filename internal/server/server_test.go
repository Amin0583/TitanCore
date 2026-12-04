package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/audit"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/backup"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/monitoring"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/portal"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/internal/rbac"
	"github.com/titancore/titancore/internal/routing"
	"github.com/titancore/titancore/internal/ssl"
	"github.com/titancore/titancore/internal/telegram"
	"github.com/titancore/titancore/internal/tunnels"
	"github.com/titancore/titancore/internal/users"
	"github.com/titancore/titancore/internal/wallet"
	"github.com/titancore/titancore/internal/webhooks"
	"golang.org/x/net/websocket"
)

func setupTestHTTP(t *testing.T, panelPath string) (http.Handler, db.Store) {
	t.Helper()
	ctx := context.Background()
	mr := miniredis.RunT(t)
	cs, err := cache.NewRedisStore(ctx, mr.Addr(), "")
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	ds := db.NewMemoryStore()
	cfg := config.Config{
		PanelPath:        panelPath,
		PublicURL:        "https://panel.example.com",
		WebAuthnRPID:     "panel.example.com",
		WebAuthnOrigins:  []string{"https://panel.example.com"},
		InitUser:         "super",
		InitPass:         "SuperPass!2026",
		BruteMaxAttempts: 5,
		BruteLockMinutes: 15,
	}
	authSvc, err := auth.NewService(ctx, ds, cs, cfg)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	if err := authSvc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	ca, err := nodes.LoadOrCreateCA(ctx, ds, authSvc.MasterKey())
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	localAgent := nodes.NewAgentServer("local", t.TempDir(), nil)
	hub, err := nodes.NewHub(ds, ca, localAgent)
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	nodesSvc := nodes.NewService(ds, hub, ca, authSvc.MasterKey())
	routingSvc := routing.NewService(ds, hub, authSvc.MasterKey())
	_ = routingSvc.SeedDefaultAddressLists(ctx)
	tunnelsSvc := tunnels.NewService(ds, hub)
	usersSvc := users.NewService(ds, hub, authSvc, authSvc.MasterKey())
	walletSvc := wallet.NewService(ds, func(c context.Context, adminID uuid.UUID) {
		_, _ = usersSvc.AutoResumeResellerUsers(c, adminID)
	})
	netwatchEng := monitoring.NewNetwatchEngine(ds, hub, tunnelsSvc)
	sysLogBuf := monitoring.NewSystemLogBuffer(200)
	sysLogBuf.Add("INFO", "test server started")
	monSvc := monitoring.NewService(ds, hub, walletSvc, netwatchEng, sysLogBuf)
	sslSvc := ssl.NewService(ds, authSvc.MasterKey())
	tgSvc := telegram.NewService(ds, authSvc.MasterKey(), usersSvc, walletSvc)
	whSvc := webhooks.NewService(ds, authSvc.MasterKey())
	whSvc.SetAllowLocalForTest(true)
	bakSvc := backup.NewService(ds)
	upSvc := backup.NewUpdaterService(ds)
	rbacSvc := rbac.NewService(ds)
	auditLog := audit.NewLogger(ds)
	return New(ds, cs, authSvc, rbacSvc, nodesSvc, routingSvc, tunnelsSvc, usersSvc, walletSvc, monSvc, sslSvc, tgSvc, whSvc, bakSvc, upSvc, auditLog, []byte("test-portal-hmac-secret-32bytes!")), ds
}

func doReq(h http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSecretPanelPathMiddleware(t *testing.T) {
	h, _ := setupTestHTTP(t, "/tc-secret")

	// /healthz always reachable
	if res := doReq(h, http.MethodGet, "/healthz", "", nil); res.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", res.Code)
	}
	// Root /api/v1/auth/login without secret path must return 404
	if res := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "super", "password": "SuperPass!2026"}); res.Code != http.StatusNotFound {
		t.Fatalf("expected 404 without secret path, got %d", res.Code)
	}
	// With secret path succeeds
	if res := doReq(h, http.MethodPost, "/tc-secret/api/v1/auth/login", "", map[string]string{"username": "super", "password": "SuperPass!2026"}); res.Code != http.StatusOK {
		t.Fatalf("expected 200 with secret path, got %d: %s", res.Code, res.Body.String())
	}
}

func TestTenantIsolationHTTP404AndRBAC(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")

	// 1. Login as Super Admin
	loginRec := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super",
		"password": "SuperPass!2026",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("super login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var superResp auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &superResp)

	// 2. Create two Reseller accounts
	resellerRole, err := ds.GetRoleByName(context.Background(), "Reseller")
	if err != nil {
		t.Fatalf("GetRoleByName: %v", err)
	}
	for _, uname := range []string{"res_a", "res_b"} {
		rec := doReq(h, http.MethodPost, "/api/v1/admins", superResp.Token, map[string]any{
			"username":        uname,
			"password":        "Reseller!2026",
			"role_id":         resellerRole.ID,
			"username_prefix": uname + "_",
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s failed: %d %s", uname, rec.Code, rec.Body.String())
		}
	}

	// Login as res_a and res_b
	var resA, resB auth.LoginResult
	rA := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "res_a", "password": "Reseller!2026"})
	_ = json.Unmarshal(rA.Body.Bytes(), &resA)
	rB := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "res_b", "password": "Reseller!2026"})
	_ = json.Unmarshal(rB.Body.Bytes(), &resB)

	// res_b creates an API key
	keyRec := doReq(h, http.MethodPost, "/api/v1/api-keys", resB.Token, map[string]any{"name": "b-bot"})
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", keyRec.Code, keyRec.Body.String())
	}
	var keyBody struct {
		APIKey db.APIKey `json:"api_key"`
		Secret string    `json:"secret"`
	}
	_ = json.Unmarshal(keyRec.Body.Bytes(), &keyBody)

	// res_a attempting to access res_b's admin record or API key MUST receive 404 (not 403)
	if crossAdmin := doReq(h, http.MethodGet, "/api/v1/admins/"+resB.Admin.ID.String(), resA.Token, nil); crossAdmin.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant admin read, got %d", crossAdmin.Code)
	}
	if crossKey := doReq(h, http.MethodGet, "/api/v1/api-keys/"+keyBody.APIKey.ID.String(), resA.Token, nil); crossKey.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant API key read, got %d", crossKey.Code)
	}

	// res_a attempting to create an admin (no super admin) gets 403
	if forbidden := doReq(h, http.MethodPost, "/api/v1/admins", resA.Token, map[string]any{"username": "x", "password": "Password!1", "role_id": resellerRole.ID}); forbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-super creating admin, got %d", forbidden.Code)
	}

	// Authenticate using res_b's scoped API key
	meWithKey := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meWithKey.Header.Set("X-API-Key", keyBody.Secret)
	recKey := httptest.NewRecorder()
	h.ServeHTTP(recKey, meWithKey)
	if recKey.Code != http.StatusOK {
		t.Fatalf("expected 200 using scoped API key, got %d: %s", recKey.Code, recKey.Body.String())
	}
}

func TestNodesAndProtocolsHTTPEndpoints(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")

	loginRec := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super",
		"password": "SuperPass!2026",
	})
	var superResp auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &superResp)

	// Create 2 local nodes
	c1 := doReq(h, http.MethodPost, "/api/v1/nodes", superResp.Token, map[string]any{
		"name": "Local-IR", "host": "127.0.0.1", "is_local": true,
	})
	if c1.Code != http.StatusCreated {
		t.Fatalf("create node 1 failed: %d %s", c1.Code, c1.Body.String())
	}
	var n1 db.Node
	_ = json.Unmarshal(c1.Body.Bytes(), &n1)

	c2 := doReq(h, http.MethodPost, "/api/v1/nodes", superResp.Token, map[string]any{
		"name": "Target-Migration", "host": "127.0.0.2", "is_local": true,
	})
	var n2 db.Node
	_ = json.Unmarshal(c2.Body.Bytes(), &n2)

	// Bootstrap local node
	boot := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/bootstrap", superResp.Token, nil)
	if boot.Code != http.StatusOK {
		t.Fatalf("bootstrap failed: %d %s", boot.Code, boot.Body.String())
	}

	// Configure AmneziaWG + OpenVPN
	awgCfg := protocols.DefaultAWGConfig()
	awgCfg.Enabled = true
	pAWG := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/protocols/awg", superResp.Token, map[string]any{
		"action": "install", "config": awgCfg,
	})
	if pAWG.Code != http.StatusOK {
		t.Fatalf("configure awg failed: %d %s", pAWG.Code, pAWG.Body.String())
	}

	// Node Doctor & Kernel BBR
	doc := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/doctor", superResp.Token, nil)
	if doc.Code != http.StatusOK {
		t.Fatalf("doctor failed: %d %s", doc.Code, doc.Body.String())
	}
	bbr := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/kernel", superResp.Token, map[string]any{
		"bbr_profile": "turbo", "qos_mode": "cake", "interface": "eth0",
	})
	if bbr.Code != http.StatusOK {
		t.Fatalf("kernel profile failed: %d %s", bbr.Code, bbr.Body.String())
	}

	// Assign user slot and verify Safe Delete enforces migration
	_ = ds.AssignUserSlot(context.Background(), n1.ID, "user_1")
	delBlocked := doReq(h, http.MethodDelete, "/api/v1/nodes/"+n1.ID.String(), superResp.Token, nil)
	if delBlocked.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict when deleting node with users without migrate_to, got %d", delBlocked.Code)
	}
	delMigrated := doReq(h, http.MethodDelete, "/api/v1/nodes/"+n1.ID.String()+"?migrate_to="+n2.ID.String(), superResp.Token, nil)
	if delMigrated.Code != http.StatusOK {
		t.Fatalf("expected 200 on safe delete with migration, got %d %s", delMigrated.Code, delMigrated.Body.String())
	}
}

func TestRoutingOutboundsAndVisualMapEndpoints(t *testing.T) {
	h, _ := setupTestHTTP(t, "/")
	loginRec := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	})
	var superResp auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &superResp)

	c1 := doReq(h, http.MethodPost, "/api/v1/nodes", superResp.Token, map[string]any{
		"name": "Local-Router", "host": "127.0.0.1", "is_local": true,
	})
	var n1 db.Node
	_ = json.Unmarshal(c1.Body.Bytes(), &n1)

	// Add OVPN outbound & VLESS proxy outbound
	obOVPN := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/outbounds", superResp.Token, map[string]any{
		"kind": "ovpn", "name": "DE-OVPN", "raw_config": "client\nremote 8.8.8.8 1194 udp\nscript-security 2\nup /evil\n",
		"username": "u", "password": "p", "kill_switch": true,
	})
	if obOVPN.Code != http.StatusCreated {
		t.Fatalf("create ovpn outbound failed: %d %s", obOVPN.Code, obOVPN.Body.String())
	}
	var o1 db.Outbound
	_ = json.Unmarshal(obOVPN.Body.Bytes(), &o1)

	obProxy := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/outbounds", superResp.Token, map[string]any{
		"kind": "proxy_uri", "raw_config": "vless://11111111-1111-1111-1111-111111111111@de.ex.com:443#[DE]-Proxy",
		"chain_outbound_id": o1.ID,
	})
	if obProxy.Code != http.StatusCreated {
		t.Fatalf("create proxy outbound failed: %d %s", obProxy.Code, obProxy.Body.String())
	}
	var o2 db.Outbound
	_ = json.Unmarshal(obProxy.Body.Bytes(), &o2)

	// Cycle o1 -> o2 must return 409 Conflict
	cyc := doReq(h, http.MethodPatch, "/api/v1/outbounds/"+o1.ID.String()+"/chain", superResp.Token, map[string]any{
		"chain_outbound_id": o2.ID,
	})
	if cyc.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on cycle, got %d", cyc.Code)
	}

	// Visual Map, JSON Inspector, and Apply Routing
	vmap := doReq(h, http.MethodGet, "/api/v1/nodes/"+n1.ID.String()+"/route/map", superResp.Token, nil)
	if vmap.Code != http.StatusOK {
		t.Fatalf("visual map failed: %d", vmap.Code)
	}
	ins := doReq(h, http.MethodGet, "/api/v1/nodes/"+n1.ID.String()+"/route/json", superResp.Token, nil)
	if ins.Code != http.StatusOK {
		t.Fatalf("json inspector failed: %d", ins.Code)
	}
	app := doReq(h, http.MethodPost, "/api/v1/nodes/"+n1.ID.String()+"/route/apply", superResp.Token, nil)
	if app.Code != http.StatusOK {
		t.Fatalf("apply routing failed: %d %s", app.Code, app.Body.String())
	}
}

func TestUserLifecycleAndTenant404Isolation(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")
	loginRec := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	})
	var superResp auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &superResp)

	n1 := &db.Node{Name: "Node-Users", Host: "127.0.0.1", IsLocal: true}
	_ = ds.CreateNode(context.Background(), n1)

	resRole, _ := ds.GetRoleByName(context.Background(), "Reseller")
	_ = doReq(h, http.MethodPost, "/api/v1/admins", superResp.Token, map[string]any{
		"username": "r1", "password": "Password!1", "role_id": resRole.ID, "username_prefix": "r1_",
	})
	_ = doReq(h, http.MethodPost, "/api/v1/admins", superResp.Token, map[string]any{
		"username": "r2", "password": "Password!1", "role_id": resRole.ID, "username_prefix": "r2_",
	})

	var res1, res2 auth.LoginResult
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "r1", "password": "Password!1"}).Body.Bytes(), &res1)
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "r2", "password": "Password!1"}).Body.Bytes(), &res2)

	uRec := doReq(h, http.MethodPost, "/api/v1/users", res1.Token, map[string]any{
		"username": "r1_client1", "quota_gb": 20, "duration_days": 30, "conn_limit": 2,
		"speed_limit_mbps": 15, "burst_limit_mbps": 30, "burst_time_sec": 10,
		"bindings": []map[string]any{{"node_id": n1.ID, "is_primary": true, "protocols": []string{"wg", "awg", "openvpn"}}},
	})
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var u1 db.User
	_ = json.Unmarshal(uRec.Body.Bytes(), &u1)

	// r2 accessing r1's user MUST receive 404 (not 403)
	if cross := doReq(h, http.MethodGet, "/api/v1/users/"+u1.ID.String(), res2.Token, nil); cross.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant user access, got %d", cross.Code)
	}

	// Atomic revoke changes sub_token
	rev := doReq(h, http.MethodPost, "/api/v1/users/"+u1.ID.String()+"/revoke", res1.Token, nil)
	if rev.Code != http.StatusOK {
		t.Fatalf("atomic revoke failed: %d %s", rev.Code, rev.Body.String())
	}
	var uRev db.User
	_ = json.Unmarshal(rev.Body.Bytes(), &uRev)
	if uRev.SubToken == u1.SubToken {
		t.Fatalf("expected new sub_token after atomic revoke")
	}
}

func TestIsolatedPortalIntegrationAndPasswordLockout(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")
	masterSrv := httptest.NewServer(h)
	defer masterSrv.Close()

	loginRec := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	})
	var superResp auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &superResp)

	n1 := &db.Node{Name: "Portal-DE", Host: "198.51.100.99", IsLocal: true}
	_ = ds.CreateNode(context.Background(), n1)
	resRole, _ := ds.GetRoleByName(context.Background(), "Reseller")
	rRes := doReq(h, http.MethodPost, "/api/v1/admins", superResp.Token, map[string]any{
		"username": "wl_admin", "password": "Password!1", "role_id": resRole.ID,
		"brand_name": "CyberShield", "support_text": "Support", "support_url": "https://t.me/cybershield",
	})
	var wlAdmin db.Admin
	_ = json.Unmarshal(rRes.Body.Bytes(), &wlAdmin)
	var wlLogin auth.LoginResult
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "wl_admin", "password": "Password!1"}).Body.Bytes(), &wlLogin)

	uRec := doReq(h, http.MethodPost, "/api/v1/users", wlLogin.Token, map[string]any{
		"username": "vip_portal", "download_password": "abcd1234", "quota_gb": 10, "duration_days": 30,
		"bindings": []map[string]any{{"node_id": n1.ID, "is_primary": true, "protocols": []string{"wg", "openvpn"}}},
	})
	var u db.User
	_ = json.Unmarshal(uRec.Body.Bytes(), &u)

	// Isolated portal talking to Master exclusively over HMAC
	portalSrv := portal.NewServer(portal.NewMasterClient(masterSrv.URL, []byte("test-portal-hmac-secret-32bytes!")))

	// Browser UA gets white-label CyberShield portal
	bReq := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	bReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0")
	bRec := httptest.NewRecorder()
	portalSrv.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK || !bytes.Contains(bRec.Body.Bytes(), []byte("CyberShield")) {
		t.Fatalf("expected CyberShield portal HTML, got %d", bRec.Code)
	}

	// Clash UA gets YAML + Subscription-Userinfo header
	cReq := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	cReq.Header.Set("User-Agent", "clash-verge/1.7")
	cRec := httptest.NewRecorder()
	portalSrv.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusOK || cRec.Header().Get("Subscription-Userinfo") == "" || !bytes.Contains(cRec.Body.Bytes(), []byte("proxies:")) {
		t.Fatalf("expected Clash YAML + Subscription-Userinfo, got %d headers=%v", cRec.Code, cRec.Header())
	}

	// 5 failed download password attempts trigger 5m link lock (429)
	for i := 1; i <= 5; i++ {
		dReq := httptest.NewRequest(http.MethodPost, "/sub/"+u.SubToken+"/api/download", bytes.NewBufferString(`{"kind":"zip","password":"wrong"}`))
		dReq.RemoteAddr = "198.51.100.55:1234"
		dRec := httptest.NewRecorder()
		portalSrv.ServeHTTP(dRec, dReq)
		if i < 5 && dRec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, dRec.Code)
		}
	}
	lockedReq := httptest.NewRequest(http.MethodPost, "/sub/"+u.SubToken+"/api/download", bytes.NewBufferString(`{"kind":"zip","password":"abcd1234"}`))
	lockedReq.RemoteAddr = "198.51.100.55:1234"
	lockedRec := httptest.NewRecorder()
	portalSrv.ServeHTTP(lockedRec, lockedReq)
	if lockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 link lock after 5 failed password attempts, got %d", lockedRec.Code)
	}
}

func TestTunnelsAPIFailoverRotationAndOrphanWarning(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")

	loginRec := doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var superResp auth.LoginResult
	_ = json.Unmarshal(loginRec.Body.Bytes(), &superResp)
	token := superResp.Token

	entryNode := &db.Node{Name: "iran-entry", Host: "10.10.1.1", IPv6: "2001:db8:1::1", IsLocal: true, Status: "online"}
	if err := ds.CreateNode(context.Background(), entryNode); err != nil {
		t.Fatalf("create entry node: %v", err)
	}
	exitNode := &db.Node{Name: "de-exit", Host: "10.10.2.1", IPv6: "2001:db8:2::1", IsLocal: true, Status: "online"}
	if err := ds.CreateNode(context.Background(), exitNode); err != nil {
		t.Fatalf("create exit node: %v", err)
	}

	// Create backup tunnel first.
	backupRec := doReq(h, http.MethodPost, "/api/v1/tunnels", token, map[string]any{
		"name":          "backup-gre",
		"method":        "gre",
		"entry_node_id": entryNode.ID.String(),
		"exit_node_id":  exitNode.ID.String(),
		"mode":          "normal",
	})
	if backupRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating backup tunnel, got %d: %s", backupRec.Code, backupRec.Body.String())
	}
	var backupResp struct {
		Tunnel struct {
			ID string `json:"id"`
		} `json:"tunnel"`
	}
	if err := json.Unmarshal(backupRec.Body.Bytes(), &backupResp); err != nil {
		t.Fatalf("decode backup tunnel response: %v", err)
	}

	// Create primary tunnel pointing to backup tunnel.
	primaryRec := doReq(h, http.MethodPost, "/api/v1/tunnels", token, map[string]any{
		"name":             "primary-awg",
		"method":           "amneziawg",
		"entry_node_id":    entryNode.ID.String(),
		"exit_node_id":     exitNode.ID.String(),
		"mode":             "reverse",
		"use_ipv6":         true,
		"iran_direct":      true,
		"rotate_interval":  "6h",
		"backup_tunnel_id": backupResp.Tunnel.ID,
	})
	if primaryRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating primary tunnel, got %d: %s", primaryRec.Code, primaryRec.Body.String())
	}
	var primaryResp struct {
		Tunnel struct {
			ID string `json:"id"`
		} `json:"tunnel"`
		Steps []any `json:"steps"`
	}
	if err := json.Unmarshal(primaryRec.Body.Bytes(), &primaryResp); err != nil {
		t.Fatalf("decode primary tunnel response: %v", err)
	}
	if len(primaryResp.Steps) == 0 {
		t.Fatalf("expected non-empty setup steps")
	}

	// Rotate signature and port.
	rotRec := doReq(h, http.MethodPost, "/api/v1/tunnels/"+primaryResp.Tunnel.ID+"/rotate", token, nil)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("expected 200 rotating tunnel, got %d: %s", rotRec.Code, rotRec.Body.String())
	}

	// Run health check.
	hcRec := doReq(h, http.MethodPost, "/api/v1/tunnels/health-check", token, nil)
	if hcRec.Code != http.StatusOK {
		t.Fatalf("expected 200 health-check, got %d: %s", hcRec.Code, hcRec.Body.String())
	}

	// Bind entryNode route to primary tunnel to trigger orphan warning on deactivation.
	tunUUID := uuid.MustParse(primaryResp.Tunnel.ID)
	if err := ds.UpsertNodeRoute(context.Background(), &db.NodeRoute{
		NodeID:   entryNode.ID,
		ExitType: "tunnel",
		TunnelID: &tunUUID,
	}); err != nil {
		t.Fatalf("upsert node route: %v", err)
	}

	// Deactivate without force -> 409 orphan_warning.
	deactRec := doReq(h, http.MethodPost, "/api/v1/tunnels/"+primaryResp.Tunnel.ID+"/deactivate", token, nil)
	if deactRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 orphan_warning on deactivate without force, got %d: %s", deactRec.Code, deactRec.Body.String())
	}
	var orphanBody struct {
		OrphanWarning    bool     `json:"orphan_warning"`
		ReferencingNodes []string `json:"referencing_nodes"`
	}
	if err := json.Unmarshal(deactRec.Body.Bytes(), &orphanBody); err != nil {
		t.Fatalf("decode orphan warning: %v", err)
	}
	if !orphanBody.OrphanWarning || len(orphanBody.ReferencingNodes) != 1 {
		t.Fatalf("unexpected orphan warning payload: %+v", orphanBody)
	}

	// Delete with force=true -> 200.
	delRec := doReq(h, http.MethodDelete, "/api/v1/tunnels/"+primaryResp.Tunnel.ID+"?force=true", token, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 forced delete, got %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestWalletTopUpPurchaseAndAnnouncementsAPI(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")
	var superResp auth.LoginResult
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	}).Body.Bytes(), &superResp)

	resRole, _ := ds.GetRoleByName(context.Background(), "Reseller")
	_ = doReq(h, http.MethodPost, "/api/v1/admins", superResp.Token, map[string]any{
		"username": "res_w", "password": "Password!1", "role_id": resRole.ID, "price_per_gb": 2.0,
	})
	var resResp auth.LoginResult
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "res_w", "password": "Password!1",
	}).Body.Bytes(), &resResp)

	// Top-up request -> approve -> purchase 5 GiB -> ledger & announcements
	topReq := doReq(h, http.MethodPost, "/api/v1/wallet/topup-requests", resResp.Token, map[string]any{
		"amount": 20.0, "tx_ref": "TRX-77", "note": "USDT TRC20",
	})
	if topReq.Code != http.StatusCreated {
		t.Fatalf("expected 201 topup request, got %d: %s", topReq.Code, topReq.Body.String())
	}
	var reqTx db.WalletTransaction
	_ = json.Unmarshal(topReq.Body.Bytes(), &reqTx)

	appRec := doReq(h, http.MethodPost, "/api/v1/wallet/topup-requests/"+reqTx.ID.String()+"/approve", superResp.Token, map[string]string{"admin_note": "ok"})
	if appRec.Code != http.StatusOK {
		t.Fatalf("expected 200 approve, got %d: %s", appRec.Code, appRec.Body.String())
	}
	// Second approve -> 409 Conflict
	if dup := doReq(h, http.MethodPost, "/api/v1/wallet/topup-requests/"+reqTx.ID.String()+"/approve", superResp.Token, nil); dup.Code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate approve, got %d", dup.Code)
	}

	buyRec := doReq(h, http.MethodPost, "/api/v1/wallet/purchase-quota", resResp.Token, map[string]any{"quota_gb": 5, "note": "5G pack"})
	if buyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 quota purchase, got %d: %s", buyRec.Code, buyRec.Body.String())
	}
	var buyTx db.WalletTransaction
	_ = json.Unmarshal(buyRec.Body.Bytes(), &buyTx)
	if buyTx.BalanceAfter != 10.0 || buyTx.QuotaAfter != 5*1024*1024*1024 {
		t.Fatalf("unexpected wallet after 5G purchase: %+v", buyTx)
	}

	annRec := doReq(h, http.MethodPost, "/api/v1/announcements", superResp.Token, map[string]any{
		"title": "Maintenance", "body": "DE-1 upgrade", "severity": "warning", "is_pinned": true,
	})
	if annRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 announcement, got %d", annRec.Code)
	}
	dashRec := doReq(h, http.MethodGet, "/api/v1/monitoring/dashboard", resResp.Token, nil)
	if dashRec.Code != http.StatusOK || !bytes.Contains(dashRec.Body.Bytes(), []byte("Maintenance")) {
		t.Fatalf("expected dashboard snapshot with announcement, got %d", dashRec.Code)
	}
}

func TestWebSocketResourcesAndLiveTorch(t *testing.T) {
	h, ds := setupTestHTTP(t, "/")
	ts := httptest.NewServer(h)
	defer ts.Close()

	var superResp auth.LoginResult
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	}).Body.Bytes(), &superResp)

	n1 := &db.Node{Name: "ws-local", Host: "127.0.0.1", IsLocal: true, Status: "online"}
	_ = ds.CreateNode(context.Background(), n1)

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 1. Live Resources WebSocket stream
	resConn, err := websocket.Dial(wsBase+"/api/v1/ws/resources?token="+superResp.Token, "", ts.URL)
	if err != nil {
		t.Fatalf("ws resources dial failed: %v", err)
	}
	_ = resConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var resFrame struct {
		Nodes []monitoring.NodeLiveResource `json:"nodes"`
	}
	if err := websocket.JSON.Receive(resConn, &resFrame); err != nil {
		t.Fatalf("ws resources receive failed: %v", err)
	}
	_ = resConn.Close()
	if len(resFrame.Nodes) != 1 || resFrame.Nodes[0].NodeName != "ws-local" || resFrame.Nodes[0].RAMTotalMB == 0 {
		t.Fatalf("unexpected live resources WS frame: %+v", resFrame)
	}

	// 2. Live Torch ephemeral WebSocket stream
	torchConn, err := websocket.Dial(wsBase+"/api/v1/ws/torch?node_id="+n1.ID.String()+"&token="+superResp.Token, "", ts.URL)
	if err != nil {
		t.Fatalf("ws torch dial failed: %v", err)
	}
	_ = torchConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var torchFrame monitoring.TorchSnapshot
	if err := websocket.JSON.Receive(torchConn, &torchFrame); err != nil {
		t.Fatalf("ws torch receive failed: %v", err)
	}
	_ = torchConn.Close()
	if torchFrame.NodeID != n1.ID.String() || len(torchFrame.Flows) == 0 {
		t.Fatalf("unexpected live torch WS frame: %+v", torchFrame)
	}

	// 3. 4-Tab Logs endpoints (System + Remote Node + Connections)
	if sysRec := doReq(h, http.MethodGet, "/api/v1/logs/system?level=INFO", superResp.Token, nil); sysRec.Code != http.StatusOK {
		t.Fatalf("expected 200 system logs, got %d", sysRec.Code)
	}
	if nodeLogRec := doReq(h, http.MethodGet, "/api/v1/logs/nodes/"+n1.ID.String()+"?service=titancore-agent", superResp.Token, nil); nodeLogRec.Code != http.StatusOK {
		t.Fatalf("expected 200 remote node logs, got %d", nodeLogRec.Code)
	}
	if connLogRec := doReq(h, http.MethodGet, "/api/v1/logs/connections", superResp.Token, nil); connLogRec.Code != http.StatusOK {
		t.Fatalf("expected 200 connection logs, got %d", connLogRec.Code)
	}
}

func TestPhase8OpenAPISSLWebhooksBackupAndUpdater(t *testing.T) {
	h, _ := setupTestHTTP(t, "/")
	var superResp auth.LoginResult
	_ = json.Unmarshal(doReq(h, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "super", "password": "SuperPass!2026",
	}).Body.Bytes(), &superResp)
	tok := superResp.Token

	// 1. OpenAPI JSON + interactive docs
	specRec := doReq(h, http.MethodGet, "/api/openapi.json", "", nil)
	if specRec.Code != http.StatusOK || !bytes.Contains(specRec.Body.Bytes(), []byte(`"openapi":"3.1.0"`)) {
		t.Fatalf("expected valid OpenAPI 3.1 JSON, got %d", specRec.Code)
	}
	docsRec := doReq(h, http.MethodGet, "/api-docs", "", nil)
	if docsRec.Code != http.StatusOK || !bytes.Contains(docsRec.Body.Bytes(), []byte("TitanCore REST API Explorer")) {
		t.Fatalf("expected /api-docs HTML, got %d", docsRec.Code)
	}

	// 2. SSL Domain + Issue + HTTP-01 challenge endpoint + default switcher
	domRec := doReq(h, http.MethodPost, "/api/v1/ssl/domains", tok, map[string]any{
		"domain": "sub.titan.local.io", "purpose": "shared_sub", "auto_renew": true,
	})
	if domRec.Code != http.StatusCreated {
		t.Fatalf("add domain failed: %d %s", domRec.Code, domRec.Body.String())
	}
	var dom db.DomainSSL
	_ = json.Unmarshal(domRec.Body.Bytes(), &dom)
	issRec := doReq(h, http.MethodPost, "/api/v1/ssl/domains/"+dom.ID.String()+"/issue", tok, nil)
	if issRec.Code != http.StatusOK {
		t.Fatalf("issue SSL failed: %d %s", issRec.Code, issRec.Body.String())
	}
	chalRec := doReq(h, http.MethodGet, "/.well-known/acme-challenge/titancore-http01-sub.titan.local.io", "", nil)
	if chalRec.Code != http.StatusOK || chalRec.Body.String() != "titancore-keyauth" {
		t.Fatalf("expected ACME challenge response, got %d %s", chalRec.Code, chalRec.Body.String())
	}

	// 3. Telegram config save & summary
	tgRec := doReq(h, http.MethodPut, "/api/v1/telegram/config", tok, map[string]any{
		"enabled": true, "bot_token": "999:ABC", "allowed_chat_ids": []int64{12345}, "use_outbound_proxy": true,
	})
	if tgRec.Code != http.StatusOK || !bytes.Contains(tgRec.Body.Bytes(), []byte(`"has_token":true`)) {
		t.Fatalf("telegram config failed: %d %s", tgRec.Code, tgRec.Body.String())
	}

	// 4. Outgoing Webhook + Test Delivery
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()
	whRec := doReq(h, http.MethodPost, "/api/v1/webhooks", tok, map[string]any{
		"name": "SalesBot", "url": whSrv.URL, "secret": "s1", "events": []string{"user.created"},
	})
	if whRec.Code != http.StatusCreated {
		t.Fatalf("create webhook failed: %d %s", whRec.Code, whRec.Body.String())
	}
	var wh db.WebhookEndpoint
	_ = json.Unmarshal(whRec.Body.Bytes(), &wh)
	if tst := doReq(h, http.MethodPost, "/api/v1/webhooks/"+wh.ID.String()+"/test", tok, nil); tst.Code != http.StatusOK {
		t.Fatalf("webhook test delivery failed: %d %s", tst.Code, tst.Body.String())
	}

	// 5. Backup Download -> Settings Export -> Jalali Purge Preview -> 1-Click Updater
	bakRec := doReq(h, http.MethodGet, "/api/v1/backup/download", tok, nil)
	if bakRec.Code != http.StatusOK || bakRec.Body.Len() < 50 {
		t.Fatalf("backup download failed: %d", bakRec.Code)
	}
	if setRec := doReq(h, http.MethodGet, "/api/v1/settings/export", tok, nil); setRec.Code != http.StatusOK {
		t.Fatalf("settings export failed: %d", setRec.Code)
	}
	if prevRec := doReq(h, http.MethodPost, "/api/v1/maintenance/purge/preview", tok, map[string]string{
		"start_jalali": "1403/01/01", "end_jalali": "1403/12/29",
	}); prevRec.Code != http.StatusOK {
		t.Fatalf("jalali purge preview failed: %d %s", prevRec.Code, prevRec.Body.String())
	}
	if upRec := doReq(h, http.MethodPost, "/api/v1/updater/run", tok, map[string]string{"channel": "stable"}); upRec.Code != http.StatusOK {
		t.Fatalf("updater run failed: %d %s", upRec.Code, upRec.Body.String())
	}
}
