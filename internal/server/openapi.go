package server

import (
	"net/http"
)

func buildOpenAPISpec() map[string]any {
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "TitanCore Control Plane API",
			"version":     "1.0.0",
			"description": "Self-hosted Multi-Node VPN Panel API (WireGuard, AmneziaWG, OpenVPN, sing-box Outbounds, Inter-Node Tunnels, Reseller Wallet, Netwatch, SSL & Backups). Authenticate with `Authorization: Bearer <jwt>` or `X-API-Key: tc_...`.",
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"BearerAuth": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
				"APIKeyAuth": map[string]any{"type": "apiKey", "in": "header", "name": "X-API-Key"},
			},
		},
		"security": []map[string]any{{"BearerAuth": []any{}}, {"APIKeyAuth": []any{}}},
		"paths": map[string]any{
			"/healthz": map[string]any{
				"get": map[string]any{"summary": "Health check", "security": []any{}, "responses": map[string]any{"200": map[string]any{"description": "OK"}}},
			},
			"/api/v1/auth/login": map[string]any{
				"post": map[string]any{"summary": "Admin login (JWT / MFA)", "security": []any{}, "responses": map[string]any{"200": map[string]any{"description": "Token or MFA challenge"}}},
			},
			"/api/v1/users": map[string]any{
				"get":  map[string]any{"summary": "List tenant-scoped VPN users", "responses": map[string]any{"200": map[string]any{"description": "User list"}}},
				"post": map[string]any{"summary": "Create VPN user with Multi-Node/Protocol bindings", "responses": map[string]any{"201": map[string]any{"description": "Created user"}}},
			},
			"/api/v1/users/{id}": map[string]any{
				"get":    map[string]any{"summary": "Get user (404 across tenants)", "responses": map[string]any{"200": map[string]any{"description": "User details"}}},
				"patch":  map[string]any{"summary": "Update user with auto-rollback on node failure", "responses": map[string]any{"200": map[string]any{"description": "Updated"}}},
				"delete": map[string]any{"summary": "Delete user across bound nodes", "responses": map[string]any{"200": map[string]any{"description": "Deleted"}}},
			},
			"/api/v1/users/{id}/revoke": map[string]any{
				"post": map[string]any{"summary": "Atomic revoke (new WG/AWG keys, Sub token, OVPN pass)", "responses": map[string]any{"200": map[string]any{"description": "Revoked"}}},
			},
			"/api/v1/nodes": map[string]any{
				"get":  map[string]any{"summary": "List managed VPN nodes", "responses": map[string]any{"200": map[string]any{"description": "Nodes"}}},
				"post": map[string]any{"summary": "Add local or remote VPS node", "responses": map[string]any{"201": map[string]any{"description": "Node created"}}},
			},
			"/api/v1/tunnels": map[string]any{
				"get":  map[string]any{"summary": "List automated two-sided Inter-Node Tunnels", "responses": map[string]any{"200": map[string]any{"description": "Tunnels"}}},
				"post": map[string]any{"summary": "Provision two-sided Anti-DPI or GRE/IPIP tunnel", "responses": map[string]any{"201": map[string]any{"description": "Provisioned"}}},
			},
			"/api/v1/wallet/summary": map[string]any{
				"get": map[string]any{"summary": "Dual-account reseller wallet summary", "responses": map[string]any{"200": map[string]any{"description": "Summary"}}},
			},
			"/api/v1/wallet/purchase-quota": map[string]any{
				"post": map[string]any{"summary": "Convert currency balance to GiB quota atomically", "responses": map[string]any{"200": map[string]any{"description": "Ledger entry"}}},
			},
			"/api/v1/monitoring/dashboard": map[string]any{
				"get": map[string]any{"summary": "7-widget observability snapshot (Health, ISP, 31-Province map)", "responses": map[string]any{"200": map[string]any{"description": "Snapshot"}}},
			},
			"/api/v1/netwatch": map[string]any{
				"get":  map[string]any{"summary": "List Netwatch probe rules", "responses": map[string]any{"200": map[string]any{"description": "Rules"}}},
				"post": map[string]any{"summary": "Create Ping/TCP/HTTP Netwatch rule", "responses": map[string]any{"201": map[string]any{"description": "Created"}}},
			},
			"/api/v1/ssl/domains": map[string]any{
				"get":  map[string]any{"summary": "List Panel/Shared-Sub/Reseller-Sub SSL domains", "responses": map[string]any{"200": map[string]any{"description": "Domains"}}},
				"post": map[string]any{"summary": "Add SSL domain", "responses": map[string]any{"201": map[string]any{"description": "Created"}}},
			},
			"/api/v1/webhooks": map[string]any{
				"get":  map[string]any{"summary": "List outgoing webhook endpoints", "responses": map[string]any{"200": map[string]any{"description": "Webhooks"}}},
				"post": map[string]any{"summary": "Create HMAC-signed outgoing webhook", "responses": map[string]any{"201": map[string]any{"description": "Created"}}},
			},
			"/api/v1/backup/download": map[string]any{
				"get": map[string]any{"summary": "Download portable .tar.gz full backup", "responses": map[string]any{"200": map[string]any{"description": "tar.gz stream"}}},
			},
			"/api/v1/backup/restore": map[string]any{
				"post": map[string]any{"summary": "Restore full backup with automatic host IP rewrite", "responses": map[string]any{"200": map[string]any{"description": "Restore report"}}},
			},
		},
	}
}

func (s *Server) handleOpenAPIJSON(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, buildOpenAPISpec())
}

func (s *Server) handleAPIDocsHTML(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>TitanCore Interactive API Docs</title>
<style>
  body { margin:0; font-family: ui-sans-serif, system-ui, sans-serif; background:#040812; color:#E2E8F0; padding:24px; }
  .card { background:#0A1326; border:1px solid rgba(0,163,255,.35); border-radius:14px; padding:18px; margin-bottom:16px; }
  h1 { color:#00E5FF; margin:0 0 8px 0; font-size:22px; }
  code, pre, input { font-family: ui-monospace, SFMono-Regular, monospace; background:#040812; color:#00E5FF; border:1px solid rgba(0,163,255,.3); border-radius:8px; padding:6px 10px; }
  button { background:linear-gradient(90deg,#00A3FF,#00E5FF); color:#040812; font-weight:700; border:0; border-radius:8px; padding:8px 14px; cursor:pointer; }
  .ep { border-bottom:1px solid rgba(148,163,184,.2); padding:10px 0; display:flex; justify-content:space-between; gap:12px; align-items:center; }
  .m { color:#00E5FF; font-weight:700; min-width:72px; display:inline-block; }
</style>
</head>
<body>
  <div class="card">
    <h1>TitanCore REST API Explorer</h1>
    <p>OpenAPI 3.1 Specification: <a href="/api/openapi.json" style="color:#00E5FF">/api/openapi.json</a></p>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <input id="apiKey" placeholder="tc_... or Bearer JWT" style="min-width:300px" />
      <input id="tryPath" value="/api/v1/users" style="min-width:220px" />
      <button onclick="tryGet()">Try GET</button>
    </div>
    <pre id="out" style="margin-top:12px;overflow:auto;max-height:240px">Ready.</pre>
  </div>
  <div class="card" id="paths">Loading OpenAPI paths...</div>
  <script>
    const basePrefix = location.pathname.replace(/\/api-docs\/?$/, '');
    async function loadSpec() {
      const spec = await (await fetch(basePrefix + '/api/openapi.json')).json();
      const box = document.getElementById('paths');
      box.innerHTML = '';
      for (const [p, methods] of Object.entries(spec.paths || {})) {
        for (const [m, meta] of Object.entries(methods)) {
          const row = document.createElement('div');
          row.className = 'ep';
          row.innerHTML = '<div><span class="m">' + m.toUpperCase() + '</span><code>' + p + '</code></div><div style="color:#94A3B8;font-size:13px">' + (meta.summary || '') + '</div>';
          box.appendChild(row);
        }
      }
    }
    async function tryGet() {
      const k = document.getElementById('apiKey').value.trim();
      const p = document.getElementById('tryPath').value.trim();
      const headers = k.startsWith('tc_') ? {'X-API-Key': k} : (k ? {'Authorization': 'Bearer ' + k} : {});
      const r = await fetch(basePrefix + p, {headers});
      document.getElementById('out').textContent = 'HTTP ' + r.status + '\n' + await r.text();
    }
    loadSpec();
  </script>
</body>
</html>`))
}
