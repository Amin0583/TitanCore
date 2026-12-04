package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"golang.org/x/net/websocket"
)

func (s *Server) handleMonitoringDashboard(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	payload, err := s.monitoring.DashboardSnapshot(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleMonitoringResources(w http.ResponseWriter, r *http.Request) {
	items, err := s.monitoring.CollectNodeResources(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "unix_ms": time.Now().UTC().UnixMilli()})
}

// handleWSResources streams Multi-Node Live Resources every 1 second while open.
func (s *Server) handleWSResources(w http.ResponseWriter, r *http.Request) {
	wsSrv := websocket.Server{
		Handshake: func(_ *websocket.Config, _ *http.Request) error { return nil },
		Handler: func(conn *websocket.Conn) {
			defer conn.Close()
			ctx := conn.Request().Context()
			sendOnce := func() error {
				items, err := s.monitoring.CollectNodeResources(ctx)
				if err != nil {
					return err
				}
				return websocket.JSON.Send(conn, map[string]any{
					"unix_ms": time.Now().UTC().UnixMilli(),
					"nodes":   items,
				})
			}
			if err := sendOnce(); err != nil {
				return
			}
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := sendOnce(); err != nil {
						return
					}
				}
			}
		},
	}
	wsSrv.ServeHTTP(w, r)
}

func (s *Server) handleLiveTorchSnapshot(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(r.URL.Query().Get("node_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "valid node_id query parameter is required")
		return
	}
	filterIP := strings.TrimSpace(r.URL.Query().Get("filter_ip"))
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	snap, err := s.monitoring.SampleLiveTorch(r.Context(), nodeID, filterIP, limit)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// handleWSTorch streams strictly ephemeral Live Torch flow snapshots ONLY while open (zero logging/disk writes).
func (s *Server) handleWSTorch(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(r.URL.Query().Get("node_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "valid node_id query parameter is required")
		return
	}
	filterIP := strings.TrimSpace(r.URL.Query().Get("filter_ip"))
	wsSrv := websocket.Server{
		Handshake: func(_ *websocket.Config, _ *http.Request) error { return nil },
		Handler: func(conn *websocket.Conn) {
			defer conn.Close()
			ctx := conn.Request().Context()
			sendOnce := func() error {
				snap, err := s.monitoring.SampleLiveTorch(ctx, nodeID, filterIP, 50)
				if err != nil {
					return err
				}
				return websocket.JSON.Send(conn, snap)
			}
			if err := sendOnce(); err != nil {
				return
			}
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := sendOnce(); err != nil {
						return
					}
				}
			}
		},
	}
	wsSrv.ServeHTTP(w, r)
}

// Netwatch handlers
func (s *Server) handleListNetwatch(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListNetwatchRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"alerts": s.monitoring.Netwatch.RecentAlerts(),
	})
}

func (s *Server) handleCreateNetwatch(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var rule db.NetwatchRule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(rule.Name) == "" || strings.TrimSpace(rule.ProbeTarget) == "" {
		writeError(w, http.StatusBadRequest, "name and probe_target are required")
		return
	}
	if rule.IntervalSec <= 0 {
		rule.IntervalSec = 30
	}
	if rule.TimeoutMS <= 0 {
		rule.TimeoutMS = 2000
	}
	if rule.FailThreshold <= 0 {
		rule.FailThreshold = 3
	}
	if rule.ProbeType == "" {
		rule.ProbeType = "tcp"
	}
	if rule.TargetType == "" {
		rule.TargetType = "host"
	}
	if err := s.store.CreateNetwatchRule(r.Context(), &rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "netwatch.created", "netwatch_rule", rule.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"name": rule.Name})
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleUpdateNetwatch(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	cur, err := s.store.GetNetwatchRuleByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	var patch struct {
		Name           *string   `json:"name"`
		ProbeType      *string   `json:"probe_type"`
		ProbeTarget    *string   `json:"probe_target"`
		FailThreshold  *int      `json:"fail_threshold"`
		Actions        *[]string `json:"actions"`
		WebhookURL     *string   `json:"webhook_url"`
		BackupTargetID *string   `json:"backup_target_id"`
		IsEnabled      *bool     `json:"is_enabled"`
	}
	if err := decodeJSON(r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if patch.Name != nil {
		cur.Name = *patch.Name
	}
	if patch.ProbeType != nil {
		cur.ProbeType = *patch.ProbeType
	}
	if patch.ProbeTarget != nil {
		cur.ProbeTarget = *patch.ProbeTarget
	}
	if patch.FailThreshold != nil {
		cur.FailThreshold = *patch.FailThreshold
	}
	if patch.Actions != nil {
		cur.Actions = *patch.Actions
	}
	if patch.WebhookURL != nil {
		cur.WebhookURL = *patch.WebhookURL
	}
	if patch.BackupTargetID != nil {
		cur.BackupTargetID = *patch.BackupTargetID
	}
	if patch.IsEnabled != nil {
		cur.IsEnabled = *patch.IsEnabled
	}
	if err := s.store.UpdateNetwatchRule(r.Context(), cur); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteNetwatch(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.store.DeleteNetwatchRule(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "netwatch.deleted", "netwatch_rule", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleRunNetwatch(w http.ResponseWriter, r *http.Request) {
	items, alerts, err := s.monitoring.Netwatch.EvaluateAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "alerts": alerts})
}

// 4-Tab Logs endpoints (Tab 1 /audit-logs already exists; Tabs 2-4 below)
func (s *Server) handleListConnectionLogs(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	limit := 200
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	all, err := s.store.ListConnectionLogs(r.Context(), nil, limit*2)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if actor.IsSuper {
		if len(all) > limit {
			all = all[:limit]
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": all})
		return
	}
	// Tenant scope for resellers
	users, _ := s.store.ListUsers(r.Context(), &actor.ID)
	owned := map[uuid.UUID]struct{}{}
	for _, u := range users {
		owned[u.ID] = struct{}{}
	}
	var scoped []db.ConnectionLog
	for _, cl := range all {
		if _, ok := owned[cl.UserID]; ok {
			scoped = append(scoped, cl)
			if len(scoped) >= limit {
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": scoped})
}

func (s *Server) handleListSystemLogs(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	limit := 200
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	items := s.monitoring.SysLogs.List(level, limit)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleListRemoteNodeLogs(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	service := r.URL.Query().Get("service")
	level := r.URL.Query().Get("level")
	limit := 100
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	lines, err := s.monitoring.ListRemoteNodeLogs(r.Context(), nodeID, service, level, limit)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": lines})
}
