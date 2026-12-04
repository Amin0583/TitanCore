package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/protocols"
)

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	items, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Non-super admins only see nodes in their AllowedNodes allowlist if configured.
	if !actor.IsSuper && len(actor.AllowedNodes) > 0 {
		allow := make(map[string]bool, len(actor.AllowedNodes))
		for _, id := range actor.AllowedNodes {
			allow[id] = true
		}
		filtered := make([]db.Node, 0, len(items))
		for _, n := range items {
			if allow[n.ID.String()] || allow[n.Name] {
				filtered = append(filtered, n)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req nodes.CreateNodeInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	node, err := s.nodes.CreateNode(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "node.created", "node", node.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"name": node.Name, "host": node.Host})
	writeJSON(w, http.StatusCreated, node)
}

func (s *Server) handleBootstrapNode(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	node, steps, err := s.nodes.BootstrapNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "steps": steps, "node": node})
		return
	}
	s.audit.Record(r.Context(), actor, "node.bootstrapped", "node", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]any{"node": node, "steps": steps})
}

func (s *Server) handleNodeDoctor(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	report, err := s.nodes.RunDoctor(r.Context(), id)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleConfigureProtocol(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	proto := chi.URLParam(r, "proto")
	var req struct {
		Action string          `json:"action"` // install, start, stop, restart, uninstall, configure
		Config json.RawMessage `json:"config"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if req.Action == "" {
		req.Action = "configure"
	}
	node, resp, err := s.nodes.ConfigureProtocol(r.Context(), id, proto, req.Action, req.Config)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "response": resp})
		return
	}
	s.audit.Record(r.Context(), actor, "node.protocol_"+req.Action, "node", id.String(), clientIP(r), r.UserAgent(), map[string]string{"protocol": proto})
	writeJSON(w, http.StatusOK, map[string]any{"node": node, "response": resp})
}

func (s *Server) handleDetectMTU(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		TargetHost string `json:"target_host"`
	}
	_ = decodeJSON(r, &req)
	resp, err := s.nodes.DetectMTU(r.Context(), id, req.TargetHost)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGenerateAWGObfs(w http.ResponseWriter, _ *http.Request) {
	obfs, err := protocols.GenerateValidObfsParams()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, obfs)
}

func (s *Server) handleApplyKernelProfile(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		BBRProfile string `json:"bbr_profile"`
		QoSMode    string `json:"qos_mode"`
		Interface  string `json:"interface"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	node, resp, err := s.nodes.ApplyKernelProfile(r.Context(), id, req.BBRProfile, req.QoSMode, req.Interface)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "node.kernel_profile", "node", id.String(), clientIP(r), r.UserAgent(), req)
	writeJSON(w, http.StatusOK, map[string]any{"node": node, "response": resp})
}

func (s *Server) handleRebuildNode(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		NewHost        string `json:"new_host"`
		NewSSHPassword string `json:"new_ssh_password"`
	}
	_ = decodeJSON(r, &req)
	node, steps, err := s.nodes.RebuildNode(r.Context(), id, req.NewHost, req.NewSSHPassword)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "steps": steps})
		return
	}
	s.audit.Record(r.Context(), actor, "node.rebuilt", "node", id.String(), clientIP(r), r.UserAgent(), map[string]string{"new_host": node.Host})
	writeJSON(w, http.StatusOK, map[string]any{"node": node, "steps": steps})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var migrateTo *uuid.UUID
	if raw := r.URL.Query().Get("migrate_to"); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid migrate_to node id")
			return
		}
		migrateTo = &parsed
	}
	moved, err := s.nodes.SafeDeleteNode(r.Context(), id, migrateTo)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, nodes.ErrMigrationRequired) || errors.Is(err, nodes.ErrSameMigrationNode) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "node.deleted", "node", id.String(), clientIP(r), r.UserAgent(), map[string]int{"migrated_users": moved})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "migrated_users": moved})
}
