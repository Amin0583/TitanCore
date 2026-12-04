package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/rbac"
)

func (s *Server) handlePermissionCatalog(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"permissions": auth.AllPermissions})
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := s.rbac.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": roles})
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	role, err := s.rbac.CreateRole(r.Context(), req.Name, req.Description, req.Permissions)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "role.created", "role", role.ID.String(), clientIP(r), r.UserAgent(), role)
	writeJSON(w, http.StatusCreated, role)
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid role id")
		return
	}
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	role, err := s.rbac.UpdateRole(r.Context(), id, req.Name, req.Description, req.Permissions)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "role.updated", "role", role.ID.String(), clientIP(r), r.UserAgent(), role)
	writeJSON(w, http.StatusOK, role)
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid role id")
		return
	}
	if err := s.rbac.DeleteRole(r.Context(), id); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, rbac.ErrSystemRoleProtected) || errors.Is(err, rbac.ErrRoleInUse) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "role.deleted", "role", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListAdmins(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	admins, err := s.rbac.ListAdminsForActor(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": admins})
}

func (s *Server) handleGetAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	admin, err := s.rbac.GetAdminForActor(r.Context(), actor, id)
	if err != nil {
		// RULES.md #12: return 404 (not 403) on cross-tenant access
		writeError(w, http.StatusNotFound, "admin not found")
		return
	}
	writeJSON(w, http.StatusOK, admin)
}

func (s *Server) handleCreateAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req rbac.AdminInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	admin, err := s.rbac.CreateAdmin(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "admin.created", "admin", admin.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"username": admin.Username})
	writeJSON(w, http.StatusCreated, admin)
}

func (s *Server) handleUpdateAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid admin id")
		return
	}
	var req rbac.AdminInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	admin, err := s.rbac.UpdateAdmin(r.Context(), actor, id, req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "admin.updated", "admin", admin.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"username": admin.Username})
	if s.users != nil {
		_, _ = s.users.AutoResumeResellerUsers(r.Context(), admin.ID)
	}
	writeJSON(w, http.StatusOK, admin)
}

func (s *Server) handleDeleteAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid admin id")
		return
	}
	if err := s.rbac.DeleteAdmin(r.Context(), actor, id); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, rbac.ErrLastSuperAdmin) || errors.Is(err, rbac.ErrSelfDelete) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "admin.deleted", "admin", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleBulkAdminPreview(w http.ResponseWriter, r *http.Request) {
	var req rbac.BulkEditRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	diffs, err := s.rbac.PreviewBulkEdit(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"diffs": diffs})
}

func (s *Server) handleBulkAdminApply(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req rbac.BulkEditRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	diffs, err := s.rbac.ApplyBulkEdit(r.Context(), actor, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "admin.bulk_edit", "admin", "bulk", clientIP(r), r.UserAgent(), map[string]int{"count": len(diffs)})
	if s.users != nil {
		for _, d := range diffs {
			_, _ = s.users.AutoResumeResellerUsers(r.Context(), d.AdminID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"diffs": diffs, "applied": true})
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var tenantID *uuid.UUID
	if !actor.IsSuper {
		tenantID = &actor.ID
	}
	keys, err := s.store.ListAPIKeys(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

func (s *Server) handleGetAPIKey(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	var tenantID *uuid.UUID
	if !actor.IsSuper {
		tenantID = &actor.ID
	}
	key, err := s.store.GetAPIKeyByID(r.Context(), id, tenantID)
	if err != nil {
		writeError(w, http.StatusNotFound, "API key not found")
		return
	}
	writeJSON(w, http.StatusOK, key)
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Name       string `json:"name"`
		ExpireDays int    `json:"expire_days"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	full, prefix, hash, err := crypto.GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var exp *time.Time
	if req.ExpireDays > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpireDays) * 24 * time.Hour)
		exp = &t
	}
	k := &db.APIKey{
		AdminID:   actor.ID,
		Name:      req.Name,
		KeyPrefix: prefix,
		KeyHash:   hash,
		ExpiresAt: exp,
	}
	if err := s.store.CreateAPIKey(r.Context(), k); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "api_key.created", "api_key", k.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"name": k.Name})
	writeJSON(w, http.StatusCreated, map[string]any{"api_key": k, "secret": full})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	var tenantID *uuid.UUID
	if !actor.IsSuper {
		tenantID = &actor.ID
	}
	if err := s.store.RevokeAPIKey(r.Context(), id, tenantID); err != nil {
		writeError(w, http.StatusNotFound, "API key not found")
		return
	}
	s.audit.Record(r.Context(), actor, "api_key.revoked", "api_key", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	var tenantID *uuid.UUID
	if !actor.IsSuper {
		tenantID = &actor.ID
	}
	items, err := s.audit.List(r.Context(), tenantID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
