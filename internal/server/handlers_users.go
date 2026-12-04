package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/users"
)

func tenantScope(actor *db.Admin) *uuid.UUID {
	if actor != nil && !actor.IsSuper {
		return &actor.ID
	}
	return nil
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	items, err := s.store.ListUsers(r.Context(), tenantScope(actor))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id, tenantScope(actor))
	if err != nil {
		// RULES.md #12: 404 on cross-tenant access
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req users.UserInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.users.CreateUser(r.Context(), actor, req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "user.created", "user", u.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"username": u.Username})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	var req users.UserInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.users.UpdateUser(r.Context(), actor, id, req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "user.updated", "user", u.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err := s.store.DeleteUser(r.Context(), id, tenantScope(actor)); err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	s.audit.Record(r.Context(), actor, "user.deleted", "user", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleToggleUserStatus(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.users.ToggleUserStatus(r.Context(), actor, id, req.Enabled)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "user.status_toggled", "user", id.String(), clientIP(r), r.UserAgent(), req)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleRevokeUser(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	u, err := s.users.AtomicRevokeConfigAndSub(r.Context(), actor, id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "user.revoked", "user", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleResetUserUsage(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	u, err := s.users.ResetUserUsage(r.Context(), actor, id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "user.usage_reset", "user", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleDisconnectUser(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	var req struct {
		CooldownSec int `json:"cooldown_sec"`
	}
	_ = decodeJSON(r, &req)
	u, err := s.users.DisconnectUser(r.Context(), actor, id, req.CooldownSec)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "user.disconnected", "user", id.String(), clientIP(r), r.UserAgent(), req)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleBulkUsers(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Action  string      `json:"action"` // enable, disable, delete
		UserIDs []uuid.UUID `json:"user_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	res := s.users.BulkAction(r.Context(), actor, req.Action, req.UserIDs)
	s.audit.Record(r.Context(), actor, "user.bulk_"+req.Action, "user", "bulk", clientIP(r), r.UserAgent(), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListUserDevices(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if _, err := s.store.GetUserByID(r.Context(), id, tenantScope(actor)); err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	devs, err := s.store.ListUserDevices(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": devs})
}

func (s *Server) handleListUserUsage(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if _, err := s.store.GetUserByID(r.Context(), id, tenantScope(actor)); err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	days := 7
	switch r.URL.Query().Get("range") {
	case "24h":
		days = 1
	case "30d":
		days = 30
	}
	samples, err := s.store.ListUsageSamples(r.Context(), id, time.Now().UTC().Add(-time.Duration(days)*24*time.Hour))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": samples})
}

func (s *Server) handleGetTrafficSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.users.GetTrafficSettings(r.Context()))
}

func (s *Server) handleUpdateTrafficSettings(w http.ResponseWriter, r *http.Request) {
	var req users.TrafficSettings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	saved, err := s.users.SaveTrafficSettings(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}
