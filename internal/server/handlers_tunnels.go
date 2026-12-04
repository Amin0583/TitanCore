package server

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/tunnels"
)

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListTunnels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateTunnel(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req tunnels.TunnelInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	tun, steps, err := s.tunnels.CreateAndProvision(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "steps": steps})
		return
	}
	s.audit.Record(r.Context(), actor, "tunnel.created", "tunnel", tun.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"name": tun.Name, "method": tun.Method})
	writeJSON(w, http.StatusCreated, map[string]any{"tunnel": tun, "steps": steps})
}

func (s *Server) handleRotateTunnel(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}
	tun, steps, err := s.tunnels.RotateSignatureAndPort(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "steps": steps})
		return
	}
	s.audit.Record(r.Context(), actor, "tunnel.rotated", "tunnel", id.String(), clientIP(r), r.UserAgent(), map[string]int{"port": tun.Port})
	writeJSON(w, http.StatusOK, map[string]any{"tunnel": tun, "steps": steps})
}

func (s *Server) handleTunnelHealthCheck(w http.ResponseWriter, r *http.Request) {
	failovers, err := s.tunnels.RunHealthAndFailover(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	items, _ := s.store.ListTunnels(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"failovers": failovers, "items": items})
}

func (s *Server) handleDeactivateTunnel(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}
	force := r.URL.Query().Get("force") == "true"
	refs, err := s.tunnels.DeactivateOrDelete(r.Context(), id, false, force)
	if err != nil {
		if errors.Is(err, tunnels.ErrOrphanTunnelWarning) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":              err.Error(),
				"orphan_warning":     true,
				"referencing_nodes":  refs,
			})
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "tunnel.deactivated", "tunnel", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deactivated": true})
}

func (s *Server) handleDeleteTunnel(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}
	force := r.URL.Query().Get("force") == "true"
	refs, err := s.tunnels.DeactivateOrDelete(r.Context(), id, true, force)
	if err != nil {
		if errors.Is(err, tunnels.ErrOrphanTunnelWarning) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":              err.Error(),
				"orphan_warning":     true,
				"referencing_nodes":  refs,
			})
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "tunnel.deleted", "tunnel", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}
