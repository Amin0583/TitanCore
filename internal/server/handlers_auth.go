package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/config"
)

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ip := clientIP(r)
	res, retryAfter, err := s.auth.Login(r.Context(), req.Username, req.Password, ip)
	if err != nil {
		if errors.Is(err, auth.ErrLockedOut) {
			w.Header().Set("Retry-After", auth.FormatRetryAfter(retryAfter))
			writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
			return
		}
		if errors.Is(err, auth.ErrAccountDisabled) {
			writeError(w, http.StatusForbidden, "account is disabled")
			return
		}
		s.audit.Record(r.Context(), nil, "auth.login_failed", "admin", req.Username, ip, r.UserAgent(), nil)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if !res.MFARequired && res.Admin != nil {
		s.audit.Record(r.Context(), res.Admin, "auth.login", "admin", res.Admin.ID.String(), ip, r.UserAgent(), nil)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVerifyTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MFAToken string `json:"mfa_token"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ip := clientIP(r)
	res, retryAfter, err := s.auth.CompleteTOTPLogin(r.Context(), req.MFAToken, req.Code, ip)
	if err != nil {
		if errors.Is(err, auth.ErrLockedOut) {
			w.Header().Set("Retry-After", auth.FormatRetryAfter(retryAfter))
			writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
			return
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.audit.Record(r.Context(), res.Admin, "auth.login_mfa", "admin", res.Admin.ID.String(), ip, r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	actor, _, claims := actorFromContext(r.Context())
	if claims != nil {
		_ = s.auth.JWT().Revoke(r.Context(), claims)
	}
	s.audit.Record(r.Context(), actor, "auth.logout", "admin", actor.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	actor, perms, _ := actorFromContext(r.Context())
	pks, _ := s.store.ListPasskeysByAdmin(r.Context(), actor.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"admin":       actor,
		"permissions": perms,
		"passkeys":    len(pks),
	})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	setup, err := s.auth.BeginTOTPSetup(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, setup)
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.auth.EnableTOTP(r.Context(), actor, req.Code); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "auth.totp_enabled", "admin", actor.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.auth.DisableTOTP(r.Context(), actor, req.Password, req.Code); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "auth.totp_disabled", "admin", actor.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	opts, sid, err := s.auth.Passkeys().BeginRegistration(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": sid, "options": opts})
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	sid := r.URL.Query().Get("session_id")
	name := r.URL.Query().Get("name")
	if sid == "" {
		writeError(w, http.StatusBadRequest, "session_id query parameter is required")
		return
	}
	pk, err := s.auth.Passkeys().FinishRegistration(r.Context(), actor, sid, name, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "auth.passkey_added", "passkey", pk.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusCreated, pk)
}

func (s *Server) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	pks, err := s.store.ListPasskeysByAdmin(r.Context(), actor.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": pks})
}

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid passkey id")
		return
	}
	if err := s.store.DeletePasskey(r.Context(), actor.ID, id); err != nil {
		writeError(w, http.StatusNotFound, "passkey not found")
		return
	}
	s.audit.Record(r.Context(), actor, "auth.passkey_removed", "passkey", id.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	opts, sid, err := s.auth.Passkeys().BeginLogin(r.Context(), req.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": sid, "options": opts})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("session_id")
	if sid == "" {
		writeError(w, http.StatusBadRequest, "session_id query parameter is required")
		return
	}
	admin, err := s.auth.Passkeys().FinishLogin(r.Context(), sid, r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	res, err := s.auth.IssueSessionForAdmin(r.Context(), admin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(r.Context(), admin, "auth.login_passkey", "admin", admin.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSecurityPosture(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	report, err := s.auth.EvaluatePosture(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleUpdateSecuritySettings(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req auth.SecuritySettings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if req.PanelPath == "" {
		req.PanelPath = "/"
	}
	req.PanelPath = config.NormalizePanelPath(req.PanelPath)
	saved, err := s.auth.UpdateSecuritySettings(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "security.settings_updated", "system", "security", clientIP(r), r.UserAgent(), saved)
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleRandomizePanelPath(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	cur := s.auth.CurrentSecuritySettings(r.Context())
	cur.PanelPath = "/tc-" + hex.EncodeToString(buf)
	saved, err := s.auth.UpdateSecuritySettings(r.Context(), cur)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "security.panel_path_randomized", "system", "security", clientIP(r), r.UserAgent(), map[string]string{"panel_path": saved.PanelPath})
	writeJSON(w, http.StatusOK, saved)
}

func nowUTC() time.Time { return time.Now().UTC() }
