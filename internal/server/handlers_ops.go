package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/telegram"
	"github.com/titancore/titancore/internal/webhooks"
)

// Public ACME HTTP-01 challenge endpoint (/.well-known/acme-challenge/{token})
func (s *Server) handleACMEChallenge(w http.ResponseWriter, r *http.Request) {
	tok := chi.URLParam(r, "token")
	val, ok := s.ssl.LookupHTTP01Challenge(tok)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(val))
}

// SSL & Domain handlers
func (s *Server) handleListSSLDomains(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListDomainsSSL(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAddSSLDomain(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Domain    string     `json:"domain"`
		Purpose   string     `json:"purpose"`
		AdminID   *uuid.UUID `json:"admin_id"`
		AutoRenew bool       `json:"auto_renew"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	d, err := s.ssl.AddDomain(r.Context(), req.Domain, req.Purpose, req.AdminID, req.AutoRenew)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "ssl.domain_added", "domain_ssl", d.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"domain": d.Domain})
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleIssueSSL(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain id")
		return
	}
	var req struct {
		ProxyOverride string `json:"proxy_override"`
	}
	_ = decodeJSON(r, &req)
	d, usedFallback, err := s.ssl.IssueOrRenew(r.Context(), id, req.ProxyOverride)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "domain": d})
		return
	}
	s.audit.Record(r.Context(), actor, "ssl.issued", "domain_ssl", d.ID.String(), clientIP(r), r.UserAgent(), map[string]any{"fallback_proxy": usedFallback})
	writeJSON(w, http.StatusOK, map[string]any{"domain": d, "used_outbound_fallback": usedFallback})
}

func (s *Server) handleUploadCustomPEM(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain id")
		return
	}
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	d, err := s.ssl.UploadCustomPEM(r.Context(), id, []byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "ssl.custom_pem_uploaded", "domain_ssl", d.ID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleSetDefaultSubDomain(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain id")
		return
	}
	if err := s.store.SetDefaultSharedSubDomain(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"default": true})
}

func (s *Server) handleDeleteSSLDomain(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain id")
		return
	}
	if err := s.store.DeleteDomainSSL(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleRenewDueSSL(w http.ResponseWriter, r *http.Request) {
	count, err := s.ssl.CheckAndRenewDue(r.Context(), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"renewed": count})
}

// Telegram Bot handlers
func (s *Server) handleGetTelegramConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.telegram.GetConfig(r.Context()))
}

func (s *Server) handleSaveTelegramConfig(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var patch telegram.ConfigPatch
	if err := decodeJSON(r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	saved, err := s.telegram.SaveConfig(r.Context(), patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "telegram.config_updated", "settings", "telegram", clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleTelegramWebhookUpdate(w http.ResponseWriter, r *http.Request) {
	var upd telegram.Update
	if err := decodeJSON(r, &upd); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Telegram update")
		return
	}
	reply, err := s.telegram.HandleUpdate(r.Context(), upd)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"reply": reply})
}

func (s *Server) handleTelegramSendSummary(w http.ResponseWriter, r *http.Request) {
	txt := s.telegram.BuildDailySummaryText(r.Context())
	sent := s.telegram.BroadcastAlert(r.Context(), txt)
	writeJSON(w, http.StatusOK, map[string]any{"summary": txt, "sent_chats": sent})
}

// Outgoing Webhooks handlers
func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var tenant *uuid.UUID
	if !actor.IsSuper {
		tenant = &actor.ID
	}
	items, err := s.store.ListWebhooks(r.Context(), tenant)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "supported_events": webhooks.SupportedEvents})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Name   string   `json:"name"`
		URL    string   `json:"url"`
		Secret string   `json:"secret"`
		Events []string `json:"events"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	wh, err := s.webhooks.Create(r.Context(), actor, req.Name, req.URL, req.Secret, req.Events)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "webhook.created", "webhook", wh.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"name": wh.Name})
	writeJSON(w, http.StatusCreated, wh)
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	wh, err := s.webhooks.TestDelivery(r.Context(), actor, id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "webhook": wh})
		return
	}
	writeJSON(w, http.StatusOK, wh)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	var tenant *uuid.UUID
	if !actor.IsSuper {
		tenant = &actor.ID
	}
	if err := s.store.DeleteWebhook(r.Context(), id, tenant); err != nil {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// Backup, Restore, Settings Export/Import, Jalali Purge, Max Log Prune & 1-Click Updater
func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	hostIP := strings.TrimSpace(r.URL.Query().Get("host_ip"))
	archive, err := s.backup.CreateFullBackupTarGz(r.Context(), hostIP)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "backup.downloaded", "system", "snapshot", clientIP(r), r.UserAgent(), nil)
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="titancore-backup.tar.gz"`)
	_, _ = w.Write(archive)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	newHostIP := strings.TrimSpace(r.URL.Query().Get("new_host_ip"))
	var archive []byte
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		f, _, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "backup file required")
			return
		}
		defer f.Close()
		archive, _ = io.ReadAll(io.LimitReader(f, 64*1024*1024))
		if v := strings.TrimSpace(r.FormValue("new_host_ip")); v != "" {
			newHostIP = v
		}
	} else {
		archive, _ = io.ReadAll(io.LimitReader(r.Body, 64*1024*1024))
	}
	rep, err := s.backup.RestoreFullBackupTarGz(r.Context(), archive, newHostIP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "backup.restored", "system", "snapshot", clientIP(r), r.UserAgent(), rep)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleExportSettings(w http.ResponseWriter, r *http.Request) {
	out, err := s.backup.ExportSettingsJSON(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleImportSettings(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var payload map[string]json.RawMessage
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings JSON")
		return
	}
	cnt, err := s.backup.ImportSettingsJSON(r.Context(), payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "settings.imported", "settings", "bulk", clientIP(r), r.UserAgent(), map[string]int{"count": cnt})
	writeJSON(w, http.StatusOK, map[string]int{"imported_keys": cnt})
}

func (s *Server) handlePurgePreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		StartJalali string `json:"start_jalali"`
		EndJalali   string `json:"end_jalali"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	prev, startUTC, endUTC, err := s.backup.PreviewPurgeJalali(r.Context(), req.StartJalali, req.EndJalali)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"preview":   prev,
		"start_utc": startUTC.Format(time.RFC3339),
		"end_utc":   endUTC.Format(time.RFC3339),
	})
}

func (s *Server) handlePurgeExecute(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		StartJalali string `json:"start_jalali"`
		EndJalali   string `json:"end_jalali"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	res, err := s.backup.ExecutePurgeJalali(r.Context(), req.StartJalali, req.EndJalali)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "history.purged_jalali", "system", req.StartJalali+".."+req.EndJalali, clientIP(r), r.UserAgent(), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePruneLogs(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		MaxAuditRows int `json:"max_audit_rows"`
		MaxConnRows  int `json:"max_conn_rows"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	pruned, err := s.backup.PruneLogs(r.Context(), req.MaxAuditRows, req.MaxConnRows)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "logs.pruned", "system", "logs", clientIP(r), r.UserAgent(), map[string]int64{"pruned": pruned})
	writeJSON(w, http.StatusOK, map[string]int64{"pruned_rows": pruned})
}

func (s *Server) handleListUpdaterHistory(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListUpdaterRuns(r.Context(), 20)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRunUpdater(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Channel string `json:"channel"`
	}
	_ = decodeJSON(r, &req)
	run, err := s.updater.ExecuteUpdate(r.Context(), req.Channel)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "run": run})
		return
	}
	s.audit.Record(r.Context(), actor, "updater.executed", "system", run.Channel, clientIP(r), r.UserAgent(), run)
	writeJSON(w, http.StatusOK, run)
}
