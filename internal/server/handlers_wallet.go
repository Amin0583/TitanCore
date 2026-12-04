package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/wallet"
)

func (s *Server) handleGetWalletSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.wallet.GetSettings(r.Context()))
}

func (s *Server) handleUpdateWalletSettings(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req wallet.Settings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	saved, err := s.wallet.UpdateSettings(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "wallet.settings_updated", "settings", "wallet", clientIP(r), r.UserAgent(), saved)
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleWalletSummary(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	targetID := actor.ID
	if q := r.URL.Query().Get("admin_id"); q != "" {
		id, err := uuid.Parse(q)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid admin_id")
			return
		}
		if !actor.IsSuper && id != actor.ID {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		targetID = id
	}
	sum, err := s.wallet.GetSummary(r.Context(), targetID)
	if err != nil {
		writeError(w, http.StatusNotFound, "admin not found")
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleWalletAdjust(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		AdminID uuid.UUID `json:"admin_id"`
		Amount  float64   `json:"amount"`
		QuotaGB float64   `json:"quota_gb"`
		TXRef   string    `json:"tx_ref"`
		Note    string    `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	tx, err := s.wallet.AdjustDirect(r.Context(), actor, req.AdminID, req.Amount, req.QuotaGB, req.TXRef, req.Note)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, wallet.ErrInsufficientFunds) {
			status = http.StatusConflict
		} else if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "wallet.adjusted", "admin", req.AdminID.String(), clientIP(r), r.UserAgent(), tx)
	writeJSON(w, http.StatusOK, tx)
}

func (s *Server) handlePurchaseQuota(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		AdminID *uuid.UUID `json:"admin_id"`
		QuotaGB float64    `json:"quota_gb"`
		Note    string     `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	targetID := actor.ID
	if req.AdminID != nil && *req.AdminID != uuid.Nil {
		if !actor.IsSuper && *req.AdminID != actor.ID {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		targetID = *req.AdminID
	}
	tx, err := s.wallet.PurchaseQuota(r.Context(), actor, targetID, req.QuotaGB, req.Note)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, wallet.ErrInsufficientFunds) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "wallet.quota_purchased", "admin", targetID.String(), clientIP(r), r.UserAgent(), tx)
	writeJSON(w, http.StatusOK, tx)
}

func (s *Server) handleRequestTopUp(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req struct {
		Amount float64 `json:"amount"`
		TXRef  string  `json:"tx_ref"`
		Note   string  `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	tx, err := s.wallet.RequestTopUp(r.Context(), actor, req.Amount, req.TXRef, req.Note)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "wallet.topup_requested", "wallet_tx", tx.ID.String(), clientIP(r), r.UserAgent(), tx)
	writeJSON(w, http.StatusCreated, tx)
}

func (s *Server) handleReviewTopUp(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _, _ := actorFromContext(r.Context())
		txID, err := uuid.Parse(chi.URLParam(r, "id"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid transaction id")
			return
		}
		var req struct {
			AdminNote string `json:"admin_note"`
		}
		_ = decodeJSON(r, &req)
		tx, err := s.wallet.ReviewTopUp(r.Context(), actor, txID, approve, req.AdminNote)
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
		act := "wallet.topup_rejected"
		if approve {
			act = "wallet.topup_approved"
		}
		s.audit.Record(r.Context(), actor, act, "wallet_tx", txID.String(), clientIP(r), r.UserAgent(), tx)
		writeJSON(w, http.StatusOK, tx)
	}
}

func (s *Server) handleListWalletLedger(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	q := r.URL.Query()
	filter := db.WalletFilter{
		Kind:        q.Get("kind"),
		Status:      q.Get("status"),
		AccountType: q.Get("account_type"),
	}
	if aid := q.Get("admin_id"); aid != "" {
		id, err := uuid.Parse(aid)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid admin_id")
			return
		}
		filter.AdminID = &id
	}
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
		filter.Limit = l
	}
	items, err := s.wallet.ListLedger(r.Context(), actor, filter)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleListAnnouncements(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	items, err := s.wallet.ListAnnouncements(r.Context(), actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateAnnouncement(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	var req db.Announcement
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.wallet.CreateAnnouncement(r.Context(), actor, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "announcement.created", "announcement", req.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"title": req.Title})
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleDeleteAnnouncement(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid announcement id")
		return
	}
	if err := s.wallet.DeleteAnnouncement(r.Context(), actor, id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}
