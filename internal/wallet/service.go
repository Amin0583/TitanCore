package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

const (
	settingsKeyWallet = "wallet_settings"
	bytesPerGiB       = float64(1024 * 1024 * 1024)
)

var (
	ErrInsufficientFunds = errors.New("insufficient wallet balance or debt ceiling reached")
	ErrForbidden         = errors.New("forbidden")
	ErrInvalidAmount     = errors.New("invalid amount or quota")
)

// Settings stores global reseller wallet defaults.
type Settings struct {
	DefaultPricePerGB float64 `json:"default_price_per_gb"`
	CurrencyCode      string  `json:"currency_code"`
	MinTopUpAmount    float64 `json:"min_topup_amount"`
}

// Service implements the dual-account Reseller Wallet, immutable audit ledger, and Announcements.
type Service struct {
	store        db.Store
	onQuotaTopUp func(ctx context.Context, adminID uuid.UUID)
}

func NewService(store db.Store, onQuotaTopUp func(ctx context.Context, adminID uuid.UUID)) *Service {
	return &Service{store: store, onQuotaTopUp: onQuotaTopUp}
}

func (s *Service) GetSettings(ctx context.Context) Settings {
	cfg := Settings{
		DefaultPricePerGB: 1.0,
		CurrencyCode:      "USD",
		MinTopUpAmount:    1.0,
	}
	raw, err := s.store.GetSetting(ctx, settingsKeyWallet)
	if err == nil && len(raw) > 0 {
		var saved Settings
		if json.Unmarshal(raw, &saved) == nil {
			if saved.DefaultPricePerGB > 0 {
				cfg.DefaultPricePerGB = saved.DefaultPricePerGB
			}
			if saved.CurrencyCode != "" {
				cfg.CurrencyCode = saved.CurrencyCode
			}
			if saved.MinTopUpAmount > 0 {
				cfg.MinTopUpAmount = saved.MinTopUpAmount
			}
		}
	}
	return cfg
}

func (s *Service) UpdateSettings(ctx context.Context, cfg Settings) (Settings, error) {
	if cfg.DefaultPricePerGB <= 0 {
		return cfg, errors.New("default_price_per_gb must be > 0")
	}
	if strings.TrimSpace(cfg.CurrencyCode) == "" {
		cfg.CurrencyCode = "USD"
	}
	if cfg.MinTopUpAmount < 0 {
		cfg.MinTopUpAmount = 0
	}
	raw, _ := json.Marshal(cfg)
	if err := s.store.SetSetting(ctx, settingsKeyWallet, raw); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// EffectivePricePerGB returns the reseller override price or falls back to global default.
func EffectivePricePerGB(admin *db.Admin, cfg Settings) float64 {
	if admin != nil && admin.PricePerGB > 0 {
		return admin.PricePerGB
	}
	if cfg.DefaultPricePerGB > 0 {
		return cfg.DefaultPricePerGB
	}
	return 1.0
}

func canSpend(admin *db.Admin, newBalance float64) bool {
	if newBalance >= -1e-9 {
		return true
	}
	if !admin.AllowNegativeBalance {
		return false
	}
	if admin.DebtLimit <= 0 {
		return true // unlimited negative balance enabled
	}
	return newBalance >= -admin.DebtLimit-1e-9
}

func roundMoney(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// Summary returns an admin's dual-account wallet snapshot plus effective price per GiB.
type Summary struct {
	AdminID              uuid.UUID `json:"admin_id"`
	Username             string    `json:"username"`
	CurrencyCode         string    `json:"currency_code"`
	BalanceAmount        float64   `json:"balance_amount"`
	AllowNegativeBalance bool      `json:"allow_negative_balance"`
	DebtLimit            float64   `json:"debt_limit"`
	EffectivePricePerGB  float64   `json:"effective_price_per_gb"`
	QuotaBytes           int64     `json:"quota_bytes"`
	UsedBytes            int64     `json:"used_bytes"`
	RemainingQuotaBytes  int64     `json:"remaining_quota_bytes"`
}

func (s *Service) GetSummary(ctx context.Context, targetAdminID uuid.UUID) (*Summary, error) {
	a, err := s.store.GetAdminByID(ctx, targetAdminID)
	if err != nil {
		return nil, err
	}
	cfg := s.GetSettings(ctx)
	var rem int64
	if a.QuotaBytes > 0 {
		rem = a.QuotaBytes - a.UsedBytes
		if rem < 0 {
			rem = 0
		}
	}
	return &Summary{
		AdminID:              a.ID,
		Username:             a.Username,
		CurrencyCode:         cfg.CurrencyCode,
		BalanceAmount:        roundMoney(a.BalanceAmount),
		AllowNegativeBalance: a.AllowNegativeBalance,
		DebtLimit:            a.DebtLimit,
		EffectivePricePerGB:  EffectivePricePerGB(a, cfg),
		QuotaBytes:           a.QuotaBytes,
		UsedBytes:            a.UsedBytes,
		RemainingQuotaBytes:  rem,
	}, nil
}

// AdjustDirect lets a Super Admin directly deposit/deduct currency balance and/or GiB quota.
func (s *Service) AdjustDirect(ctx context.Context, actor *db.Admin, targetAdminID uuid.UUID, amount float64, quotaGB float64, txRef, note string) (*db.WalletTransaction, error) {
	if actor == nil || !actor.IsSuper {
		return nil, ErrForbidden
	}
	if amount == 0 && quotaGB == 0 {
		return nil, ErrInvalidAmount
	}
	quotaBytes := int64(math.Round(quotaGB * bytesPerGiB))
	kind := "adjustment"
	switch {
	case amount > 0 && quotaBytes == 0:
		kind = "deposit"
	case amount < 0 && quotaBytes == 0:
		kind = "deduction"
	case quotaBytes > 0 && amount == 0:
		kind = "quota_grant"
	}

	tx, err := s.store.AdjustAdminWalletAtomic(ctx, targetAdminID, func(a *db.Admin) (db.WalletTransaction, error) {
		newBal := roundMoney(a.BalanceAmount + amount)
		if amount < 0 && !canSpend(a, newBal) {
			return db.WalletTransaction{}, ErrInsufficientFunds
		}
		if a.QuotaBytes == 0 && quotaBytes < 0 {
			return db.WalletTransaction{}, errors.New("cannot deduct quota from unlimited reseller")
		}
		newQuota := a.QuotaBytes + quotaBytes
		if newQuota < 0 {
			return db.WalletTransaction{}, errors.New("resulting quota cannot be negative")
		}
		a.BalanceAmount = newBal
		a.QuotaBytes = newQuota
		actorID := actor.ID
		return db.WalletTransaction{
			ActorAdminID:  &actorID,
			ActorUsername: actor.Username,
			Kind:          kind,
			Status:        "completed",
			Amount:        roundMoney(amount),
			QuotaBytes:    quotaBytes,
			TXRef:         strings.TrimSpace(txRef),
			Note:          strings.TrimSpace(note),
		}, nil
	})
	if err != nil {
		return nil, err
	}
	if quotaBytes > 0 && s.onQuotaTopUp != nil {
		s.onQuotaTopUp(ctx, targetAdminID)
	}
	return tx, nil
}

// PurchaseQuota converts currency balance into GiB quota atomically according to effective price & debt ceiling.
func (s *Service) PurchaseQuota(ctx context.Context, actor *db.Admin, targetAdminID uuid.UUID, quotaGB float64, note string) (*db.WalletTransaction, error) {
	if actor == nil || (!actor.IsSuper && actor.ID != targetAdminID) {
		return nil, ErrForbidden
	}
	if quotaGB <= 0 {
		return nil, ErrInvalidAmount
	}
	cfg := s.GetSettings(ctx)
	quotaBytes := int64(math.Round(quotaGB * bytesPerGiB))

	tx, err := s.store.AdjustAdminWalletAtomic(ctx, targetAdminID, func(a *db.Admin) (db.WalletTransaction, error) {
		price := EffectivePricePerGB(a, cfg)
		cost := roundMoney(quotaGB * price)
		newBal := roundMoney(a.BalanceAmount - cost)
		if !canSpend(a, newBal) {
			return db.WalletTransaction{}, fmt.Errorf("%w (cost=%.2f, balance=%.2f, debt_limit=%.2f)", ErrInsufficientFunds, cost, a.BalanceAmount, a.DebtLimit)
		}
		a.BalanceAmount = newBal
		a.QuotaBytes += quotaBytes
		actorID := actor.ID
		return db.WalletTransaction{
			ActorAdminID:  &actorID,
			ActorUsername: actor.Username,
			Kind:          "quota_purchase",
			Status:        "completed",
			Amount:        -cost,
			QuotaBytes:    quotaBytes,
			PricePerGB:    price,
			Note:          strings.TrimSpace(note),
		}, nil
	})
	if err != nil {
		return nil, err
	}
	if s.onQuotaTopUp != nil {
		s.onQuotaTopUp(ctx, targetAdminID)
	}
	return tx, nil
}

// RequestTopUp creates a pending top-up request with TX reference for Super Admin / Telegram approval.
func (s *Service) RequestTopUp(ctx context.Context, actor *db.Admin, amount float64, txRef, note string) (*db.WalletTransaction, error) {
	if actor == nil {
		return nil, ErrForbidden
	}
	cfg := s.GetSettings(ctx)
	if amount <= 0 || amount < cfg.MinTopUpAmount {
		return nil, fmt.Errorf("%w (minimum top-up %.2f %s)", ErrInvalidAmount, cfg.MinTopUpAmount, cfg.CurrencyCode)
	}
	a, err := s.store.GetAdminByID(ctx, actor.ID)
	if err != nil {
		return nil, err
	}
	actorID := actor.ID
	tx := &db.WalletTransaction{
		AdminID:       actor.ID,
		ActorAdminID:  &actorID,
		ActorUsername: actor.Username,
		Kind:          "topup_request",
		Status:        "pending",
		Amount:        roundMoney(amount),
		BalanceAfter:  a.BalanceAmount,
		QuotaAfter:    a.QuotaBytes,
		TXRef:         strings.TrimSpace(txRef),
		Note:          strings.TrimSpace(note),
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.store.CreateWalletTransaction(ctx, tx); err != nil {
		return nil, err
	}
	return tx, nil
}

// ReviewTopUp atomically approves or rejects a pending top-up request (safe against double approval).
func (s *Service) ReviewTopUp(ctx context.Context, actor *db.Admin, txID uuid.UUID, approve bool, adminNote string) (*db.WalletTransaction, error) {
	if actor == nil || !actor.IsSuper {
		return nil, ErrForbidden
	}
	return s.store.ProcessTopUpRequestAtomic(ctx, txID, approve, actor.ID, strings.TrimSpace(adminNote))
}

func (s *Service) ListLedger(ctx context.Context, actor *db.Admin, f db.WalletFilter) ([]db.WalletTransaction, error) {
	if actor == nil {
		return nil, ErrForbidden
	}
	if !actor.IsSuper {
		id := actor.ID
		f.AdminID = &id
	}
	return s.store.ListWalletTransactions(ctx, f)
}

// Announcements
func (s *Service) CreateAnnouncement(ctx context.Context, actor *db.Admin, a *db.Announcement) error {
	if actor == nil || !actor.IsSuper {
		return ErrForbidden
	}
	if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Body) == "" {
		return errors.New("title and body are required")
	}
	actorID := actor.ID
	a.CreatedBy = &actorID
	a.CreatedByName = actor.Username
	a.IsActive = true
	return s.store.CreateAnnouncement(ctx, a)
}

func (s *Service) ListAnnouncements(ctx context.Context, actor *db.Admin) ([]db.Announcement, error) {
	if actor == nil {
		return nil, ErrForbidden
	}
	if actor.IsSuper {
		return s.store.ListAnnouncements(ctx, nil, false)
	}
	id := actor.ID
	return s.store.ListAnnouncements(ctx, &id, true)
}

func (s *Service) DeleteAnnouncement(ctx context.Context, actor *db.Admin, id uuid.UUID) error {
	if actor == nil || !actor.IsSuper {
		return ErrForbidden
	}
	return s.store.DeleteAnnouncement(ctx, id)
}
