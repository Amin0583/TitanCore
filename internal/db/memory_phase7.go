package db

import (
	"context"
	"sort"
	"time"

	"github.com/google/uuid"
)

func cloneWalletTx(t WalletTransaction) WalletTransaction {
	if t.ActorAdminID != nil {
		cp := *t.ActorAdminID
		t.ActorAdminID = &cp
	}
	if t.ReviewedBy != nil {
		cp := *t.ReviewedBy
		t.ReviewedBy = &cp
	}
	if t.ReviewedAt != nil {
		cp := *t.ReviewedAt
		t.ReviewedAt = &cp
	}
	return t
}

func cloneNetwatchRule(r NetwatchRule) NetwatchRule {
	if r.Actions != nil {
		cp := make([]string, len(r.Actions))
		copy(cp, r.Actions)
		r.Actions = cp
	}
	if r.LastCheckedAt != nil {
		cp := *r.LastCheckedAt
		r.LastCheckedAt = &cp
	}
	return r
}

func (m *MemoryStore) AdjustAdminWalletAtomic(_ context.Context, adminID uuid.UUID, fn func(admin *Admin) (WalletTransaction, error)) (*WalletTransaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.admins[adminID]
	if !ok {
		return nil, ErrNotFound
	}
	copyAdmin := cloneAdmin(a)
	tx, err := fn(&copyAdmin)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	copyAdmin.UpdatedAt = now
	m.admins[adminID] = cloneAdmin(copyAdmin)

	if tx.ID == uuid.Nil {
		tx.ID = uuid.New()
	}
	tx.AdminID = adminID
	if tx.Status == "" {
		tx.Status = "completed"
	}
	tx.BalanceAfter = copyAdmin.BalanceAmount
	tx.QuotaAfter = copyAdmin.QuotaBytes
	if tx.CreatedAt.IsZero() {
		tx.CreatedAt = now
	}
	cpTx := cloneWalletTx(tx)
	m.walletTxs[cpTx.ID] = cpTx
	out := cloneWalletTx(cpTx)
	return &out, nil
}

func (m *MemoryStore) CreateWalletTransaction(_ context.Context, tx *WalletTransaction) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.admins[tx.AdminID]; !ok {
		return ErrNotFound
	}
	if tx.ID == uuid.Nil {
		tx.ID = uuid.New()
	}
	if tx.Status == "" {
		tx.Status = "completed"
	}
	if tx.CreatedAt.IsZero() {
		tx.CreatedAt = time.Now().UTC()
	}
	m.walletTxs[tx.ID] = cloneWalletTx(*tx)
	return nil
}

func (m *MemoryStore) GetWalletTransactionByID(_ context.Context, id uuid.UUID) (*WalletTransaction, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tx, ok := m.walletTxs[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneWalletTx(tx)
	return &cp, nil
}

func (m *MemoryStore) ProcessTopUpRequestAtomic(_ context.Context, txID uuid.UUID, approve bool, reviewerID uuid.UUID, adminNote string) (*WalletTransaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tx, ok := m.walletTxs[txID]
	if !ok {
		return nil, ErrNotFound
	}
	if tx.Kind != "topup_request" || tx.Status != "pending" {
		return nil, ErrConflict
	}
	a, ok := m.admins[tx.AdminID]
	if !ok {
		return nil, ErrNotFound
	}
	now := time.Now().UTC()
	if approve {
		a.BalanceAmount += tx.Amount
		a.UpdatedAt = now
		m.admins[a.ID] = a
		tx.Status = "approved"
	} else {
		tx.Status = "rejected"
	}
	tx.BalanceAfter = a.BalanceAmount
	tx.QuotaAfter = a.QuotaBytes
	tx.AdminNote = adminNote
	tx.ReviewedBy = &reviewerID
	tx.ReviewedAt = &now
	m.walletTxs[tx.ID] = cloneWalletTx(tx)
	out := cloneWalletTx(tx)
	return &out, nil
}

func (m *MemoryStore) ListWalletTransactions(_ context.Context, f WalletFilter) ([]WalletTransaction, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]WalletTransaction, 0, len(m.walletTxs))
	for _, tx := range m.walletTxs {
		if f.AdminID != nil && tx.AdminID != *f.AdminID {
			continue
		}
		if f.Kind != "" && tx.Kind != f.Kind {
			continue
		}
		if f.Status != "" && tx.Status != f.Status {
			continue
		}
		if f.AccountType == "money" && tx.Amount == 0 {
			continue
		}
		if f.AccountType == "quota" && tx.QuotaBytes == 0 {
			continue
		}
		out = append(out, cloneWalletTx(tx))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *MemoryStore) CreateAnnouncement(_ context.Context, a *Announcement) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	if a.Severity == "" {
		a.Severity = "info"
	}
	a.CreatedAt = now
	a.UpdatedAt = now
	m.announcements[a.ID] = *a
	return nil
}

func (m *MemoryStore) ListAnnouncements(_ context.Context, targetAdminID *uuid.UUID, onlyActive bool) ([]Announcement, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	out := make([]Announcement, 0, len(m.announcements))
	for _, a := range m.announcements {
		if onlyActive {
			if !a.IsActive {
				continue
			}
			if a.ExpiresAt != nil && a.ExpiresAt.Before(now) {
				continue
			}
		}
		if targetAdminID != nil && a.TargetAdminID != nil && *a.TargetAdminID != *targetAdminID {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsPinned != out[j].IsPinned {
			return out[i].IsPinned
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) UpdateAnnouncement(_ context.Context, a *Announcement) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.announcements[a.ID]; !ok {
		return ErrNotFound
	}
	a.UpdatedAt = time.Now().UTC()
	m.announcements[a.ID] = *a
	return nil
}

func (m *MemoryStore) DeleteAnnouncement(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.announcements[id]; !ok {
		return ErrNotFound
	}
	delete(m.announcements, id)
	return nil
}

func (m *MemoryStore) CreateNetwatchRule(_ context.Context, r *NetwatchRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if r.ID == uuid.Nil {
		r.ID = uuid.New()
	}
	if r.LastState == "" {
		r.LastState = "unknown"
	}
	r.CreatedAt = now
	r.UpdatedAt = now
	m.netwatch[r.ID] = cloneNetwatchRule(*r)
	return nil
}

func (m *MemoryStore) GetNetwatchRuleByID(_ context.Context, id uuid.UUID) (*NetwatchRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.netwatch[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneNetwatchRule(r)
	return &cp, nil
}

func (m *MemoryStore) ListNetwatchRules(_ context.Context) ([]NetwatchRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]NetwatchRule, 0, len(m.netwatch))
	for _, r := range m.netwatch {
		out = append(out, cloneNetwatchRule(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateNetwatchRule(_ context.Context, r *NetwatchRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.netwatch[r.ID]; !ok {
		return ErrNotFound
	}
	r.UpdatedAt = time.Now().UTC()
	m.netwatch[r.ID] = cloneNetwatchRule(*r)
	return nil
}

func (m *MemoryStore) DeleteNetwatchRule(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.netwatch[id]; !ok {
		return ErrNotFound
	}
	delete(m.netwatch, id)
	return nil
}

func (m *MemoryStore) InsertConnectionLog(_ context.Context, entry *ConnectionLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connSeq++
	entry.ID = m.connSeq
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	m.connLogs = append(m.connLogs, *entry)
	if len(m.connLogs) > 10000 {
		m.connLogs = m.connLogs[len(m.connLogs)-5000:]
	}
	return nil
}

func (m *MemoryStore) ListConnectionLogs(_ context.Context, userID *uuid.UUID, limit int) ([]ConnectionLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 200
	}
	out := make([]ConnectionLog, 0, limit)
	for i := len(m.connLogs) - 1; i >= 0 && len(out) < limit; i-- {
		c := m.connLogs[i]
		if userID != nil && c.UserID != *userID {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (m *MemoryStore) ListAllDevices(_ context.Context) ([]UserDevice, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []UserDevice
	for _, list := range m.userDevices {
		out = append(out, list...)
	}
	return out, nil
}

func (m *MemoryStore) ListAllUsageSamples(_ context.Context, since time.Time) ([]UserUsageSample, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]UserUsageSample, 0, len(m.usageSamples))
	for _, s := range m.usageSamples {
		if !s.BucketAt.Before(since) {
			out = append(out, s)
		}
	}
	return out, nil
}
