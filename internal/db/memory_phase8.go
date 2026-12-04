package db

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func cloneDomainSSL(d DomainSSL) DomainSSL {
	if d.AdminID != nil {
		cp := *d.AdminID
		d.AdminID = &cp
	}
	if d.ExpiresAt != nil {
		cp := *d.ExpiresAt
		d.ExpiresAt = &cp
	}
	return d
}

func cloneWebhook(w WebhookEndpoint) WebhookEndpoint {
	if w.Events != nil {
		cp := make([]string, len(w.Events))
		copy(cp, w.Events)
		w.Events = cp
	}
	if w.LastDeliveredAt != nil {
		cp := *w.LastDeliveredAt
		w.LastDeliveredAt = &cp
	}
	return w
}

func (m *MemoryStore) CreateDomainSSL(_ context.Context, d *DomainSSL) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, cur := range m.domainsSSL {
		if strings.EqualFold(cur.Domain, d.Domain) {
			return ErrConflict
		}
	}
	now := time.Now().UTC()
	if d.ID == uuid.Nil {
		d.ID = uuid.New()
	}
	if d.Purpose == "" {
		d.Purpose = "shared_sub"
	}
	if d.Status == "" {
		d.Status = "pending"
	}
	if d.Provider == "" {
		d.Provider = "letsencrypt"
	}
	d.CreatedAt = now
	d.UpdatedAt = now
	m.domainsSSL[d.ID] = cloneDomainSSL(*d)
	return nil
}

func (m *MemoryStore) GetDomainSSLByID(_ context.Context, id uuid.UUID) (*DomainSSL, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.domainsSSL[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneDomainSSL(d)
	return &cp, nil
}

func (m *MemoryStore) ListDomainsSSL(_ context.Context) ([]DomainSSL, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DomainSSL, 0, len(m.domainsSSL))
	for _, d := range m.domainsSSL {
		out = append(out, cloneDomainSSL(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateDomainSSL(_ context.Context, d *DomainSSL) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.domainsSSL[d.ID]; !ok {
		return ErrNotFound
	}
	d.UpdatedAt = time.Now().UTC()
	m.domainsSSL[d.ID] = cloneDomainSSL(*d)
	return nil
}

func (m *MemoryStore) SetDefaultSharedSubDomain(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.domainsSSL[id]
	if !ok {
		return ErrNotFound
	}
	for k, d := range m.domainsSSL {
		if d.Purpose == "shared_sub" {
			d.IsDefaultSub = (k == id)
			m.domainsSSL[k] = d
		}
	}
	target.IsDefaultSub = true
	m.domainsSSL[id] = target
	return nil
}

func (m *MemoryStore) DeleteDomainSSL(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.domainsSSL[id]; !ok {
		return ErrNotFound
	}
	delete(m.domainsSSL, id)
	return nil
}

func (m *MemoryStore) CreateWebhook(_ context.Context, wh *WebhookEndpoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if wh.ID == uuid.Nil {
		wh.ID = uuid.New()
	}
	wh.CreatedAt = now
	wh.UpdatedAt = now
	m.webhooks[wh.ID] = cloneWebhook(*wh)
	return nil
}

func (m *MemoryStore) GetWebhookByID(_ context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*WebhookEndpoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	w, ok := m.webhooks[id]
	if !ok {
		return nil, ErrNotFound
	}
	if tenantAdminID != nil && w.AdminID != *tenantAdminID {
		return nil, ErrNotFound
	}
	cp := cloneWebhook(w)
	return &cp, nil
}

func (m *MemoryStore) ListWebhooks(_ context.Context, tenantAdminID *uuid.UUID) ([]WebhookEndpoint, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]WebhookEndpoint, 0, len(m.webhooks))
	for _, w := range m.webhooks {
		if tenantAdminID != nil && w.AdminID != *tenantAdminID {
			continue
		}
		out = append(out, cloneWebhook(w))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateWebhook(_ context.Context, wh *WebhookEndpoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.webhooks[wh.ID]; !ok {
		return ErrNotFound
	}
	wh.UpdatedAt = time.Now().UTC()
	m.webhooks[wh.ID] = cloneWebhook(*wh)
	return nil
}

func (m *MemoryStore) DeleteWebhook(_ context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.webhooks[id]
	if !ok {
		return ErrNotFound
	}
	if tenantAdminID != nil && w.AdminID != *tenantAdminID {
		return ErrNotFound
	}
	delete(m.webhooks, id)
	return nil
}

func (m *MemoryStore) InsertUpdaterRun(_ context.Context, run *UpdaterRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if run.ID == uuid.Nil {
		run.ID = uuid.New()
	}
	if run.CreatedAt.IsZero() {
		run.CreatedAt = time.Now().UTC()
	}
	m.updaterRuns = append(m.updaterRuns, *run)
	return nil
}

func (m *MemoryStore) ListUpdaterRuns(_ context.Context, limit int) ([]UpdaterRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 20
	}
	out := make([]UpdaterRun, 0, limit)
	for i := len(m.updaterRuns) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.updaterRuns[i])
	}
	return out, nil
}

func (m *MemoryStore) ListAllSettings(_ context.Context) (map[string]json.RawMessage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]json.RawMessage, len(m.settings))
	for k, v := range m.settings {
		cp := make([]byte, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out, nil
}

func inRangeUTC(ts, start, end time.Time) bool {
	return !ts.Before(start) && !ts.After(end)
}

func (m *MemoryStore) CountHistoryInRange(_ context.Context, start, end time.Time) (*HistoryPurgePreview, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var prev HistoryPurgePreview
	for _, a := range m.audits {
		if inRangeUTC(a.CreatedAt, start, end) {
			prev.AuditLogsCount++
		}
	}
	for _, c := range m.connLogs {
		if inRangeUTC(c.CreatedAt, start, end) {
			prev.ConnectionLogsCount++
		}
	}
	for _, s := range m.usageSamples {
		if inRangeUTC(s.BucketAt, start, end) {
			prev.UsageSamplesCount++
		}
	}
	prev.TotalAffectedRecords = prev.AuditLogsCount + prev.ConnectionLogsCount + prev.UsageSamplesCount
	return &prev, nil
}

func (m *MemoryStore) PurgeHistoryInRange(_ context.Context, start, end time.Time) (*HistoryPurgePreview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var res HistoryPurgePreview
	currentHour := time.Now().UTC().Truncate(time.Hour)

	keptAudits := make([]AuditLog, 0, len(m.audits))
	for _, a := range m.audits {
		if inRangeUTC(a.CreatedAt, start, end) {
			res.AuditLogsCount++
		} else {
			keptAudits = append(keptAudits, a)
		}
	}
	m.audits = keptAudits

	keptConn := make([]ConnectionLog, 0, len(m.connLogs))
	for _, c := range m.connLogs {
		if inRangeUTC(c.CreatedAt, start, end) {
			res.ConnectionLogsCount++
		} else {
			keptConn = append(keptConn, c)
		}
	}
	m.connLogs = keptConn

	// Never purge usage samples from the current hour (SPEC.md §10).
	keptSamples := make([]UserUsageSample, 0, len(m.usageSamples))
	for _, s := range m.usageSamples {
		if inRangeUTC(s.BucketAt, start, end) && s.BucketAt.Before(currentHour) {
			res.UsageSamplesCount++
		} else {
			keptSamples = append(keptSamples, s)
		}
	}
	m.usageSamples = keptSamples

	res.TotalAffectedRecords = res.AuditLogsCount + res.ConnectionLogsCount + res.UsageSamplesCount
	return &res, nil
}

func (m *MemoryStore) PruneLogs(_ context.Context, maxAuditRows, maxConnRows int) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var pruned int64
	if maxAuditRows > 0 && len(m.audits) > maxAuditRows {
		diff := len(m.audits) - maxAuditRows
		m.audits = m.audits[diff:]
		pruned += int64(diff)
	}
	if maxConnRows > 0 && len(m.connLogs) > maxConnRows {
		diff := len(m.connLogs) - maxConnRows
		m.connLogs = m.connLogs[diff:]
		pruned += int64(diff)
	}
	return pruned, nil
}
