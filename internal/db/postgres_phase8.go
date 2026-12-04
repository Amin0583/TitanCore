package db

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const domainCols = `id, domain, purpose, admin_id, is_default_sub, status, provider, cert_pem_enc, key_pem_enc, expires_at, auto_renew, last_error, created_at, updated_at`

func scanDomainSSL(row pgx.Row) (*DomainSSL, error) {
	var d DomainSSL
	err := row.Scan(
		&d.ID, &d.Domain, &d.Purpose, &d.AdminID, &d.IsDefaultSub,
		&d.Status, &d.Provider, &d.CertPEMEnc, &d.KeyPEMEnc,
		&d.ExpiresAt, &d.AutoRenew, &d.LastError, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	return &d, nil
}

func (p *PostgresStore) CreateDomainSSL(ctx context.Context, d *DomainSSL) error {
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
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO domains_ssl (id, domain, purpose, admin_id, is_default_sub, status, provider, cert_pem_enc, key_pem_enc, expires_at, auto_renew, last_error)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING created_at, updated_at`,
		d.ID, d.Domain, d.Purpose, d.AdminID, d.IsDefaultSub, d.Status, d.Provider, d.CertPEMEnc, d.KeyPEMEnc, d.ExpiresAt, d.AutoRenew, d.LastError,
	).Scan(&d.CreatedAt, &d.UpdatedAt))
}

func (p *PostgresStore) GetDomainSSLByID(ctx context.Context, id uuid.UUID) (*DomainSSL, error) {
	return scanDomainSSL(p.pool.QueryRow(ctx, `SELECT `+domainCols+` FROM domains_ssl WHERE id=$1`, id))
}

func (p *PostgresStore) ListDomainsSSL(ctx context.Context) ([]DomainSSL, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+domainCols+` FROM domains_ssl ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainSSL
	for rows.Next() {
		d, err := scanDomainSSL(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateDomainSSL(ctx context.Context, d *DomainSSL) error {
	ct, err := p.pool.Exec(ctx, `
		UPDATE domains_ssl SET purpose=$2, admin_id=$3, is_default_sub=$4, status=$5, provider=$6,
			cert_pem_enc=$7, key_pem_enc=$8, expires_at=$9, auto_renew=$10, last_error=$11, updated_at=NOW()
		WHERE id=$1`,
		d.ID, d.Purpose, d.AdminID, d.IsDefaultSub, d.Status, d.Provider,
		d.CertPEMEnc, d.KeyPEMEnc, d.ExpiresAt, d.AutoRenew, d.LastError,
	)
	if err != nil {
		return mapPGError(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) SetDefaultSharedSubDomain(ctx context.Context, id uuid.UUID) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE domains_ssl SET is_default_sub = FALSE WHERE purpose = 'shared_sub'`); err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, `UPDATE domains_ssl SET is_default_sub = TRUE, updated_at = NOW() WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) DeleteDomainSSL(ctx context.Context, id uuid.UUID) error {
	ct, err := p.pool.Exec(ctx, `DELETE FROM domains_ssl WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scanWebhook(row pgx.Row) (*WebhookEndpoint, error) {
	var w WebhookEndpoint
	var evBytes []byte
	err := row.Scan(&w.ID, &w.AdminID, &w.Name, &w.URL, &w.SecretEnc, &evBytes, &w.IsEnabled, &w.LastStatusCode, &w.LastError, &w.LastDeliveredAt, &w.CreatedAt, &w.UpdatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(evBytes, &w.Events)
	return &w, nil
}

const webhookCols = `id, admin_id, name, url, secret_enc, events_json, is_enabled, last_status_code, last_error, last_delivered_at, created_at, updated_at`

func (p *PostgresStore) CreateWebhook(ctx context.Context, wh *WebhookEndpoint) error {
	if wh.ID == uuid.Nil {
		wh.ID = uuid.New()
	}
	evJSON, _ := json.Marshal(wh.Events)
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO webhook_endpoints (id, admin_id, name, url, secret_enc, events_json, is_enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at, updated_at`,
		wh.ID, wh.AdminID, wh.Name, wh.URL, wh.SecretEnc, evJSON, wh.IsEnabled,
	).Scan(&wh.CreatedAt, &wh.UpdatedAt))
}

func (p *PostgresStore) GetWebhookByID(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*WebhookEndpoint, error) {
	return scanWebhook(p.pool.QueryRow(ctx, `
		SELECT `+webhookCols+` FROM webhook_endpoints WHERE id=$1 AND ($2::uuid IS NULL OR admin_id=$2)`, id, tenantAdminID))
}

func (p *PostgresStore) ListWebhooks(ctx context.Context, tenantAdminID *uuid.UUID) ([]WebhookEndpoint, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT `+webhookCols+` FROM webhook_endpoints WHERE ($1::uuid IS NULL OR admin_id=$1) ORDER BY created_at ASC`, tenantAdminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebhookEndpoint
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateWebhook(ctx context.Context, wh *WebhookEndpoint) error {
	evJSON, _ := json.Marshal(wh.Events)
	ct, err := p.pool.Exec(ctx, `
		UPDATE webhook_endpoints SET name=$2, url=$3, secret_enc=$4, events_json=$5, is_enabled=$6,
			last_status_code=$7, last_error=$8, last_delivered_at=$9, updated_at=NOW()
		WHERE id=$1`,
		wh.ID, wh.Name, wh.URL, wh.SecretEnc, evJSON, wh.IsEnabled, wh.LastStatusCode, wh.LastError, wh.LastDeliveredAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteWebhook(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error {
	ct, err := p.pool.Exec(ctx, `DELETE FROM webhook_endpoints WHERE id=$1 AND ($2::uuid IS NULL OR admin_id=$2)`, id, tenantAdminID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) InsertUpdaterRun(ctx context.Context, run *UpdaterRun) error {
	if run.ID == uuid.Nil {
		run.ID = uuid.New()
	}
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO updater_runs (id, channel, from_version, to_version, status, output)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at`,
		run.ID, run.Channel, run.FromVersion, run.ToVersion, run.Status, run.Output,
	).Scan(&run.CreatedAt))
}

func (p *PostgresStore) ListUpdaterRuns(ctx context.Context, limit int) ([]UpdaterRun, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := p.pool.Query(ctx, `
		SELECT id, channel, from_version, to_version, status, output, created_at
		FROM updater_runs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UpdaterRun
	for rows.Next() {
		var r UpdaterRun
		if err := rows.Scan(&r.ID, &r.Channel, &r.FromVersion, &r.ToVersion, &r.Status, &r.Output, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListAllSettings(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := p.pool.Query(ctx, `SELECT key, value_json FROM system_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k string
		var v []byte
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = json.RawMessage(v)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountHistoryInRange(ctx context.Context, start, end time.Time) (*HistoryPurgePreview, error) {
	var prev HistoryPurgePreview
	_ = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE created_at BETWEEN $1 AND $2`, start, end).Scan(&prev.AuditLogsCount)
	_ = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM connection_logs WHERE created_at BETWEEN $1 AND $2`, start, end).Scan(&prev.ConnectionLogsCount)
	_ = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_usage_samples WHERE bucket_at BETWEEN $1 AND $2 AND bucket_at < date_trunc('hour', NOW())`, start, end).Scan(&prev.UsageSamplesCount)
	prev.TotalAffectedRecords = prev.AuditLogsCount + prev.ConnectionLogsCount + prev.UsageSamplesCount
	return &prev, nil
}

func (p *PostgresStore) PurgeHistoryInRange(ctx context.Context, start, end time.Time) (*HistoryPurgePreview, error) {
	var res HistoryPurgePreview
	c1, err := p.pool.Exec(ctx, `DELETE FROM audit_logs WHERE created_at BETWEEN $1 AND $2`, start, end)
	if err != nil {
		return nil, err
	}
	res.AuditLogsCount = c1.RowsAffected()

	c2, err := p.pool.Exec(ctx, `DELETE FROM connection_logs WHERE created_at BETWEEN $1 AND $2`, start, end)
	if err != nil {
		return nil, err
	}
	res.ConnectionLogsCount = c2.RowsAffected()

	c3, err := p.pool.Exec(ctx, `DELETE FROM user_usage_samples WHERE bucket_at BETWEEN $1 AND $2 AND bucket_at < date_trunc('hour', NOW())`, start, end)
	if err != nil {
		return nil, err
	}
	res.UsageSamplesCount = c3.RowsAffected()
	res.TotalAffectedRecords = res.AuditLogsCount + res.ConnectionLogsCount + res.UsageSamplesCount
	return &res, nil
}

func (p *PostgresStore) PruneLogs(ctx context.Context, maxAuditRows, maxConnRows int) (int64, error) {
	var pruned int64
	if maxAuditRows > 0 {
		ct, err := p.pool.Exec(ctx, `
			DELETE FROM audit_logs WHERE id IN (
				SELECT id FROM audit_logs ORDER BY created_at DESC OFFSET $1
			)`, maxAuditRows)
		if err != nil {
			return pruned, err
		}
		pruned += ct.RowsAffected()
	}
	if maxConnRows > 0 {
		ct, err := p.pool.Exec(ctx, `
			DELETE FROM connection_logs WHERE id IN (
				SELECT id FROM connection_logs ORDER BY created_at DESC OFFSET $1
			)`, maxConnRows)
		if err != nil {
			return pruned, err
		}
		pruned += ct.RowsAffected()
	}
	return pruned, nil
}
