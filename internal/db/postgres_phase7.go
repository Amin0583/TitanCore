package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (p *PostgresStore) AdjustAdminWalletAtomic(ctx context.Context, adminID uuid.UUID, fn func(admin *Admin) (WalletTransaction, error)) (*WalletTransaction, error) {
	dbTx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = dbTx.Rollback(ctx) }()

	var a Admin
	var grBytes, anBytes, apBytes, aoBytes []byte
	err = dbTx.QueryRow(ctx, `
		SELECT id, username, role_id, is_super, is_active, quota_bytes, used_bytes,
			lifetime_used_bytes, max_users, guardrails_json, allowed_nodes_json,
			allowed_protocols_json, allowed_outbounds_json, username_prefix,
			brand_name, support_text, support_url, custom_sub_domain,
			price_per_gb, allow_negative_balance, debt_limit, balance_amount
		FROM admins WHERE id = $1 FOR UPDATE`, adminID).Scan(
		&a.ID, &a.Username, &a.RoleID, &a.IsSuper, &a.IsActive, &a.QuotaBytes, &a.UsedBytes,
		&a.LifetimeUsedBytes, &a.MaxUsers, &grBytes, &anBytes,
		&apBytes, &aoBytes, &a.UsernamePrefix,
		&a.BrandName, &a.SupportText, &a.SupportURL, &a.CustomSubDomain,
		&a.PricePerGB, &a.AllowNegativeBalance, &a.DebtLimit, &a.BalanceAmount,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(grBytes, &a.Guardrails)
	_ = json.Unmarshal(anBytes, &a.AllowedNodes)
	_ = json.Unmarshal(apBytes, &a.AllowedProtocols)
	_ = json.Unmarshal(aoBytes, &a.AllowedOutbounds)

	tx, err := fn(&a)
	if err != nil {
		return nil, err
	}

	if _, err := dbTx.Exec(ctx, `
		UPDATE admins SET quota_bytes=$2, balance_amount=$3, updated_at=NOW() WHERE id=$1`,
		adminID, a.QuotaBytes, a.BalanceAmount); err != nil {
		return nil, mapPGError(err)
	}

	if tx.ID == uuid.Nil {
		tx.ID = uuid.New()
	}
	if tx.Status == "" {
		tx.Status = "completed"
	}
	tx.AdminID = adminID
	tx.BalanceAfter = a.BalanceAmount
	tx.QuotaAfter = a.QuotaBytes

	err = dbTx.QueryRow(ctx, `
		INSERT INTO wallet_transactions (
			id, admin_id, actor_admin_id, actor_username, kind, status,
			amount, quota_bytes, price_per_gb, balance_after, quota_after,
			tx_ref, note, admin_note
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		RETURNING created_at`,
		tx.ID, tx.AdminID, tx.ActorAdminID, tx.ActorUsername, tx.Kind, tx.Status,
		tx.Amount, tx.QuotaBytes, tx.PricePerGB, tx.BalanceAfter, tx.QuotaAfter,
		tx.TXRef, tx.Note, tx.AdminNote,
	).Scan(&tx.CreatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	if err := dbTx.Commit(ctx); err != nil {
		return nil, err
	}
	return &tx, nil
}

func (p *PostgresStore) CreateWalletTransaction(ctx context.Context, tx *WalletTransaction) error {
	if tx.ID == uuid.Nil {
		tx.ID = uuid.New()
	}
	if tx.Status == "" {
		tx.Status = "completed"
	}
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO wallet_transactions (
			id, admin_id, actor_admin_id, actor_username, kind, status,
			amount, quota_bytes, price_per_gb, balance_after, quota_after,
			tx_ref, note, admin_note
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		RETURNING created_at`,
		tx.ID, tx.AdminID, tx.ActorAdminID, tx.ActorUsername, tx.Kind, tx.Status,
		tx.Amount, tx.QuotaBytes, tx.PricePerGB, tx.BalanceAfter, tx.QuotaAfter,
		tx.TXRef, tx.Note, tx.AdminNote,
	).Scan(&tx.CreatedAt))
}

func (p *PostgresStore) GetWalletTransactionByID(ctx context.Context, id uuid.UUID) (*WalletTransaction, error) {
	var t WalletTransaction
	err := p.pool.QueryRow(ctx, `
		SELECT id, admin_id, actor_admin_id, actor_username, kind, status,
			amount, quota_bytes, price_per_gb, balance_after, quota_after,
			tx_ref, note, admin_note, reviewed_by, reviewed_at, created_at
		FROM wallet_transactions WHERE id = $1`, id).Scan(
		&t.ID, &t.AdminID, &t.ActorAdminID, &t.ActorUsername, &t.Kind, &t.Status,
		&t.Amount, &t.QuotaBytes, &t.PricePerGB, &t.BalanceAfter, &t.QuotaAfter,
		&t.TXRef, &t.Note, &t.AdminNote, &t.ReviewedBy, &t.ReviewedAt, &t.CreatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	return &t, nil
}

func (p *PostgresStore) ProcessTopUpRequestAtomic(ctx context.Context, txID uuid.UUID, approve bool, reviewerID uuid.UUID, adminNote string) (*WalletTransaction, error) {
	dbTx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = dbTx.Rollback(ctx) }()

	var t WalletTransaction
	err = dbTx.QueryRow(ctx, `
		SELECT id, admin_id, actor_admin_id, actor_username, kind, status,
			amount, quota_bytes, price_per_gb, tx_ref, note, created_at
		FROM wallet_transactions WHERE id = $1 FOR UPDATE`, txID).Scan(
		&t.ID, &t.AdminID, &t.ActorAdminID, &t.ActorUsername, &t.Kind, &t.Status,
		&t.Amount, &t.QuotaBytes, &t.PricePerGB, &t.TXRef, &t.Note, &t.CreatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	if t.Kind != "topup_request" || t.Status != "pending" {
		return nil, ErrConflict
	}

	var bal float64
	var quota int64
	if err := dbTx.QueryRow(ctx, `SELECT balance_amount, quota_bytes FROM admins WHERE id = $1 FOR UPDATE`, t.AdminID).Scan(&bal, &quota); err != nil {
		return nil, mapPGError(err)
	}
	newStatus := "rejected"
	if approve {
		bal += t.Amount
		newStatus = "approved"
		if _, err := dbTx.Exec(ctx, `UPDATE admins SET balance_amount=$2, updated_at=NOW() WHERE id=$1`, t.AdminID, bal); err != nil {
			return nil, mapPGError(err)
		}
	}
	now := time.Now().UTC()
	t.Status = newStatus
	t.BalanceAfter = bal
	t.QuotaAfter = quota
	t.AdminNote = adminNote
	t.ReviewedBy = &reviewerID
	t.ReviewedAt = &now

	if _, err := dbTx.Exec(ctx, `
		UPDATE wallet_transactions
		SET status=$2, balance_after=$3, quota_after=$4, admin_note=$5, reviewed_by=$6, reviewed_at=$7
		WHERE id=$1`,
		t.ID, t.Status, t.BalanceAfter, t.QuotaAfter, t.AdminNote, t.ReviewedBy, t.ReviewedAt); err != nil {
		return nil, mapPGError(err)
	}
	if err := dbTx.Commit(ctx); err != nil {
		return nil, err
	}
	return &t, nil
}

func (p *PostgresStore) ListWalletTransactions(ctx context.Context, f WalletFilter) ([]WalletTransaction, error) {
	var conds []string
	var args []any
	addCond := func(sql string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf(sql, len(args)))
	}
	if f.AdminID != nil {
		addCond("admin_id = $%d", *f.AdminID)
	}
	if f.Kind != "" {
		addCond("kind = $%d", f.Kind)
	}
	if f.Status != "" {
		addCond("status = $%d", f.Status)
	}
	if f.AccountType == "money" {
		conds = append(conds, "amount <> 0")
	} else if f.AccountType == "quota" {
		conds = append(conds, "quota_bytes <> 0")
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	args = append(args, limit)
	q := fmt.Sprintf(`
		SELECT id, admin_id, actor_admin_id, actor_username, kind, status,
			amount, quota_bytes, price_per_gb, balance_after, quota_after,
			tx_ref, note, admin_note, reviewed_by, reviewed_at, created_at
		FROM wallet_transactions %s ORDER BY created_at DESC LIMIT $%d`, where, len(args))
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WalletTransaction
	for rows.Next() {
		var t WalletTransaction
		if err := rows.Scan(
			&t.ID, &t.AdminID, &t.ActorAdminID, &t.ActorUsername, &t.Kind, &t.Status,
			&t.Amount, &t.QuotaBytes, &t.PricePerGB, &t.BalanceAfter, &t.QuotaAfter,
			&t.TXRef, &t.Note, &t.AdminNote, &t.ReviewedBy, &t.ReviewedAt, &t.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CreateAnnouncement(ctx context.Context, a *Announcement) error {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	if a.Severity == "" {
		a.Severity = "info"
	}
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO announcements (id, title, body, severity, target_admin_id, is_pinned, is_active, created_by, created_by_name, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING created_at, updated_at`,
		a.ID, a.Title, a.Body, a.Severity, a.TargetAdminID, a.IsPinned, a.IsActive, a.CreatedBy, a.CreatedByName, a.ExpiresAt,
	).Scan(&a.CreatedAt, &a.UpdatedAt))
}

func (p *PostgresStore) ListAnnouncements(ctx context.Context, targetAdminID *uuid.UUID, onlyActive bool) ([]Announcement, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, title, body, severity, target_admin_id, is_pinned, is_active, created_by, created_by_name, expires_at, created_at, updated_at
		FROM announcements
		WHERE ($1::bool = FALSE OR (is_active = TRUE AND (expires_at IS NULL OR expires_at > NOW())))
		  AND ($2::uuid IS NULL OR target_admin_id IS NULL OR target_admin_id = $2)
		ORDER BY is_pinned DESC, created_at DESC`,
		onlyActive, targetAdminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Announcement
	for rows.Next() {
		var a Announcement
		if err := rows.Scan(&a.ID, &a.Title, &a.Body, &a.Severity, &a.TargetAdminID, &a.IsPinned, &a.IsActive, &a.CreatedBy, &a.CreatedByName, &a.ExpiresAt, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateAnnouncement(ctx context.Context, a *Announcement) error {
	ct, err := p.pool.Exec(ctx, `
		UPDATE announcements SET title=$2, body=$3, severity=$4, is_pinned=$5, is_active=$6, expires_at=$7, updated_at=NOW()
		WHERE id=$1`, a.ID, a.Title, a.Body, a.Severity, a.IsPinned, a.IsActive, a.ExpiresAt)
	if err != nil {
		return mapPGError(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteAnnouncement(ctx context.Context, id uuid.UUID) error {
	ct, err := p.pool.Exec(ctx, `DELETE FROM announcements WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateNetwatchRule(ctx context.Context, r *NetwatchRule) error {
	if r.ID == uuid.Nil {
		r.ID = uuid.New()
	}
	if r.LastState == "" {
		r.LastState = "unknown"
	}
	actJSON, _ := json.Marshal(r.Actions)
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO netwatch_rules (
			id, name, target_type, target_id, probe_type, probe_target,
			interval_sec, timeout_ms, fail_threshold, consecutive_fails,
			actions_json, webhook_url, backup_target_id, is_enabled,
			last_state, last_latency_ms, last_error, last_checked_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		RETURNING created_at, updated_at`,
		r.ID, r.Name, r.TargetType, r.TargetID, r.ProbeType, r.ProbeTarget,
		r.IntervalSec, r.TimeoutMS, r.FailThreshold, r.ConsecutiveFails,
		actJSON, r.WebhookURL, r.BackupTargetID, r.IsEnabled,
		r.LastState, r.LastLatencyMS, r.LastError, r.LastCheckedAt,
	).Scan(&r.CreatedAt, &r.UpdatedAt))
}

func scanNetwatchRule(row pgx.Row) (*NetwatchRule, error) {
	var r NetwatchRule
	var actBytes []byte
	err := row.Scan(
		&r.ID, &r.Name, &r.TargetType, &r.TargetID, &r.ProbeType, &r.ProbeTarget,
		&r.IntervalSec, &r.TimeoutMS, &r.FailThreshold, &r.ConsecutiveFails,
		&actBytes, &r.WebhookURL, &r.BackupTargetID, &r.IsEnabled,
		&r.LastState, &r.LastLatencyMS, &r.LastError, &r.LastCheckedAt, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(actBytes, &r.Actions)
	return &r, nil
}

const netwatchCols = `id, name, target_type, target_id, probe_type, probe_target,
	interval_sec, timeout_ms, fail_threshold, consecutive_fails,
	actions_json, webhook_url, backup_target_id, is_enabled,
	last_state, last_latency_ms, last_error, last_checked_at, created_at, updated_at`

func (p *PostgresStore) GetNetwatchRuleByID(ctx context.Context, id uuid.UUID) (*NetwatchRule, error) {
	return scanNetwatchRule(p.pool.QueryRow(ctx, `SELECT `+netwatchCols+` FROM netwatch_rules WHERE id=$1`, id))
}

func (p *PostgresStore) ListNetwatchRules(ctx context.Context) ([]NetwatchRule, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+netwatchCols+` FROM netwatch_rules ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetwatchRule
	for rows.Next() {
		r, err := scanNetwatchRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateNetwatchRule(ctx context.Context, r *NetwatchRule) error {
	actJSON, _ := json.Marshal(r.Actions)
	ct, err := p.pool.Exec(ctx, `
		UPDATE netwatch_rules SET
			name=$2, target_type=$3, target_id=$4, probe_type=$5, probe_target=$6,
			interval_sec=$7, timeout_ms=$8, fail_threshold=$9, consecutive_fails=$10,
			actions_json=$11, webhook_url=$12, backup_target_id=$13, is_enabled=$14,
			last_state=$15, last_latency_ms=$16, last_error=$17, last_checked_at=$18, updated_at=NOW()
		WHERE id=$1`,
		r.ID, r.Name, r.TargetType, r.TargetID, r.ProbeType, r.ProbeTarget,
		r.IntervalSec, r.TimeoutMS, r.FailThreshold, r.ConsecutiveFails,
		actJSON, r.WebhookURL, r.BackupTargetID, r.IsEnabled,
		r.LastState, r.LastLatencyMS, r.LastError, r.LastCheckedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteNetwatchRule(ctx context.Context, id uuid.UUID) error {
	ct, err := p.pool.Exec(ctx, `DELETE FROM netwatch_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) InsertConnectionLog(ctx context.Context, entry *ConnectionLog) error {
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO connection_logs (user_id, username, node_id, protocol, event, public_ip, tunnel_ip, isp, province, country, rx_bytes, tx_bytes, duration_sec, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		RETURNING id, created_at`,
		entry.UserID, entry.Username, entry.NodeID, entry.Protocol, entry.Event,
		entry.PublicIP, entry.TunnelIP, entry.ISP, entry.Province, entry.Country,
		entry.RXBytes, entry.TXBytes, entry.DurationSec, entry.Detail,
	).Scan(&entry.ID, &entry.CreatedAt))
}

func (p *PostgresStore) ListConnectionLogs(ctx context.Context, userID *uuid.UUID, limit int) ([]ConnectionLog, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, username, node_id, protocol, event, public_ip, tunnel_ip, isp, province, country, rx_bytes, tx_bytes, duration_sec, detail, created_at
		FROM connection_logs
		WHERE ($1::uuid IS NULL OR user_id = $1)
		ORDER BY created_at DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConnectionLog
	for rows.Next() {
		var c ConnectionLog
		if err := rows.Scan(&c.ID, &c.UserID, &c.Username, &c.NodeID, &c.Protocol, &c.Event, &c.PublicIP, &c.TunnelIP, &c.ISP, &c.Province, &c.Country, &c.RXBytes, &c.TXBytes, &c.DurationSec, &c.Detail, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListAllDevices(ctx context.Context) ([]UserDevice, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, node_id, protocol, device_id, client_app, os, public_ip, tunnel_ip, isp, province, country, rx_bytes, tx_bytes, last_seen_at, is_online
		FROM user_devices ORDER BY last_seen_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserDevice
	for rows.Next() {
		var d UserDevice
		if err := rows.Scan(&d.ID, &d.UserID, &d.NodeID, &d.Protocol, &d.DeviceID, &d.ClientApp, &d.OS, &d.PublicIP, &d.TunnelIP, &d.ISP, &d.Province, &d.Country, &d.RXBytes, &d.TXBytes, &d.LastSeenAt, &d.IsOnline); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListAllUsageSamples(ctx context.Context, since time.Time) ([]UserUsageSample, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, bucket_at, rx_bytes, tx_bytes, billable_bytes
		FROM user_usage_samples WHERE bucket_at >= $1 ORDER BY bucket_at ASC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserUsageSample
	for rows.Next() {
		var s UserUsageSample
		if err := rows.Scan(&s.ID, &s.UserID, &s.BucketAt, &s.RXBytes, &s.TXBytes, &s.BillableBytes); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
