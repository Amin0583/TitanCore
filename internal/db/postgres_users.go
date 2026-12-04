package db

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const userCols = `
	id, admin_id, username, ovpn_username, ovpn_password_enc, sub_token, download_password_enc,
	status, quota_bytes, used_bytes, lifetime_used_bytes, daily_quota_bytes, daily_used_bytes,
	last_daily_reset_at, reset_cycle, last_periodic_reset_at, expires_at, disabled_at,
	paused_seconds, conn_limit, speed_limit_mbps, burst_limit_mbps, burst_time_sec,
	fup_bytes, fup_speed_mbps, fair_usage_enabled, domestic_free_enabled, schedule_json,
	selected_outbound_id, cooldown_until, note, created_at, updated_at`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	var schedRaw []byte
	err := row.Scan(
		&u.ID, &u.AdminID, &u.Username, &u.OVPNUsername, &u.OVPNPasswordEnc, &u.SubToken, &u.DownloadPasswordEnc,
		&u.Status, &u.QuotaBytes, &u.UsedBytes, &u.LifetimeUsedBytes, &u.DailyQuotaBytes, &u.DailyUsedBytes,
		&u.LastDailyResetAt, &u.ResetCycle, &u.LastPeriodicResetAt, &u.ExpiresAt, &u.DisabledAt,
		&u.PausedSeconds, &u.ConnLimit, &u.SpeedLimitMbps, &u.BurstLimitMbps, &u.BurstTimeSec,
		&u.FUPBytes, &u.FUPSpeedMbps, &u.FairUsageEnabled, &u.DomesticFreeEnabled, &schedRaw,
		&u.SelectedOutboundID, &u.CooldownUntil, &u.Note, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(schedRaw, &u.Schedule)
	return &u, nil
}

func (p *PostgresStore) CreateUser(ctx context.Context, u *User) error {
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	if u.Status == "" {
		u.Status = "active"
	}
	if u.ResetCycle == "" {
		u.ResetCycle = "none"
	}
	schedRaw, _ := json.Marshal(u.Schedule)
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO users (
			id, admin_id, username, ovpn_username, ovpn_password_enc, sub_token, download_password_enc,
			status, quota_bytes, used_bytes, lifetime_used_bytes, daily_quota_bytes, daily_used_bytes,
			reset_cycle, expires_at, disabled_at, paused_seconds, conn_limit,
			speed_limit_mbps, burst_limit_mbps, burst_time_sec, fup_bytes, fup_speed_mbps,
			fair_usage_enabled, domestic_free_enabled, schedule_json, selected_outbound_id, cooldown_until, note
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29
		) RETURNING last_daily_reset_at, last_periodic_reset_at, created_at, updated_at`,
		u.ID, u.AdminID, u.Username, u.OVPNUsername, u.OVPNPasswordEnc, u.SubToken, u.DownloadPasswordEnc,
		u.Status, u.QuotaBytes, u.UsedBytes, u.LifetimeUsedBytes, u.DailyQuotaBytes, u.DailyUsedBytes,
		u.ResetCycle, u.ExpiresAt, u.DisabledAt, u.PausedSeconds, u.ConnLimit,
		u.SpeedLimitMbps, u.BurstLimitMbps, u.BurstTimeSec, u.FUPBytes, u.FUPSpeedMbps,
		u.FairUsageEnabled, u.DomesticFreeEnabled, schedRaw, u.SelectedOutboundID, u.CooldownUntil, u.Note,
	).Scan(&u.LastDailyResetAt, &u.LastPeriodicResetAt, &u.CreatedAt, &u.UpdatedAt))
}

func (p *PostgresStore) GetUserByID(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*User, error) {
	query := `SELECT ` + userCols + ` FROM users WHERE id = $1`
	args := []any{id}
	if tenantAdminID != nil {
		query += ` AND admin_id = $2`
		args = append(args, *tenantAdminID)
	}
	u, err := scanUser(p.pool.QueryRow(ctx, query, args...))
	if err != nil {
		return nil, err
	}
	u.Bindings, _ = p.ListUserBindings(ctx, u.ID)
	return u, nil
}

func (p *PostgresStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	u, err := scanUser(p.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE LOWER(username)=LOWER($1) OR LOWER(ovpn_username)=LOWER($1)`, username))
	if err != nil {
		return nil, err
	}
	u.Bindings, _ = p.ListUserBindings(ctx, u.ID)
	return u, nil
}

func (p *PostgresStore) GetUserBySubToken(ctx context.Context, token string) (*User, error) {
	u, err := scanUser(p.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE sub_token = $1`, token))
	if err != nil {
		return nil, err
	}
	u.Bindings, _ = p.ListUserBindings(ctx, u.ID)
	return u, nil
}

func (p *PostgresStore) ListUsers(ctx context.Context, tenantAdminID *uuid.UUID) ([]User, error) {
	query := `SELECT ` + userCols + ` FROM users`
	var args []any
	if tenantAdminID != nil {
		query += ` WHERE admin_id = $1`
		args = append(args, *tenantAdminID)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountUsersByAdmin(ctx context.Context, adminID uuid.UUID) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE admin_id = $1`, adminID).Scan(&n)
	return n, err
}

func (p *PostgresStore) UpdateUser(ctx context.Context, u *User) error {
	schedRaw, _ := json.Marshal(u.Schedule)
	return mapPGError(p.pool.QueryRow(ctx, `
		UPDATE users SET
			username=$2, ovpn_username=$3, ovpn_password_enc=$4, sub_token=$5, download_password_enc=$6,
			status=$7, quota_bytes=$8, used_bytes=$9, lifetime_used_bytes=$10, daily_quota_bytes=$11, daily_used_bytes=$12,
			last_daily_reset_at=$13, reset_cycle=$14, last_periodic_reset_at=$15, expires_at=$16, disabled_at=$17,
			paused_seconds=$18, conn_limit=$19, speed_limit_mbps=$20, burst_limit_mbps=$21, burst_time_sec=$22,
			fup_bytes=$23, fup_speed_mbps=$24, fair_usage_enabled=$25, domestic_free_enabled=$26, schedule_json=$27,
			selected_outbound_id=$28, cooldown_until=$29, note=$30, updated_at=NOW()
		WHERE id = $1 RETURNING updated_at`,
		u.ID, u.Username, u.OVPNUsername, u.OVPNPasswordEnc, u.SubToken, u.DownloadPasswordEnc,
		u.Status, u.QuotaBytes, u.UsedBytes, u.LifetimeUsedBytes, u.DailyQuotaBytes, u.DailyUsedBytes,
		u.LastDailyResetAt, u.ResetCycle, u.LastPeriodicResetAt, u.ExpiresAt, u.DisabledAt,
		u.PausedSeconds, u.ConnLimit, u.SpeedLimitMbps, u.BurstLimitMbps, u.BurstTimeSec,
		u.FUPBytes, u.FUPSpeedMbps, u.FairUsageEnabled, u.DomesticFreeEnabled, schedRaw,
		u.SelectedOutboundID, u.CooldownUntil, u.Note,
	).Scan(&u.UpdatedAt))
}

func (p *PostgresStore) DeleteUser(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error {
	query := `DELETE FROM users WHERE id = $1`
	args := []any{id}
	if tenantAdminID != nil {
		query += ` AND admin_id = $2`
		args = append(args, *tenantAdminID)
	}
	tag, err := p.pool.Exec(ctx, query, args...)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ReplaceUserBindings(ctx context.Context, userID uuid.UUID, bindings []UserNodeBinding) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM user_node_bindings WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, b := range bindings {
		if b.ID == uuid.Nil {
			b.ID = uuid.New()
		}
		pRaw, _ := json.Marshal(nonNilStrings(b.Protocols))
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_node_bindings (
				id, user_id, node_id, is_primary, protocols_json,
				wg_private_key_enc, wg_public_key, wg_ip,
				awg_private_key_enc, awg_public_key, awg_ip,
				ovpn_vip_port, ovpn_vip_subnet
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			b.ID, userID, b.NodeID, b.IsPrimary, pRaw,
			b.WGPrivateKeyEnc, b.WGPublicKey, b.WGIP,
			b.AWGPrivateKeyEnc, b.AWGPublicKey, b.AWGIP,
			b.OVPNVIPPort, b.OVPNVIPSubnet,
		); err != nil {
			return mapPGError(err)
		}
	}
	return tx.Commit(ctx)
}

func scanBindingRows(rows pgx.Rows) ([]UserNodeBinding, error) {
	var out []UserNodeBinding
	for rows.Next() {
		var b UserNodeBinding
		var pRaw []byte
		if err := rows.Scan(
			&b.ID, &b.UserID, &b.NodeID, &b.IsPrimary, &pRaw,
			&b.WGPrivateKeyEnc, &b.WGPublicKey, &b.WGIP,
			&b.AWGPrivateKeyEnc, &b.AWGPublicKey, &b.AWGIP,
			&b.OVPNVIPPort, &b.OVPNVIPSubnet, &b.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(pRaw, &b.Protocols)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListUserBindings(ctx context.Context, userID uuid.UUID) ([]UserNodeBinding, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, node_id, is_primary, protocols_json,
			wg_private_key_enc, wg_public_key, wg_ip,
			awg_private_key_enc, awg_public_key, awg_ip,
			ovpn_vip_port, ovpn_vip_subnet, created_at
		FROM user_node_bindings WHERE user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBindingRows(rows)
}

func (p *PostgresStore) ListBindingsByNode(ctx context.Context, nodeID uuid.UUID) ([]UserNodeBinding, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, node_id, is_primary, protocols_json,
			wg_private_key_enc, wg_public_key, wg_ip,
			awg_private_key_enc, awg_public_key, awg_ip,
			ovpn_vip_port, ovpn_vip_subnet, created_at
		FROM user_node_bindings WHERE node_id = $1`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBindingRows(rows)
}

func (p *PostgresStore) UpsertUserDevice(ctx context.Context, d *UserDevice) error {
	if d.ID == uuid.Nil {
		d.ID = uuid.New()
	}
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO user_devices (
			id, user_id, node_id, protocol, device_id, client_app, os,
			public_ip, tunnel_ip, isp, province, country, rx_bytes, tx_bytes, last_seen_at, is_online
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT (user_id, node_id, protocol, device_id) DO UPDATE SET
			client_app=EXCLUDED.client_app, os=EXCLUDED.os, public_ip=EXCLUDED.public_ip,
			tunnel_ip=EXCLUDED.tunnel_ip, isp=EXCLUDED.isp, province=EXCLUDED.province,
			country=EXCLUDED.country, rx_bytes=EXCLUDED.rx_bytes, tx_bytes=EXCLUDED.tx_bytes,
			last_seen_at=EXCLUDED.last_seen_at, is_online=EXCLUDED.is_online
		RETURNING id`,
		d.ID, d.UserID, d.NodeID, d.Protocol, d.DeviceID, d.ClientApp, d.OS,
		d.PublicIP, d.TunnelIP, d.ISP, d.Province, d.Country, d.RXBytes, d.TXBytes, d.LastSeenAt, d.IsOnline,
	).Scan(&d.ID))
}

func (p *PostgresStore) ListUserDevices(ctx context.Context, userID uuid.UUID) ([]UserDevice, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, node_id, protocol, device_id, client_app, os,
			public_ip, tunnel_ip, isp, province, country, rx_bytes, tx_bytes, last_seen_at, is_online
		FROM user_devices WHERE user_id = $1 ORDER BY last_seen_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserDevice
	for rows.Next() {
		var d UserDevice
		if err := rows.Scan(&d.ID, &d.UserID, &d.NodeID, &d.Protocol, &d.DeviceID, &d.ClientApp, &d.OS,
			&d.PublicIP, &d.TunnelIP, &d.ISP, &d.Province, &d.Country, &d.RXBytes, &d.TXBytes, &d.LastSeenAt, &d.IsOnline); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *PostgresStore) MarkUserDevicesOffline(ctx context.Context, userID uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `UPDATE user_devices SET is_online = FALSE WHERE user_id = $1`, userID)
	return err
}

func (p *PostgresStore) InsertUsageSample(ctx context.Context, s *UserUsageSample) error {
	if s.BucketAt.IsZero() {
		s.BucketAt = time.Now().UTC()
	}
	return p.pool.QueryRow(ctx, `
		INSERT INTO user_usage_samples (user_id, bucket_at, rx_bytes, tx_bytes, billable_bytes)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		s.UserID, s.BucketAt, s.RXBytes, s.TXBytes, s.BillableBytes,
	).Scan(&s.ID)
}

func (p *PostgresStore) ListUsageSamples(ctx context.Context, userID uuid.UUID, since time.Time) ([]UserUsageSample, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, bucket_at, rx_bytes, tx_bytes, billable_bytes
		FROM user_usage_samples WHERE user_id = $1 AND bucket_at >= $2 ORDER BY bucket_at ASC`, userID, since)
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
