package db

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const tunnelCols = `
	id, name, method, entry_node_id, exit_node_id, mode, use_ipv6,
	port, connect_host, mtu, iran_direct, rotate_interval, last_rotated_at,
	backup_tunnel_id, method_config_json, is_active, health_status,
	latency_ms, packet_loss, speed_mbps, stability_24h, last_checked_at,
	created_at, updated_at`

func scanTunnel(row pgx.Row) (*Tunnel, error) {
	var t Tunnel
	err := row.Scan(
		&t.ID, &t.Name, &t.Method, &t.EntryNodeID, &t.ExitNodeID, &t.Mode, &t.UseIPv6,
		&t.Port, &t.ConnectHost, &t.MTU, &t.IranDirect, &t.RotateInterval, &t.LastRotatedAt,
		&t.BackupTunnelID, &t.MethodConfig, &t.IsActive, &t.HealthStatus,
		&t.LatencyMS, &t.PacketLoss, &t.SpeedMbps, &t.Stability24h, &t.LastCheckedAt,
		&t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	return &t, nil
}

func (p *PostgresStore) CreateTunnel(ctx context.Context, t *Tunnel) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	if t.Mode == "" {
		t.Mode = "normal"
	}
	if t.RotateInterval == "" {
		t.RotateInterval = "none"
	}
	if t.HealthStatus == "" {
		t.HealthStatus = "unknown"
	}
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO tunnels (
			id, name, method, entry_node_id, exit_node_id, mode, use_ipv6,
			port, connect_host, mtu, iran_direct, rotate_interval, last_rotated_at,
			backup_tunnel_id, method_config_json, is_active, health_status,
			latency_ms, packet_loss, speed_mbps, stability_24h, last_checked_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22
		) RETURNING created_at, updated_at`,
		t.ID, t.Name, t.Method, t.EntryNodeID, t.ExitNodeID, t.Mode, t.UseIPv6,
		t.Port, t.ConnectHost, t.MTU, t.IranDirect, t.RotateInterval, t.LastRotatedAt,
		t.BackupTunnelID, nonEmptyJSON(t.MethodConfig), t.IsActive, t.HealthStatus,
		t.LatencyMS, t.PacketLoss, t.SpeedMbps, t.Stability24h, t.LastCheckedAt,
	).Scan(&t.CreatedAt, &t.UpdatedAt))
}

func (p *PostgresStore) GetTunnelByID(ctx context.Context, id uuid.UUID) (*Tunnel, error) {
	return scanTunnel(p.pool.QueryRow(ctx, `SELECT `+tunnelCols+` FROM tunnels WHERE id = $1`, id))
}

func (p *PostgresStore) ListTunnels(ctx context.Context) ([]Tunnel, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+tunnelCols+` FROM tunnels ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tunnel
	for rows.Next() {
		t, err := scanTunnel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateTunnel(ctx context.Context, t *Tunnel) error {
	return mapPGError(p.pool.QueryRow(ctx, `
		UPDATE tunnels SET
			name=$2, method=$3, entry_node_id=$4, exit_node_id=$5, mode=$6, use_ipv6=$7,
			port=$8, connect_host=$9, mtu=$10, iran_direct=$11, rotate_interval=$12, last_rotated_at=$13,
			backup_tunnel_id=$14, method_config_json=$15, is_active=$16, health_status=$17,
			latency_ms=$18, packet_loss=$19, speed_mbps=$20, stability_24h=$21, last_checked_at=$22,
			updated_at=NOW()
		WHERE id = $1 RETURNING updated_at`,
		t.ID, t.Name, t.Method, t.EntryNodeID, t.ExitNodeID, t.Mode, t.UseIPv6,
		t.Port, t.ConnectHost, t.MTU, t.IranDirect, t.RotateInterval, t.LastRotatedAt,
		t.BackupTunnelID, nonEmptyJSON(t.MethodConfig), t.IsActive, t.HealthStatus,
		t.LatencyMS, t.PacketLoss, t.SpeedMbps, t.Stability24h, t.LastCheckedAt,
	).Scan(&t.UpdatedAt))
}

func (p *PostgresStore) DeleteTunnel(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM tunnels WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ListNodeRoutesReferencingTunnel(ctx context.Context, tunnelID uuid.UUID) ([]NodeRoute, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT node_id, exit_type, default_target_id, tunnel_id, backup_tunnel_id, iran_direct,
			iran_direct_whitelist_json, udp_via_outbound, block_quic, config_host_override,
			custom_json_override, note, updated_at
		FROM node_routes
		WHERE tunnel_id = $1 OR (exit_type = 'tunnel' AND default_target_id = $1)`, tunnelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeRoute
	for rows.Next() {
		var r NodeRoute
		var wlRaw []byte
		if err := rows.Scan(&r.NodeID, &r.ExitType, &r.DefaultTargetID, &r.TunnelID, &r.BackupTunnelID, &r.IranDirect,
			&wlRaw, &r.UDPViaOutbound, &r.BlockQUIC, &r.ConfigHostOverride, &r.CustomJSONOverride, &r.Note, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
