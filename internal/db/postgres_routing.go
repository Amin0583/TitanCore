package db

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const outboundCols = `
	id, node_id, name, type, config_json, credentials_enc, chain_outbound_id,
	country_code, exit_ip, iface_name, table_id, fwmark,
	is_visible_to_users, is_default, sort_order, health_status,
	latency_ms, jitter_ms, speed_mbps, created_at, updated_at`

func scanOutbound(row pgx.Row) (*Outbound, error) {
	var ob Outbound
	err := row.Scan(
		&ob.ID, &ob.NodeID, &ob.Name, &ob.Type, &ob.ConfigJSON, &ob.CredentialsEnc, &ob.ChainOutboundID,
		&ob.CountryCode, &ob.ExitIP, &ob.IfaceName, &ob.TableID, &ob.FWMark,
		&ob.IsVisibleToUsers, &ob.IsDefault, &ob.SortOrder, &ob.HealthStatus,
		&ob.LatencyMS, &ob.JitterMS, &ob.SpeedMbps, &ob.CreatedAt, &ob.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	ob.HasCredentials = ob.CredentialsEnc != ""
	return &ob, nil
}

func (p *PostgresStore) CreateOutbound(ctx context.Context, ob *Outbound) error {
	if ob.ID == uuid.Nil {
		ob.ID = uuid.New()
	}
	if ob.HealthStatus == "" {
		ob.HealthStatus = "unknown"
	}
	err := p.pool.QueryRow(ctx, `
		INSERT INTO outbounds (
			id, node_id, name, type, config_json, credentials_enc, chain_outbound_id,
			country_code, exit_ip, iface_name, table_id, fwmark,
			is_visible_to_users, is_default, sort_order, health_status, latency_ms, jitter_ms, speed_mbps
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
		RETURNING created_at, updated_at`,
		ob.ID, ob.NodeID, ob.Name, ob.Type, nonEmptyJSON(ob.ConfigJSON), ob.CredentialsEnc, ob.ChainOutboundID,
		ob.CountryCode, ob.ExitIP, ob.IfaceName, ob.TableID, ob.FWMark,
		ob.IsVisibleToUsers, ob.IsDefault, ob.SortOrder, ob.HealthStatus, ob.LatencyMS, ob.JitterMS, ob.SpeedMbps,
	).Scan(&ob.CreatedAt, &ob.UpdatedAt)
	ob.HasCredentials = ob.CredentialsEnc != ""
	return mapPGError(err)
}

func (p *PostgresStore) GetOutboundByID(ctx context.Context, id uuid.UUID) (*Outbound, error) {
	return scanOutbound(p.pool.QueryRow(ctx, `SELECT `+outboundCols+` FROM outbounds WHERE id = $1`, id))
}

func (p *PostgresStore) ListOutboundsByNode(ctx context.Context, nodeID uuid.UUID) ([]Outbound, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+outboundCols+` FROM outbounds WHERE node_id = $1 ORDER BY sort_order ASC, created_at ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Outbound
	for rows.Next() {
		ob, err := scanOutbound(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ob)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateOutbound(ctx context.Context, ob *Outbound) error {
	err := p.pool.QueryRow(ctx, `
		UPDATE outbounds SET
			name=$2, type=$3, config_json=$4, credentials_enc=$5, chain_outbound_id=$6,
			country_code=$7, exit_ip=$8, iface_name=$9, table_id=$10, fwmark=$11,
			is_visible_to_users=$12, is_default=$13, sort_order=$14, health_status=$15,
			latency_ms=$16, jitter_ms=$17, speed_mbps=$18, updated_at=NOW()
		WHERE id = $1 RETURNING updated_at`,
		ob.ID, ob.Name, ob.Type, nonEmptyJSON(ob.ConfigJSON), ob.CredentialsEnc, ob.ChainOutboundID,
		ob.CountryCode, ob.ExitIP, ob.IfaceName, ob.TableID, ob.FWMark,
		ob.IsVisibleToUsers, ob.IsDefault, ob.SortOrder, ob.HealthStatus,
		ob.LatencyMS, ob.JitterMS, ob.SpeedMbps,
	).Scan(&ob.UpdatedAt)
	ob.HasCredentials = ob.CredentialsEnc != ""
	return mapPGError(err)
}

func (p *PostgresStore) DeleteOutbound(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM outbounds WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateOutboundPool(ctx context.Context, pool *OutboundPool) error {
	if pool.ID == uuid.Nil {
		pool.ID = uuid.New()
	}
	membersRaw, _ := json.Marshal(pool.MemberIDs)
	err := p.pool.QueryRow(ctx, `
		INSERT INTO outbound_pools (
			id, node_id, name, strategy, sticky_ttl_sec, member_ids_json,
			fallback_outbound_id, kill_switch, is_auto, country_code, is_visible_to_users, is_default
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING created_at, updated_at`,
		pool.ID, pool.NodeID, pool.Name, pool.Strategy, pool.StickyTTLSec, membersRaw,
		pool.FallbackOutboundID, pool.KillSwitch, pool.IsAuto, pool.CountryCode, pool.IsVisibleToUsers, pool.IsDefault,
	).Scan(&pool.CreatedAt, &pool.UpdatedAt)
	return mapPGError(err)
}

func scanPool(row pgx.Row) (*OutboundPool, error) {
	var pool OutboundPool
	var membersRaw []byte
	err := row.Scan(
		&pool.ID, &pool.NodeID, &pool.Name, &pool.Strategy, &pool.StickyTTLSec, &membersRaw,
		&pool.FallbackOutboundID, &pool.KillSwitch, &pool.IsAuto, &pool.CountryCode,
		&pool.IsVisibleToUsers, &pool.IsDefault, &pool.CreatedAt, &pool.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(membersRaw, &pool.MemberIDs)
	return &pool, nil
}

func (p *PostgresStore) GetOutboundPoolByID(ctx context.Context, id uuid.UUID) (*OutboundPool, error) {
	return scanPool(p.pool.QueryRow(ctx, `
		SELECT id, node_id, name, strategy, sticky_ttl_sec, member_ids_json,
			fallback_outbound_id, kill_switch, is_auto, country_code, is_visible_to_users, is_default, created_at, updated_at
		FROM outbound_pools WHERE id = $1`, id))
}

func (p *PostgresStore) ListOutboundPoolsByNode(ctx context.Context, nodeID uuid.UUID) ([]OutboundPool, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, node_id, name, strategy, sticky_ttl_sec, member_ids_json,
			fallback_outbound_id, kill_switch, is_auto, country_code, is_visible_to_users, is_default, created_at, updated_at
		FROM outbound_pools WHERE node_id = $1 ORDER BY created_at ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboundPool
	for rows.Next() {
		pl, err := scanPool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *pl)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateOutboundPool(ctx context.Context, pool *OutboundPool) error {
	membersRaw, _ := json.Marshal(pool.MemberIDs)
	err := p.pool.QueryRow(ctx, `
		UPDATE outbound_pools SET
			name=$2, strategy=$3, sticky_ttl_sec=$4, member_ids_json=$5,
			fallback_outbound_id=$6, kill_switch=$7, is_auto=$8, country_code=$9,
			is_visible_to_users=$10, is_default=$11, updated_at=NOW()
		WHERE id = $1 RETURNING updated_at`,
		pool.ID, pool.Name, pool.Strategy, pool.StickyTTLSec, membersRaw,
		pool.FallbackOutboundID, pool.KillSwitch, pool.IsAuto, pool.CountryCode,
		pool.IsVisibleToUsers, pool.IsDefault,
	).Scan(&pool.UpdatedAt)
	return mapPGError(err)
}

func (p *PostgresStore) DeleteOutboundPool(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM outbound_pools WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) GetNodeRoute(ctx context.Context, nodeID uuid.UUID) (*NodeRoute, error) {
	var r NodeRoute
	var wlRaw []byte
	err := p.pool.QueryRow(ctx, `
		SELECT node_id, exit_type, default_target_id, tunnel_id, backup_tunnel_id, iran_direct, iran_direct_whitelist_json,
			udp_via_outbound, block_quic, config_host_override, custom_json_override, note, updated_at
		FROM node_routes WHERE node_id = $1`, nodeID).
		Scan(&r.NodeID, &r.ExitType, &r.DefaultTargetID, &r.TunnelID, &r.BackupTunnelID, &r.IranDirect, &wlRaw,
			&r.UDPViaOutbound, &r.BlockQUIC, &r.ConfigHostOverride, &r.CustomJSONOverride, &r.Note, &r.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if _, nerr := p.GetNodeByID(ctx, nodeID); nerr != nil {
				return nil, nerr
			}
			return &NodeRoute{
				NodeID:         nodeID,
				ExitType:       "direct",
				IranDirect:     true,
				UDPViaOutbound: true,
			}, nil
		}
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(wlRaw, &r.IranDirectWhitelist)
	return &r, nil
}

func (p *PostgresStore) UpsertNodeRoute(ctx context.Context, r *NodeRoute) error {
	wlRaw, _ := json.Marshal(nonNilStrings(r.IranDirectWhitelist))
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO node_routes (
			node_id, exit_type, default_target_id, tunnel_id, backup_tunnel_id, iran_direct, iran_direct_whitelist_json,
			udp_via_outbound, block_quic, config_host_override, custom_json_override, note, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
		ON CONFLICT (node_id) DO UPDATE SET
			exit_type=EXCLUDED.exit_type, default_target_id=EXCLUDED.default_target_id,
			tunnel_id=EXCLUDED.tunnel_id, backup_tunnel_id=EXCLUDED.backup_tunnel_id,
			iran_direct=EXCLUDED.iran_direct, iran_direct_whitelist_json=EXCLUDED.iran_direct_whitelist_json,
			udp_via_outbound=EXCLUDED.udp_via_outbound, block_quic=EXCLUDED.block_quic,
			config_host_override=EXCLUDED.config_host_override, custom_json_override=EXCLUDED.custom_json_override,
			note=EXCLUDED.note, updated_at=NOW()
		RETURNING updated_at`,
		r.NodeID, r.ExitType, r.DefaultTargetID, r.TunnelID, r.BackupTunnelID, r.IranDirect, wlRaw,
		r.UDPViaOutbound, r.BlockQUIC, r.ConfigHostOverride, nonEmptyJSON(r.CustomJSONOverride), r.Note,
	).Scan(&r.UpdatedAt))
}

func (p *PostgresStore) CreateAddressList(ctx context.Context, list *AddressList) error {
	if list.ID == uuid.Nil {
		list.ID = uuid.New()
	}
	entriesRaw, _ := json.Marshal(nonNilStrings(list.Entries))
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO address_lists (id, name, type, entries_json)
		VALUES ($1,$2,$3,$4) RETURNING created_at, updated_at`,
		list.ID, list.Name, list.Type, entriesRaw,
	).Scan(&list.CreatedAt, &list.UpdatedAt))
}

func (p *PostgresStore) GetAddressListByID(ctx context.Context, id uuid.UUID) (*AddressList, error) {
	var l AddressList
	var entriesRaw []byte
	err := p.pool.QueryRow(ctx, `SELECT id, name, type, entries_json, created_at, updated_at FROM address_lists WHERE id = $1`, id).
		Scan(&l.ID, &l.Name, &l.Type, &entriesRaw, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(entriesRaw, &l.Entries)
	return &l, nil
}

func (p *PostgresStore) ListAddressLists(ctx context.Context) ([]AddressList, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, name, type, entries_json, created_at, updated_at FROM address_lists ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AddressList
	for rows.Next() {
		var l AddressList
		var entriesRaw []byte
		if err := rows.Scan(&l.ID, &l.Name, &l.Type, &entriesRaw, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(entriesRaw, &l.Entries)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateAddressList(ctx context.Context, list *AddressList) error {
	entriesRaw, _ := json.Marshal(nonNilStrings(list.Entries))
	return mapPGError(p.pool.QueryRow(ctx, `
		UPDATE address_lists SET name=$2, type=$3, entries_json=$4, updated_at=NOW()
		WHERE id=$1 RETURNING updated_at`,
		list.ID, list.Name, list.Type, entriesRaw,
	).Scan(&list.UpdatedAt))
}

func (p *PostgresStore) DeleteAddressList(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM address_lists WHERE id=$1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateRoutingRule(ctx context.Context, rule *RoutingRule) error {
	if rule.ID == uuid.Nil {
		rule.ID = uuid.New()
	}
	matchRaw, _ := json.Marshal(rule.Match)
	return mapPGError(p.pool.QueryRow(ctx, `
		INSERT INTO routing_rules (id, node_id, name, priority, is_enabled, match_json, target_type, target_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at, updated_at`,
		rule.ID, rule.NodeID, rule.Name, rule.Priority, rule.IsEnabled, matchRaw, rule.TargetType, rule.TargetID,
	).Scan(&rule.CreatedAt, &rule.UpdatedAt))
}

func scanRoutingRule(row pgx.Row) (*RoutingRule, error) {
	var r RoutingRule
	var matchRaw []byte
	err := row.Scan(&r.ID, &r.NodeID, &r.Name, &r.Priority, &r.IsEnabled, &matchRaw, &r.TargetType, &r.TargetID, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(matchRaw, &r.Match)
	return &r, nil
}

func (p *PostgresStore) GetRoutingRuleByID(ctx context.Context, id uuid.UUID) (*RoutingRule, error) {
	return scanRoutingRule(p.pool.QueryRow(ctx, `
		SELECT id, node_id, name, priority, is_enabled, match_json, target_type, target_id, created_at, updated_at
		FROM routing_rules WHERE id = $1`, id))
}

func (p *PostgresStore) ListRoutingRules(ctx context.Context, nodeID *uuid.UUID) ([]RoutingRule, error) {
	query := `SELECT id, node_id, name, priority, is_enabled, match_json, target_type, target_id, created_at, updated_at FROM routing_rules`
	var args []any
	if nodeID != nil {
		query += ` WHERE node_id IS NULL OR node_id = $1`
		args = append(args, *nodeID)
	}
	query += ` ORDER BY priority ASC, created_at ASC`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoutingRule
	for rows.Next() {
		r, err := scanRoutingRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateRoutingRule(ctx context.Context, rule *RoutingRule) error {
	matchRaw, _ := json.Marshal(rule.Match)
	return mapPGError(p.pool.QueryRow(ctx, `
		UPDATE routing_rules SET
			node_id=$2, name=$3, priority=$4, is_enabled=$5, match_json=$6, target_type=$7, target_id=$8, updated_at=NOW()
		WHERE id = $1 RETURNING updated_at`,
		rule.ID, rule.NodeID, rule.Name, rule.Priority, rule.IsEnabled, matchRaw, rule.TargetType, rule.TargetID,
	).Scan(&rule.UpdatedAt))
}

func (p *PostgresStore) DeleteRoutingRule(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM routing_rules WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
