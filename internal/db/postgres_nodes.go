package db

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const nodeSelectCols = `
	id, name, host, agent_port, is_local, ssh_user, ssh_port,
	ssh_password_enc, ssh_private_key_enc, ipv6, max_users, assigned_users,
	auto_spillover, telegram_alerts, status, agent_version,
	wg_config_json, awg_config_json, ovpn_config_json,
	bbr_profile, qos_mode, encrypted_keys_backup, client_cert_pem,
	last_seen_at, created_at, updated_at`

func scanNodeRow(row pgx.Row) (*Node, error) {
	var n Node
	err := row.Scan(
		&n.ID, &n.Name, &n.Host, &n.AgentPort, &n.IsLocal, &n.SSHUser, &n.SSHPort,
		&n.SSHPasswordEnc, &n.SSHPrivateKeyEnc, &n.IPv6, &n.MaxUsers, &n.AssignedUsers,
		&n.AutoSpillover, &n.TelegramAlerts, &n.Status, &n.AgentVersion,
		&n.WGConfig, &n.AWGConfig, &n.OVPNConfig,
		&n.BBRProfile, &n.QoSMode, &n.EncryptedKeysBackup, &n.ClientCertPEM,
		&n.LastSeenAt, &n.CreatedAt, &n.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	n.HasKeyBackup = n.EncryptedKeysBackup != ""
	return &n, nil
}

func (p *PostgresStore) CreateNode(ctx context.Context, n *Node) error {
	if n.ID == uuid.Nil {
		n.ID = uuid.New()
	}
	if n.AgentPort <= 0 {
		n.AgentPort = 9443
	}
	if n.SSHPort <= 0 {
		n.SSHPort = 22
	}
	if n.Status == "" {
		n.Status = "pending"
	}
	wg := nonEmptyJSON(n.WGConfig)
	awg := nonEmptyJSON(n.AWGConfig)
	ovpn := nonEmptyJSON(n.OVPNConfig)
	err := p.pool.QueryRow(ctx, `
		INSERT INTO nodes (
			id, name, host, agent_port, is_local, ssh_user, ssh_port,
			ssh_password_enc, ssh_private_key_enc, ipv6, max_users, assigned_users,
			auto_spillover, telegram_alerts, status, agent_version,
			wg_config_json, awg_config_json, ovpn_config_json,
			bbr_profile, qos_mode, encrypted_keys_backup, client_cert_pem, last_seen_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24
		) RETURNING created_at, updated_at`,
		n.ID, n.Name, n.Host, n.AgentPort, n.IsLocal, n.SSHUser, n.SSHPort,
		n.SSHPasswordEnc, n.SSHPrivateKeyEnc, n.IPv6, n.MaxUsers, n.AssignedUsers,
		n.AutoSpillover, n.TelegramAlerts, n.Status, n.AgentVersion,
		wg, awg, ovpn, n.BBRProfile, n.QoSMode, n.EncryptedKeysBackup, n.ClientCertPEM, n.LastSeenAt,
	).Scan(&n.CreatedAt, &n.UpdatedAt)
	n.HasKeyBackup = n.EncryptedKeysBackup != ""
	return mapPGError(err)
}

func (p *PostgresStore) GetNodeByID(ctx context.Context, id uuid.UUID) (*Node, error) {
	return scanNodeRow(p.pool.QueryRow(ctx, `SELECT `+nodeSelectCols+` FROM nodes WHERE id = $1`, id))
}

func (p *PostgresStore) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+nodeSelectCols+` FROM nodes ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNodeRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateNode(ctx context.Context, n *Node) error {
	err := p.pool.QueryRow(ctx, `
		UPDATE nodes SET
			name = $2, host = $3, agent_port = $4, is_local = $5, ssh_user = $6, ssh_port = $7,
			ssh_password_enc = $8, ssh_private_key_enc = $9, ipv6 = $10, max_users = $11,
			assigned_users = $12, auto_spillover = $13, telegram_alerts = $14, status = $15,
			agent_version = $16, wg_config_json = $17, awg_config_json = $18, ovpn_config_json = $19,
			bbr_profile = $20, qos_mode = $21, encrypted_keys_backup = $22, client_cert_pem = $23,
			last_seen_at = $24, updated_at = NOW()
		WHERE id = $1 RETURNING updated_at`,
		n.ID, n.Name, n.Host, n.AgentPort, n.IsLocal, n.SSHUser, n.SSHPort,
		n.SSHPasswordEnc, n.SSHPrivateKeyEnc, n.IPv6, n.MaxUsers,
		n.AssignedUsers, n.AutoSpillover, n.TelegramAlerts, n.Status,
		n.AgentVersion, nonEmptyJSON(n.WGConfig), nonEmptyJSON(n.AWGConfig), nonEmptyJSON(n.OVPNConfig),
		n.BBRProfile, n.QoSMode, n.EncryptedKeysBackup, n.ClientCertPEM, n.LastSeenAt,
	).Scan(&n.UpdatedAt)
	n.HasKeyBackup = n.EncryptedKeysBackup != ""
	return mapPGError(err)
}

func (p *PostgresStore) DeleteNode(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM nodes WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) AssignUserSlot(ctx context.Context, nodeID uuid.UUID, userRef string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		INSERT INTO node_user_slots (node_id, user_ref) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		nodeID, userRef); err != nil {
		return mapPGError(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE nodes SET assigned_users = (SELECT COUNT(*) FROM node_user_slots WHERE node_id = $1) WHERE id = $1`,
		nodeID); err != nil {
		return mapPGError(err)
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) MigrateNodeUsers(ctx context.Context, fromNodeID, toNodeID uuid.UUID) (int, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		INSERT INTO node_user_slots (node_id, user_ref)
		SELECT $2, user_ref FROM node_user_slots WHERE node_id = $1
		ON CONFLICT DO NOTHING`, fromNodeID, toNodeID)
	if err != nil {
		return 0, mapPGError(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM node_user_slots WHERE node_id = $1`, fromNodeID); err != nil {
		return 0, mapPGError(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE nodes SET assigned_users = (SELECT COUNT(*) FROM node_user_slots WHERE node_id = nodes.id)
		WHERE id IN ($1, $2)`, fromNodeID, toNodeID); err != nil {
		return 0, mapPGError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func nonEmptyJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}
