package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/titancore/titancore/migrations"
)

// PostgresStore implements Store against PostgreSQL 16 via pgxpool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore connects to PostgreSQL and executes embedded SQL migrations.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 20
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	s := &PostgresStore{pool: pool}
	if err := s.runMigrations(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (p *PostgresStore) Mode() string { return "postgres" }
func (p *PostgresStore) Close() error { p.pool.Close(); return nil }

func (p *PostgresStore) runMigrations(ctx context.Context) error {
	if _, err := p.pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		var exists bool
		err := p.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)`, name).Scan(&exists)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return err
		}
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(raw)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return err
}

func (p *PostgresStore) CreateRole(ctx context.Context, role *Role) error {
	if role.ID == uuid.Nil {
		role.ID = uuid.New()
	}
	permsJSON, _ := json.Marshal(nonNilStrings(role.Permissions))
	err := p.pool.QueryRow(ctx, `
		INSERT INTO roles (id, name, description, permissions_json, is_system)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at, updated_at`,
		role.ID, role.Name, role.Description, permsJSON, role.IsSystem,
	).Scan(&role.CreatedAt, &role.UpdatedAt)
	return mapPGError(err)
}

func (p *PostgresStore) GetRoleByID(ctx context.Context, id uuid.UUID) (*Role, error) {
	return p.scanRole(p.pool.QueryRow(ctx, `
		SELECT id, name, description, permissions_json, is_system, created_at, updated_at
		FROM roles WHERE id = $1`, id))
}

func (p *PostgresStore) GetRoleByName(ctx context.Context, name string) (*Role, error) {
	return p.scanRole(p.pool.QueryRow(ctx, `
		SELECT id, name, description, permissions_json, is_system, created_at, updated_at
		FROM roles WHERE LOWER(name) = LOWER($1)`, name))
}

func (p *PostgresStore) scanRole(row pgx.Row) (*Role, error) {
	var r Role
	var permsRaw []byte
	err := row.Scan(&r.ID, &r.Name, &r.Description, &permsRaw, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(permsRaw, &r.Permissions)
	return &r, nil
}

func (p *PostgresStore) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, name, description, permissions_json, is_system, created_at, updated_at
		FROM roles ORDER BY is_system DESC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Role
	for rows.Next() {
		var r Role
		var permsRaw []byte
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &permsRaw, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(permsRaw, &r.Permissions)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateRole(ctx context.Context, role *Role) error {
	permsJSON, _ := json.Marshal(nonNilStrings(role.Permissions))
	err := p.pool.QueryRow(ctx, `
		UPDATE roles SET name = $2, description = $3, permissions_json = $4, updated_at = NOW()
		WHERE id = $1 RETURNING updated_at`,
		role.ID, role.Name, role.Description, permsJSON,
	).Scan(&role.UpdatedAt)
	return mapPGError(err)
}

func (p *PostgresStore) DeleteRole(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM roles WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CountAdminsByRole(ctx context.Context, roleID uuid.UUID) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM admins WHERE role_id = $1`, roleID).Scan(&n)
	return n, err
}

const adminSelectCols = `
	a.id, a.username, a.password_hash, a.role_id, r.name, a.is_super, a.is_active,
	a.totp_secret_enc, a.totp_enabled, a.telegram_chat_id,
	a.quota_bytes, a.used_bytes, a.lifetime_used_bytes, a.max_users,
	a.guardrails_json, a.allowed_nodes_json, a.allowed_protocols_json, a.allowed_outbounds_json,
	a.username_prefix, a.brand_name, a.support_text, a.support_url, a.custom_sub_domain,
	a.price_per_gb, a.allow_negative_balance, a.debt_limit, a.balance_amount,
	a.created_at, a.updated_at`

func scanAdminRow(row pgx.Row) (*Admin, error) {
	var a Admin
	var gRaw, nodesRaw, protosRaw, obRaw []byte
	err := row.Scan(
		&a.ID, &a.Username, &a.PasswordHash, &a.RoleID, &a.RoleName, &a.IsSuper, &a.IsActive,
		&a.TOTPSecretEnc, &a.TOTPEnabled, &a.TelegramChatID,
		&a.QuotaBytes, &a.UsedBytes, &a.LifetimeUsedBytes, &a.MaxUsers,
		&gRaw, &nodesRaw, &protosRaw, &obRaw,
		&a.UsernamePrefix, &a.BrandName, &a.SupportText, &a.SupportURL, &a.CustomSubDomain,
		&a.PricePerGB, &a.AllowNegativeBalance, &a.DebtLimit, &a.BalanceAmount,
		&a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	_ = json.Unmarshal(gRaw, &a.Guardrails)
	_ = json.Unmarshal(nodesRaw, &a.AllowedNodes)
	_ = json.Unmarshal(protosRaw, &a.AllowedProtocols)
	_ = json.Unmarshal(obRaw, &a.AllowedOutbounds)
	return &a, nil
}

func (p *PostgresStore) CreateAdmin(ctx context.Context, a *Admin) error {
	if a.ID == uuid.Nil {
		a.ID = uuid.New()
	}
	gRaw, _ := json.Marshal(a.Guardrails)
	nodesRaw, _ := json.Marshal(nonNilStrings(a.AllowedNodes))
	protosRaw, _ := json.Marshal(nonNilStrings(a.AllowedProtocols))
	obRaw, _ := json.Marshal(nonNilStrings(a.AllowedOutbounds))
	err := p.pool.QueryRow(ctx, `
		INSERT INTO admins (
			id, username, password_hash, role_id, is_super, is_active,
			totp_secret_enc, totp_enabled, telegram_chat_id,
			quota_bytes, used_bytes, lifetime_used_bytes, max_users,
			guardrails_json, allowed_nodes_json, allowed_protocols_json, allowed_outbounds_json,
			username_prefix, brand_name, support_text, support_url, custom_sub_domain,
			price_per_gb, allow_negative_balance, debt_limit, balance_amount
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26
		) RETURNING created_at, updated_at`,
		a.ID, a.Username, a.PasswordHash, a.RoleID, a.IsSuper, a.IsActive,
		a.TOTPSecretEnc, a.TOTPEnabled, a.TelegramChatID,
		a.QuotaBytes, a.UsedBytes, a.LifetimeUsedBytes, a.MaxUsers,
		gRaw, nodesRaw, protosRaw, obRaw,
		a.UsernamePrefix, a.BrandName, a.SupportText, a.SupportURL, a.CustomSubDomain,
		a.PricePerGB, a.AllowNegativeBalance, a.DebtLimit, a.BalanceAmount,
	).Scan(&a.CreatedAt, &a.UpdatedAt)
	return mapPGError(err)
}

func (p *PostgresStore) GetAdminByID(ctx context.Context, id uuid.UUID) (*Admin, error) {
	return scanAdminRow(p.pool.QueryRow(ctx, `SELECT `+adminSelectCols+` FROM admins a JOIN roles r ON r.id = a.role_id WHERE a.id = $1`, id))
}

func (p *PostgresStore) GetAdminByUsername(ctx context.Context, username string) (*Admin, error) {
	return scanAdminRow(p.pool.QueryRow(ctx, `SELECT `+adminSelectCols+` FROM admins a JOIN roles r ON r.id = a.role_id WHERE LOWER(a.username) = LOWER($1)`, username))
}

func (p *PostgresStore) ListAdmins(ctx context.Context) ([]Admin, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+adminSelectCols+` FROM admins a JOIN roles r ON r.id = a.role_id ORDER BY a.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Admin
	for rows.Next() {
		a, err := scanAdminRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

func (p *PostgresStore) UpdateAdmin(ctx context.Context, a *Admin) error {
	gRaw, _ := json.Marshal(a.Guardrails)
	nodesRaw, _ := json.Marshal(nonNilStrings(a.AllowedNodes))
	protosRaw, _ := json.Marshal(nonNilStrings(a.AllowedProtocols))
	obRaw, _ := json.Marshal(nonNilStrings(a.AllowedOutbounds))
	err := p.pool.QueryRow(ctx, `
		UPDATE admins SET
			username = $2, password_hash = $3, role_id = $4, is_super = $5, is_active = $6,
			totp_secret_enc = $7, totp_enabled = $8, telegram_chat_id = $9,
			quota_bytes = $10, used_bytes = $11, lifetime_used_bytes = $12, max_users = $13,
			guardrails_json = $14, allowed_nodes_json = $15, allowed_protocols_json = $16, allowed_outbounds_json = $17,
			username_prefix = $18, brand_name = $19, support_text = $20, support_url = $21, custom_sub_domain = $22,
			price_per_gb = $23, allow_negative_balance = $24, debt_limit = $25, balance_amount = $26,
			updated_at = NOW()
		WHERE id = $1 RETURNING updated_at`,
		a.ID, a.Username, a.PasswordHash, a.RoleID, a.IsSuper, a.IsActive,
		a.TOTPSecretEnc, a.TOTPEnabled, a.TelegramChatID,
		a.QuotaBytes, a.UsedBytes, a.LifetimeUsedBytes, a.MaxUsers,
		gRaw, nodesRaw, protosRaw, obRaw,
		a.UsernamePrefix, a.BrandName, a.SupportText, a.SupportURL, a.CustomSubDomain,
		a.PricePerGB, a.AllowNegativeBalance, a.DebtLimit, a.BalanceAmount,
	).Scan(&a.UpdatedAt)
	return mapPGError(err)
}

func (p *PostgresStore) DeleteAdmin(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM admins WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreatePasskey(ctx context.Context, pk *AdminPasskey) error {
	if pk.ID == uuid.Nil {
		pk.ID = uuid.New()
	}
	trJSON, _ := json.Marshal(nonNilStrings(pk.Transports))
	err := p.pool.QueryRow(ctx, `
		INSERT INTO admin_passkeys (
			id, admin_id, credential_id, public_key, attestation_type, aaguid,
			sign_count, transports_json, backup_eligible, backup_state, name
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING created_at`,
		pk.ID, pk.AdminID, pk.CredentialID, pk.PublicKey, pk.AttestationType, pk.AAGUID,
		int64(pk.SignCount), trJSON, pk.BackupEligible, pk.BackupState, pk.Name,
	).Scan(&pk.CreatedAt)
	pk.CredentialIDB64 = base64.RawURLEncoding.EncodeToString(pk.CredentialID)
	return mapPGError(err)
}

func (p *PostgresStore) ListPasskeysByAdmin(ctx context.Context, adminID uuid.UUID) ([]AdminPasskey, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, admin_id, credential_id, public_key, attestation_type, aaguid,
			sign_count, transports_json, backup_eligible, backup_state, name, created_at, last_used_at
		FROM admin_passkeys WHERE admin_id = $1 ORDER BY created_at ASC`, adminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminPasskey
	for rows.Next() {
		var pk AdminPasskey
		var sc int64
		var trRaw []byte
		if err := rows.Scan(&pk.ID, &pk.AdminID, &pk.CredentialID, &pk.PublicKey, &pk.AttestationType, &pk.AAGUID,
			&sc, &trRaw, &pk.BackupEligible, &pk.BackupState, &pk.Name, &pk.CreatedAt, &pk.LastUsedAt); err != nil {
			return nil, err
		}
		pk.SignCount = uint32(sc)
		pk.CredentialIDB64 = base64.RawURLEncoding.EncodeToString(pk.CredentialID)
		_ = json.Unmarshal(trRaw, &pk.Transports)
		out = append(out, pk)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetPasskeyByCredentialID(ctx context.Context, credID []byte) (*AdminPasskey, error) {
	var pk AdminPasskey
	var sc int64
	var trRaw []byte
	err := p.pool.QueryRow(ctx, `
		SELECT id, admin_id, credential_id, public_key, attestation_type, aaguid,
			sign_count, transports_json, backup_eligible, backup_state, name, created_at, last_used_at
		FROM admin_passkeys WHERE credential_id = $1`, credID).Scan(
		&pk.ID, &pk.AdminID, &pk.CredentialID, &pk.PublicKey, &pk.AttestationType, &pk.AAGUID,
		&sc, &trRaw, &pk.BackupEligible, &pk.BackupState, &pk.Name, &pk.CreatedAt, &pk.LastUsedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	pk.SignCount = uint32(sc)
	pk.CredentialIDB64 = base64.RawURLEncoding.EncodeToString(pk.CredentialID)
	_ = json.Unmarshal(trRaw, &pk.Transports)
	return &pk, nil
}

func (p *PostgresStore) UpdatePasskeySignCount(ctx context.Context, id uuid.UUID, signCount uint32) error {
	tag, err := p.pool.Exec(ctx, `UPDATE admin_passkeys SET sign_count = $2, last_used_at = NOW() WHERE id = $1`, id, int64(signCount))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeletePasskey(ctx context.Context, adminID, passkeyID uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM admin_passkeys WHERE id = $1 AND admin_id = $2`, passkeyID, adminID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateAPIKey(ctx context.Context, key *APIKey) error {
	if key.ID == uuid.Nil {
		key.ID = uuid.New()
	}
	err := p.pool.QueryRow(ctx, `
		INSERT INTO api_keys (id, admin_id, name, key_prefix, key_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at`,
		key.ID, key.AdminID, key.Name, key.KeyPrefix, key.KeyHash, key.ExpiresAt,
	).Scan(&key.CreatedAt)
	return mapPGError(err)
}

func (p *PostgresStore) ListAPIKeys(ctx context.Context, adminID *uuid.UUID) ([]APIKey, error) {
	query := `SELECT id, admin_id, name, key_prefix, key_hash, expires_at, revoked_at, last_used_at, created_at FROM api_keys`
	var args []any
	if adminID != nil {
		query += ` WHERE admin_id = $1`
		args = append(args, *adminID)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.AdminID, &k.Name, &k.KeyPrefix, &k.KeyHash, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetAPIKeyByID(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*APIKey, error) {
	query := `SELECT id, admin_id, name, key_prefix, key_hash, expires_at, revoked_at, last_used_at, created_at FROM api_keys WHERE id = $1`
	args := []any{id}
	if tenantAdminID != nil {
		query += ` AND admin_id = $2`
		args = append(args, *tenantAdminID)
	}
	var k APIKey
	err := p.pool.QueryRow(ctx, query, args...).Scan(&k.ID, &k.AdminID, &k.Name, &k.KeyPrefix, &k.KeyHash, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	return &k, nil
}

func (p *PostgresStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, error) {
	var k APIKey
	err := p.pool.QueryRow(ctx, `
		SELECT id, admin_id, name, key_prefix, key_hash, expires_at, revoked_at, last_used_at, created_at
		FROM api_keys WHERE key_hash = $1`, keyHash).
		Scan(&k.ID, &k.AdminID, &k.Name, &k.KeyPrefix, &k.KeyHash, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.CreatedAt)
	if err != nil {
		return nil, mapPGError(err)
	}
	return &k, nil
}

func (p *PostgresStore) RevokeAPIKey(ctx context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error {
	query := `UPDATE api_keys SET revoked_at = NOW() WHERE id = $1`
	args := []any{id}
	if tenantAdminID != nil {
		query += ` AND admin_id = $2`
		args = append(args, *tenantAdminID)
	}
	tag, err := p.pool.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) TouchAPIKey(ctx context.Context, id uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `UPDATE api_keys SET last_used_at = NOW() WHERE id = $1`, id)
	return err
}

func (p *PostgresStore) InsertAuditLog(ctx context.Context, entry *AuditLog) error {
	details := entry.Details
	if len(details) == 0 {
		details = json.RawMessage(`{}`)
	}
	return p.pool.QueryRow(ctx, `
		INSERT INTO audit_logs (actor_admin_id, actor_username, action, target_type, target_id, ip_address, user_agent, details_json)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at`,
		entry.ActorAdminID, entry.ActorUsername, entry.Action, entry.TargetType, entry.TargetID, entry.IPAddress, entry.UserAgent, details,
	).Scan(&entry.ID, &entry.CreatedAt)
}

func (p *PostgresStore) ListAuditLogs(ctx context.Context, actorAdminID *uuid.UUID, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT id, actor_admin_id, actor_username, action, target_type, target_id, ip_address, user_agent, details_json, created_at FROM audit_logs`
	var args []any
	if actorAdminID != nil {
		query += ` WHERE actor_admin_id = $1 ORDER BY created_at DESC LIMIT $2`
		args = append(args, *actorAdminID, limit)
	} else {
		query += ` ORDER BY created_at DESC LIMIT $1`
		args = append(args, limit)
	}
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.ActorAdminID, &a.ActorUsername, &a.Action, &a.TargetType, &a.TargetID, &a.IPAddress, &a.UserAgent, &a.Details, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetSetting(ctx context.Context, key string) (json.RawMessage, error) {
	var raw []byte
	err := p.pool.QueryRow(ctx, `SELECT value_json FROM system_settings WHERE key = $1`, key).Scan(&raw)
	if err != nil {
		return nil, mapPGError(err)
	}
	return json.RawMessage(raw), nil
}

func (p *PostgresStore) SetSetting(ctx context.Context, key string, value json.RawMessage) error {
	now := time.Now().UTC()
	_, err := p.pool.Exec(ctx, `
		INSERT INTO system_settings (key, value_json, updated_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at`,
		key, value, now,
	)
	return err
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
