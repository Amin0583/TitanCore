-- TitanCore Phase 2 Multi-Node & Protocol Schema (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    host TEXT NOT NULL,
    agent_port INTEGER NOT NULL DEFAULT 9443,
    is_local BOOLEAN NOT NULL DEFAULT FALSE,
    ssh_user TEXT NOT NULL DEFAULT 'root',
    ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_password_enc TEXT NOT NULL DEFAULT '',
    ssh_private_key_enc TEXT NOT NULL DEFAULT '',
    ipv6 TEXT NOT NULL DEFAULT '',
    max_users INTEGER NOT NULL DEFAULT 0,
    assigned_users INTEGER NOT NULL DEFAULT 0,
    auto_spillover BOOLEAN NOT NULL DEFAULT TRUE,
    telegram_alerts BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL DEFAULT 'pending', -- pending, online, offline, rebuilding
    agent_version TEXT NOT NULL DEFAULT '',
    wg_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    awg_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ovpn_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    bbr_profile TEXT NOT NULL DEFAULT 'balanced',
    qos_mode TEXT NOT NULL DEFAULT 'cake',
    encrypted_keys_backup TEXT NOT NULL DEFAULT '',
    client_cert_pem TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS node_user_slots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_ref TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(node_id, user_ref)
);

CREATE INDEX IF NOT EXISTS idx_node_user_slots_node_id ON node_user_slots(node_id);
