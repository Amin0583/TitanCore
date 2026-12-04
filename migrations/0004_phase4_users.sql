-- TitanCore Phase 4 Users, Multi-Node/Protocol Bindings, Devices & Usage Samples (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id UUID NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
    username TEXT NOT NULL UNIQUE,
    ovpn_username TEXT NOT NULL UNIQUE,
    ovpn_password_enc TEXT NOT NULL DEFAULT '',
    sub_token TEXT NOT NULL UNIQUE,
    download_password_enc TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active', -- active, disabled, expired, quota_exceeded, daily_exceeded, schedule_paused, reseller_suspended
    quota_bytes BIGINT NOT NULL DEFAULT 0,
    used_bytes BIGINT NOT NULL DEFAULT 0,
    lifetime_used_bytes BIGINT NOT NULL DEFAULT 0,
    daily_quota_bytes BIGINT NOT NULL DEFAULT 0,
    daily_used_bytes BIGINT NOT NULL DEFAULT 0,
    last_daily_reset_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reset_cycle TEXT NOT NULL DEFAULT 'none', -- none, daily, monthly
    last_periodic_reset_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    disabled_at TIMESTAMPTZ,
    paused_seconds BIGINT NOT NULL DEFAULT 0,
    conn_limit INTEGER NOT NULL DEFAULT 1,
    speed_limit_mbps INTEGER NOT NULL DEFAULT 0,
    burst_limit_mbps INTEGER NOT NULL DEFAULT 0,
    burst_time_sec INTEGER NOT NULL DEFAULT 0,
    fup_bytes BIGINT NOT NULL DEFAULT 0,
    fup_speed_mbps INTEGER NOT NULL DEFAULT 0,
    fair_usage_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    domestic_free_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    schedule_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    selected_outbound_id UUID REFERENCES outbounds(id) ON DELETE SET NULL,
    cooldown_until TIMESTAMPTZ,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_admin_id ON users(admin_id);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);

CREATE TABLE IF NOT EXISTS user_node_bindings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    protocols_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    wg_private_key_enc TEXT NOT NULL DEFAULT '',
    wg_public_key TEXT NOT NULL DEFAULT '',
    wg_ip TEXT NOT NULL DEFAULT '',
    awg_private_key_enc TEXT NOT NULL DEFAULT '',
    awg_public_key TEXT NOT NULL DEFAULT '',
    awg_ip TEXT NOT NULL DEFAULT '',
    ovpn_vip_port INTEGER NOT NULL DEFAULT 0,
    ovpn_vip_subnet TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(user_id, node_id)
);

CREATE INDEX IF NOT EXISTS idx_user_node_bindings_node_id ON user_node_bindings(node_id);

CREATE TABLE IF NOT EXISTS user_devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    device_id TEXT NOT NULL,
    client_app TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    public_ip TEXT NOT NULL DEFAULT '',
    tunnel_ip TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    province TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    rx_bytes BIGINT NOT NULL DEFAULT 0,
    tx_bytes BIGINT NOT NULL DEFAULT 0,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_online BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE(user_id, node_id, protocol, device_id)
);

CREATE INDEX IF NOT EXISTS idx_user_devices_user_id ON user_devices(user_id);

CREATE TABLE IF NOT EXISTS user_usage_samples (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    bucket_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rx_bytes BIGINT NOT NULL DEFAULT 0,
    tx_bytes BIGINT NOT NULL DEFAULT 0,
    billable_bytes BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_user_usage_samples_user_bucket ON user_usage_samples(user_id, bucket_at DESC);
