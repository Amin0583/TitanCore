-- TitanCore Phase 7: Dual-Account Reseller Wallet, Announcements, Netwatch & Connection Logs (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS wallet_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id UUID NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
    actor_admin_id UUID REFERENCES admins(id) ON DELETE SET NULL,
    actor_username TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL, -- topup_request, deposit, deduction, quota_purchase, quota_grant, adjustment
    status TEXT NOT NULL DEFAULT 'completed', -- pending, approved, rejected, completed
    amount DOUBLE PRECISION NOT NULL DEFAULT 0,
    quota_bytes BIGINT NOT NULL DEFAULT 0,
    price_per_gb DOUBLE PRECISION NOT NULL DEFAULT 0,
    balance_after DOUBLE PRECISION NOT NULL DEFAULT 0,
    quota_after BIGINT NOT NULL DEFAULT 0,
    tx_ref TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    admin_note TEXT NOT NULL DEFAULT '',
    reviewed_by UUID REFERENCES admins(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wallet_tx_admin_created ON wallet_transactions(admin_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_wallet_tx_status ON wallet_transactions(status);

CREATE TABLE IF NOT EXISTS announcements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info', -- info, warning, critical
    target_admin_id UUID REFERENCES admins(id) ON DELETE CASCADE,
    is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES admins(id) ON DELETE SET NULL,
    created_by_name TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_active, is_pinned DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS netwatch_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    target_type TEXT NOT NULL, -- node, tunnel, outbound, host
    target_id TEXT NOT NULL DEFAULT '',
    probe_type TEXT NOT NULL, -- ping, tcp, http
    probe_target TEXT NOT NULL,
    interval_sec INTEGER NOT NULL DEFAULT 30,
    timeout_ms INTEGER NOT NULL DEFAULT 2000,
    fail_threshold INTEGER NOT NULL DEFAULT 3,
    consecutive_fails INTEGER NOT NULL DEFAULT 0,
    actions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    webhook_url TEXT NOT NULL DEFAULT '',
    backup_target_id TEXT NOT NULL DEFAULT '',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_state TEXT NOT NULL DEFAULT 'unknown',
    last_latency_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS connection_logs (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username TEXT NOT NULL,
    node_id UUID REFERENCES nodes(id) ON DELETE SET NULL,
    protocol TEXT NOT NULL,
    event TEXT NOT NULL, -- connect, disconnect, rejected, kicked
    public_ip TEXT NOT NULL DEFAULT '',
    tunnel_ip TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    province TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    rx_bytes BIGINT NOT NULL DEFAULT 0,
    tx_bytes BIGINT NOT NULL DEFAULT 0,
    duration_sec INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connection_logs_created ON connection_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_connection_logs_user_id ON connection_logs(user_id, created_at DESC);
