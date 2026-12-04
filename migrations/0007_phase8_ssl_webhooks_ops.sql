-- TitanCore Phase 8: Automated SSL Domains, Outgoing Webhooks & Updater History (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS domains_ssl (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL DEFAULT 'shared_sub', -- panel, shared_sub, reseller_sub
    admin_id UUID REFERENCES admins(id) ON DELETE SET NULL,
    is_default_sub BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'pending', -- pending, active, error
    provider TEXT NOT NULL DEFAULT 'letsencrypt', -- letsencrypt, custom_pem
    cert_pem_enc TEXT NOT NULL DEFAULT '',
    key_pem_enc TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    auto_renew BOOLEAN NOT NULL DEFAULT TRUE,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_domains_ssl_purpose ON domains_ssl(purpose);

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id UUID NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    events_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_status_code INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_admin_id ON webhook_endpoints(admin_id);

CREATE TABLE IF NOT EXISTS updater_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel TEXT NOT NULL DEFAULT 'stable', -- stable, beta
    from_version TEXT NOT NULL DEFAULT '',
    to_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed', -- running, completed, failed
    output TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
