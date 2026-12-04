-- TitanCore Phase 3 Unified Outbound & Policy-Based Routing Schema (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS outbounds (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    type TEXT NOT NULL, -- openvpn_client, wg_client, awg_client, vless, vmess, trojan, shadowsocks, hysteria2, tuic, socks5, http, warp, direct, blackhole
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    credentials_enc TEXT NOT NULL DEFAULT '',
    chain_outbound_id UUID REFERENCES outbounds(id) ON DELETE RESTRICT,
    country_code TEXT NOT NULL DEFAULT '',
    exit_ip TEXT NOT NULL DEFAULT '',
    iface_name TEXT NOT NULL DEFAULT '',
    table_id INTEGER NOT NULL DEFAULT 0,
    fwmark INTEGER NOT NULL DEFAULT 0,
    is_visible_to_users BOOLEAN NOT NULL DEFAULT TRUE,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    sort_order INTEGER NOT NULL DEFAULT 0,
    health_status TEXT NOT NULL DEFAULT 'unknown', -- unknown, healthy, degraded, down
    latency_ms INTEGER NOT NULL DEFAULT 0,
    jitter_ms INTEGER NOT NULL DEFAULT 0,
    speed_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_outbounds_node_id ON outbounds(node_id);

CREATE TABLE IF NOT EXISTS outbound_pools (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    strategy TEXT NOT NULL DEFAULT 'lowest_ping', -- lowest_ping, least_load, sticky, random, round_robin
    sticky_ttl_sec INTEGER NOT NULL DEFAULT 300,
    member_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    fallback_outbound_id UUID REFERENCES outbounds(id) ON DELETE SET NULL,
    kill_switch BOOLEAN NOT NULL DEFAULT FALSE,
    is_auto BOOLEAN NOT NULL DEFAULT FALSE,
    country_code TEXT NOT NULL DEFAULT '',
    is_visible_to_users BOOLEAN NOT NULL DEFAULT TRUE,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_outbound_pools_node_id ON outbound_pools(node_id);

CREATE TABLE IF NOT EXISTS node_routes (
    node_id UUID PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    exit_type TEXT NOT NULL DEFAULT 'direct', -- direct, outbound, pool, block
    default_target_id UUID,
    iran_direct BOOLEAN NOT NULL DEFAULT TRUE,
    iran_direct_whitelist_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    udp_via_outbound BOOLEAN NOT NULL DEFAULT TRUE,
    block_quic BOOLEAN NOT NULL DEFAULT FALSE,
    config_host_override TEXT NOT NULL DEFAULT '',
    custom_json_override JSONB NOT NULL DEFAULT '{}'::jsonb,
    note TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS address_lists (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL DEFAULT 'mixed', -- domain, ip, mixed
    entries_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS routing_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id UUID REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    match_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    target_type TEXT NOT NULL DEFAULT 'direct', -- outbound, pool, direct, block
    target_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_routing_rules_priority ON routing_rules(priority ASC);
