-- TitanCore Phase 6 Automated Inter-Node Tunnels Schema (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS tunnels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    method TEXT NOT NULL, -- amneziawg, awg_wss, spoof, icmp, gost, waterwall, gre, ip6gre, ipip
    entry_node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    exit_node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'normal', -- normal, reverse
    use_ipv6 BOOLEAN NOT NULL DEFAULT FALSE,
    port INTEGER NOT NULL DEFAULT 0,
    connect_host TEXT NOT NULL DEFAULT '',
    mtu INTEGER NOT NULL DEFAULT 1360,
    iran_direct BOOLEAN NOT NULL DEFAULT TRUE,
    rotate_interval TEXT NOT NULL DEFAULT 'none', -- none, 6h, daily, weekly
    last_rotated_at TIMESTAMPTZ,
    backup_tunnel_id UUID REFERENCES tunnels(id) ON DELETE SET NULL,
    method_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    health_status TEXT NOT NULL DEFAULT 'unknown', -- unknown, healthy, degraded, down
    latency_ms INTEGER NOT NULL DEFAULT 0,
    packet_loss DOUBLE PRECISION NOT NULL DEFAULT 0,
    speed_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    stability_24h DOUBLE PRECISION NOT NULL DEFAULT 100,
    last_checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE node_routes
    ADD COLUMN IF NOT EXISTS tunnel_id UUID REFERENCES tunnels(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS backup_tunnel_id UUID REFERENCES tunnels(id) ON DELETE SET NULL;
