export interface Guardrails {
  min_quota_gb: number;
  max_quota_gb: number;
  min_duration_days: number;
  max_duration_days: number;
  min_speed_mbps: number;
  max_speed_mbps: number;
  min_devices: number;
  max_devices: number;
}

export interface AdminRecord {
  id: string;
  username: string;
  role_id: string;
  role_name: string;
  is_super: boolean;
  is_active: boolean;
  totp_enabled: boolean;
  quota_bytes: number;
  used_bytes: number;
  max_users: number;
  guardrails: Guardrails;
  username_prefix: string;
  brand_name: string;
  support_text: string;
  support_url: string;
  custom_sub_domain: string;
  price_per_gb: number;
  allow_negative_balance: boolean;
  debt_limit: number;
  balance_amount: number;
  created_at: string;
}

export interface RoleRecord {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  is_system: boolean;
}

export interface PostureReport {
  score: number;
  storage_mode: string;
  cache_mode: string;
  settings: {
    panel_path: string;
    brute_force_enabled: boolean;
    brute_max_attempts: number;
    brute_lock_minutes: number;
    public_url: string;
    require_2fa_for_super: boolean;
  };
  checks: Array<{
    id: string;
    title: string;
    passed: boolean;
    severity: string;
    fix_hint?: string;
    fix_action?: string;
  }>;
}

export interface APIKeyRecord {
  id: string;
  name: string;
  key_prefix: string;
  expires_at?: string;
  revoked_at?: string;
  last_used_at?: string;
  created_at: string;
}

export interface AuditLogRecord {
  id: number;
  actor_username: string;
  action: string;
  target_type: string;
  target_id: string;
  ip_address: string;
  created_at: string;
}

export interface BulkAdminDiff {
  admin_id: string;
  username: string;
  before: {
    quota_bytes: number;
    max_users: number;
    price_per_gb: number;
    is_active: boolean;
    role_name: string;
    permissions: string[];
  };
  after: {
    quota_bytes: number;
    max_users: number;
    price_per_gb: number;
    is_active: boolean;
    role_name: string;
    permissions: string[];
  };
}

export interface WGConfig {
  enabled: boolean;
  interface: string;
  port: number;
  cidr: string;
  mtu: number;
  endpoint_override: string;
  dns: string;
  allowed_ips: string;
  keepalive: number;
}

export interface ObfsParams {
  jc: number;
  jmin: number;
  jmax: number;
  s1: number;
  s2: number;
  h1: number;
  h2: number;
  h3: number;
  h4: number;
}

export interface AWGConfig extends WGConfig {
  obfs: ObfsParams;
}

export interface OVPNConfig {
  enabled: boolean;
  mode: 'shared' | 'vip';
  protocol: 'udp' | 'tcp' | 'both';
  port: number;
  tcp_port: number;
  subnet: string;
  fallback_hosts: string[];
  cipher: 'AES-256-GCM' | 'AES-128-GCM' | 'CHACHA20-POLY1305';
  hmac: 'SHA256' | 'SHA512';
  tls_crypt: boolean;
  dns: string[];
  reject_messages: {
    quota_exceeded_fa: string;
    quota_exceeded_en: string;
    expired_fa: string;
    expired_en: string;
    disabled_fa: string;
    disabled_en: string;
  };
}

export interface NodeRecord {
  id: string;
  name: string;
  host: string;
  agent_port: number;
  is_local: boolean;
  ssh_user: string;
  ssh_port: number;
  ipv6: string;
  max_users: number;
  assigned_users: number;
  auto_spillover: boolean;
  telegram_alerts: boolean;
  status: string;
  agent_version: string;
  wg_config: WGConfig;
  awg_config: AWGConfig;
  ovpn_config: OVPNConfig;
  bbr_profile: string;
  qos_mode: string;
  has_key_backup: boolean;
  last_seen_at?: string;
  created_at: string;
}

export interface ProgressStep {
  step: string;
  status: string;
  message: string;
}

export interface DoctorResponse {
  healthy: boolean;
  checks: Array<{
    id: string;
    name: string;
    passed: boolean;
    detail: string;
    fix_hint?: string;
  }>;
}

export interface OutboundRecord {
  id: string;
  node_id: string;
  name: string;
  type: string;
  has_credentials: boolean;
  chain_outbound_id?: string;
  country_code: string;
  exit_ip: string;
  iface_name: string;
  table_id: number;
  fwmark: number;
  is_visible_to_users: boolean;
  is_default: boolean;
  sort_order: number;
  health_status: string;
  latency_ms: number;
  jitter_ms: number;
  speed_mbps: number;
}

export interface OutboundPoolRecord {
  id: string;
  node_id: string;
  name: string;
  strategy: 'lowest_ping' | 'least_load' | 'sticky' | 'random' | 'round_robin';
  sticky_ttl_sec: number;
  member_ids: string[];
  fallback_outbound_id?: string;
  kill_switch: boolean;
  is_auto: boolean;
  country_code: string;
}

export interface NodeRouteRecord {
  node_id: string;
  exit_type: 'direct' | 'outbound' | 'pool' | 'block' | 'tunnel';
  default_target_id?: string;
  tunnel_id?: string;
  backup_tunnel_id?: string;
  iran_direct: boolean;
  iran_direct_whitelist: string[];
  udp_via_outbound: boolean;
  block_quic: boolean;
  config_host_override: string;
  custom_json_override: Record<string, unknown>;
  note: string;
}

export interface AddressListRecord {
  id: string;
  name: string;
  type: string;
  entries: string[];
}

export interface RoutingRuleRecord {
  id: string;
  node_id?: string;
  name: string;
  priority: number;
  is_enabled: boolean;
  match: {
    address_list_ids?: string[];
    domains?: string[];
    geosite?: string[];
    ips?: string[];
    geoip?: string[];
    ports?: string[];
    network?: string;
    protocol?: string[];
  };
  target_type: 'outbound' | 'pool' | 'direct' | 'block';
  target_id?: string;
}

export interface VisualRoutingMapData {
  nodes: Array<{
    id: string;
    type: string;
    category: string;
    position: { x: number; y: number };
    data: Record<string, unknown>;
  }>;
  edges: Array<{
    id: string;
    source: string;
    target: string;
    label?: string;
    animated?: boolean;
  }>;
}

export interface UserNodeBindingRecord {
  id: string;
  node_id: string;
  is_primary: boolean;
  protocols: string[];
  wg_public_key?: string;
  wg_ip?: string;
  awg_public_key?: string;
  awg_ip?: string;
}

export interface UserRecord {
  id: string;
  admin_id: string;
  username: string;
  ovpn_username: string;
  sub_token: string;
  status: string;
  quota_bytes: number;
  used_bytes: number;
  lifetime_used_bytes: number;
  daily_quota_bytes: number;
  daily_used_bytes: number;
  reset_cycle: string;
  expires_at?: string;
  conn_limit: number;
  speed_limit_mbps: number;
  burst_limit_mbps: number;
  burst_time_sec: number;
  fup_bytes: number;
  fup_speed_mbps: number;
  fair_usage_enabled: boolean;
  domestic_free_enabled: boolean;
  schedule: {
    enabled: boolean;
    days: Record<string, { enabled: boolean; start_hhmm: string; end_hhmm: string }>;
  };
  selected_outbound_id?: string;
  cooldown_until?: string;
  note: string;
  is_online: boolean;
  bindings?: UserNodeBindingRecord[];
  created_at: string;
}

export interface UserDeviceRecord {
  id: string;
  protocol: string;
  device_id: string;
  client_app: string;
  os: string;
  public_ip: string;
  tunnel_ip: string;
  isp: string;
  province: string;
  country: string;
  rx_bytes: number;
  tx_bytes: number;
  last_seen_at: string;
  is_online: boolean;
}

export interface UsageSampleRecord {
  id: number;
  bucket_at: string;
  rx_bytes: number;
  tx_bytes: number;
  billable_bytes: number;
}

export interface TunnelRecord {
  id: string;
  name: string;
  method: string;
  entry_node_id: string;
  exit_node_id: string;
  mode: 'normal' | 'reverse';
  use_ipv6: boolean;
  port: number;
  connect_host?: string;
  mtu: number;
  iran_direct: boolean;
  rotate_interval: string;
  last_rotated_at?: string;
  backup_tunnel_id?: string;
  is_active: boolean;
  health_status: string;
  latency_ms: number;
  packet_loss: number;
  speed_mbps: number;
  stability_24h: number;
  method_config?: Record<string, unknown>;
  created_at: string;
}

export interface WalletSummary {
  admin_id: string;
  username: string;
  currency_code: string;
  balance_amount: number;
  allow_negative_balance: boolean;
  debt_limit: number;
  effective_price_per_gb: number;
  quota_bytes: number;
  used_bytes: number;
  remaining_quota_bytes: number;
}

export interface WalletSettings {
  default_price_per_gb: number;
  currency_code: string;
  min_topup_amount: number;
}

export interface WalletTransaction {
  id: string;
  admin_id: string;
  actor_username: string;
  kind: string;
  status: string;
  amount: number;
  quota_bytes: number;
  price_per_gb: number;
  balance_after: number;
  quota_after: number;
  tx_ref: string;
  note: string;
  admin_note: string;
  created_at: string;
}

export interface AnnouncementRecord {
  id: string;
  title: string;
  body: string;
  severity: 'info' | 'warning' | 'critical';
  target_admin_id?: string;
  is_pinned: boolean;
  is_active: boolean;
  created_by_name: string;
  created_at: string;
}

export interface NetwatchRuleRecord {
  id: string;
  name: string;
  target_type: string;
  target_id: string;
  probe_type: 'ping' | 'tcp' | 'http';
  probe_target: string;
  interval_sec: number;
  timeout_ms: number;
  fail_threshold: number;
  consecutive_fails: number;
  actions: string[];
  webhook_url: string;
  backup_target_id: string;
  is_enabled: boolean;
  last_state: 'unknown' | 'up' | 'down';
  last_latency_ms: number;
  last_error: string;
  last_checked_at?: string;
}

export interface NodeLiveResource {
  node_id: string;
  node_name: string;
  host: string;
  status: string;
  cpu_percent: number;
  ram_used_mb: number;
  ram_total_mb: number;
  swap_used_mb: number;
  swap_total_mb: number;
  disk_used_gb: number;
  disk_total_gb: number;
  uptime_seconds: number;
  load1: number;
  load5: number;
  load15: number;
  rx_bps: number;
  tx_bps: number;
  history_3m: Array<{ unix_ms: number; rx_bps: number; tx_bps: number }>;
}

export interface TorchSnapshot {
  node_id: string;
  unix_ms: number;
  flows: Array<{
    protocol: string;
    src_ip: string;
    dst_ip: string;
    dst_port: number;
    username: string;
    rx_bps: number;
    tx_bps: number;
  }>;
  by_protocol: Record<string, number>;
  top_ports: Array<{ port: number; protocol: string; total_bps: number; flows: number }>;
  top_hogs: Array<{
    protocol: string;
    src_ip: string;
    dst_ip: string;
    dst_port: number;
    username: string;
    rx_bps: number;
    tx_bps: number;
  }>;
}

export interface DashboardPayload {
  stats: {
    active_users: number;
    total_users: number;
    online_now: number;
    today_traffic_bytes: number;
    balance_amount: number;
    currency_code: string;
    quota_bytes: number;
    quota_used_bytes: number;
  };
  analytics: {
    today_bytes: number;
    online_now: number;
    online_peak_24h: number;
    online_avg_24h: number;
    peak_hours_24h: Array<{ hour: number; total_bytes: number; sample_count: number }>;
    admin_breakdown: Array<{ admin_id: string; username: string; used_bytes: number; user_count: number }>;
  };
  health: {
    average_score: number;
    flagged_count: number;
    disruption_alerts: Array<{
      isp: string;
      protocol: string;
      affected_users: number;
      total_users: number;
      failure_rate_pct: number;
      message: string;
      detected_at: string;
    }>;
    users: Array<{ user_id: string; username: string; score: number; risk_level: string; flags: string[] }>;
  };
  isp_monitor: Array<{
    isp: string;
    device_count: number;
    protocols: string[];
    median_ping_ms: number;
    p95_ping_ms: number;
    packet_loss_pct: number;
    status: 'Good' | 'Medium' | 'Poor';
  }>;
  iran_map: {
    provinces: Array<{
      code: string;
      name_en: string;
      name_fa: string;
      direct_devices: number;
      inferred_mobile: number;
      total_devices: number;
    }>;
    inferred_mobile_count: number;
  };
  recent_audit: AuditLogRecord[];
  announcements: AnnouncementRecord[];
}

export interface ConnectionLogRecord {
  id: number;
  user_id: string;
  username: string;
  protocol: string;
  event: string;
  public_ip: string;
  tunnel_ip: string;
  isp: string;
  province: string;
  rx_bytes: number;
  tx_bytes: number;
  detail: string;
  created_at: string;
}

export interface SystemLogRecord {
  timestamp: string;
  level: string;
  message: string;
}

export interface RemoteNodeLogRecord {
  timestamp: string;
  level: string;
  service: string;
  message: string;
}

export interface DomainSSLRecord {
  id: string;
  domain: string;
  purpose: 'panel' | 'shared_sub' | 'reseller_sub';
  admin_id?: string;
  is_default_sub: boolean;
  status: 'pending' | 'active' | 'error';
  provider: 'letsencrypt' | 'custom_pem';
  expires_at?: string;
  auto_renew: boolean;
  last_error: string;
  created_at: string;
}

export interface TelegramConfigRecord {
  enabled: boolean;
  has_token: boolean;
  allowed_chat_ids: number[];
  use_outbound_proxy: boolean;
  outbound_proxy_url: string;
  alert_node_tunnel: boolean;
  alert_resources: boolean;
  alert_audit: boolean;
  alert_receipts: boolean;
  daily_summary_hour: number;
  scheduled_backup: 'off' | 'daily' | 'weekly';
}

export interface WebhookRecord {
  id: string;
  name: string;
  url: string;
  events: string[];
  is_enabled: boolean;
  last_status_code: number;
  last_error: string;
  last_delivered_at?: string;
  created_at: string;
}

export interface UpdaterRunRecord {
  id: string;
  channel: 'stable' | 'beta';
  from_version: string;
  to_version: string;
  status: string;
  output: string;
  created_at: string;
}

export interface PurgePreviewResponse {
  preview: {
    audit_logs_count: number;
    connection_logs_count: number;
    usage_samples_count: number;
    total_affected_records: number;
  };
  start_utc: string;
  end_utc: string;
}

export function getPanelBasePath(): string {
  return getBasePath();
}

export function buildWebSocketURL(path: string): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const base = getBasePath();
  const tok = encodeURIComponent(localStorage.getItem('titancore_token') || '');
  const sep = path.includes('?') ? '&' : '?';
  return `${proto}//${window.location.host}${base}${path}${sep}token=${tok}`;
}

function getBasePath(): string {
  const custom = localStorage.getItem('titancore_panel_path') || '';
  if (custom && custom !== '/') {
    return custom.startsWith('/') ? custom.replace(/\/+$/, '') : `/${custom.replace(/\/+$/, '')}`;
  }
  const seg = window.location.pathname.split('/').filter(Boolean)[0] || '';
  if (seg && !['api', 'api-docs', 'healthz', 'sub', 'assets'].includes(seg)) {
    return `/${seg}`;
  }
  return '';
}

export class ApiError extends Error {
  status: number;
  payload: Record<string, unknown>;
  constructor(message: string, status: number, payload: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem('titancore_token');
  const headers = new Headers(init.headers || {});
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const url = `${getBasePath()}${path}`;
  const res = await fetch(url, { ...init, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(data.error || `HTTP ${res.status}`, res.status, data as Record<string, unknown>);
  }
  return data as T;
}
