import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  BarChart3,
  Coins,
  Eye,
  EyeOff,
  Flame,
  GripVertical,
  HeartPulse,
  MapPin,
  Megaphone,
  Server,
  Shield,
  SlidersHorizontal,
  Users,
  Wifi,
} from 'lucide-react';
import {
  apiRequest,
  buildWebSocketURL,
  DashboardPayload,
  NodeLiveResource,
  NodeRecord,
  PostureReport,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';
import { NavPage } from '../components/CommandPalette';
import { LiveTorchDrawer } from '../components/LiveTorchDrawer';

type WidgetID = 'stats' | 'resources' | 'analytics' | 'health' | 'isp' | 'iran_map' | 'activity';

interface WidgetPref {
  id: WidgetID;
  visible: boolean;
}

const DEFAULT_WIDGETS: WidgetPref[] = [
  { id: 'stats', visible: true },
  { id: 'resources', visible: true },
  { id: 'analytics', visible: true },
  { id: 'health', visible: true },
  { id: 'isp', visible: true },
  { id: 'iran_map', visible: true },
  { id: 'activity', visible: true },
];

const WIDGET_STORAGE_KEY = 'titancore_dashboard_widgets_v1';

// Approximate 2D hex grid layout preserving geographic orientation of all 31 Iranian provinces.
const PROVINCE_GRID: Record<string, [number, number]> = {
  'IR-02': [0, 0], 'IR-01': [1, 0], 'IR-03': [2, 0], 'IR-19': [3, 0], 'IR-21': [4, 0], 'IR-27': [5, 0], 'IR-31': [6, 0],
  'IR-16': [0, 1], 'IR-11': [1, 1], 'IR-28': [2, 1], 'IR-32': [3, 1], 'IR-07': [4, 1], 'IR-12': [5, 1], 'IR-30': [6, 1],
  'IR-17': [0, 2], 'IR-24': [1, 2], 'IR-22': [2, 2], 'IR-26': [3, 2], 'IR-04': [4, 2], 'IR-25': [5, 2], 'IR-29': [6, 2],
  'IR-05': [0, 3], 'IR-20': [1, 3], 'IR-08': [2, 3], 'IR-14': [3, 3], 'IR-15': [4, 3], 'IR-13': [6, 3],
  'IR-10': [1, 4], 'IR-18': [2, 4], 'IR-06': [3, 4], 'IR-23': [4, 4],
};

function loadWidgets(): WidgetPref[] {
  try {
    const raw = localStorage.getItem(WIDGET_STORAGE_KEY);
    if (!raw) return DEFAULT_WIDGETS;
    const saved = JSON.parse(raw) as Array<{ id: WidgetID; visible: boolean }>;
    const byId = new Map(saved.map((w) => [w.id, w]));
    const merged: WidgetPref[] = [];
    for (const s of saved) {
      const def = DEFAULT_WIDGETS.find((d) => d.id === s.id);
      if (def) merged.push({ id: def.id, visible: s.visible });
    }
    for (const d of DEFAULT_WIDGETS) {
      if (!byId.has(d.id)) merged.push(d);
    }
    return merged;
  } catch {
    return DEFAULT_WIDGETS;
  }
}

export function DashboardPage({ lang, onNavigate }: { lang: Lang; onNavigate: (page: NavPage) => void }) {
  const t = translations[lang];
  const [widgets, setWidgets] = useState<WidgetPref[]>(loadWidgets);
  const [customizeMode, setCustomizeMode] = useState(false);
  const [dragIdx, setDragIdx] = useState<number | null>(null);

  const [dash, setDash] = useState<DashboardPayload | null>(null);
  const [posture, setPosture] = useState<PostureReport | null>(null);
  const [liveNodes, setLiveNodes] = useState<NodeLiveResource[]>([]);
  const [nodeList, setNodeList] = useState<NodeRecord[]>([]);
  const [torchOpen, setTorchOpen] = useState(false);
  const [torchNodeId, setTorchNodeId] = useState('');
  const [err, setErr] = useState('');

  const widgetTitles: Record<WidgetID, string> = {
    stats: t.dashWidgetStats,
    resources: t.dashWidgetResources,
    analytics: t.dashWidgetAnalytics,
    health: t.dashWidgetHealth,
    isp: t.dashWidgetISP,
    iran_map: t.dashWidgetIranMap,
    activity: t.dashWidgetActivity,
  };

  useEffect(() => {
    localStorage.setItem(WIDGET_STORAGE_KEY, JSON.stringify(widgets));
  }, [widgets]);

  useEffect(() => {
    Promise.all([
      apiRequest<DashboardPayload>('/api/v1/monitoring/dashboard'),
      apiRequest<PostureReport>('/api/v1/security/posture'),
      apiRequest<{ items: NodeRecord[] }>('/api/v1/nodes').catch(() => ({ items: [] })),
    ])
      .then(([d, p, nl]) => {
        setDash(d);
        setPosture(p);
        setNodeList(nl.items || []);
      })
      .catch((e) => setErr(e instanceof Error ? e.message : 'Failed to load dashboard'));
  }, []);

  useEffect(() => {
    const ws = new WebSocket(buildWebSocketURL('/api/v1/ws/resources'));
    ws.onmessage = (ev) => {
      try {
        const frame = JSON.parse(ev.data) as { nodes?: NodeLiveResource[] };
        if (Array.isArray(frame.nodes)) setLiveNodes(frame.nodes);
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, []);

  function moveWidget(idx: number, delta: number) {
    const target = idx + delta;
    if (target < 0 || target >= widgets.length) return;
    const cp = [...widgets];
    const [item] = cp.splice(idx, 1);
    cp.splice(target, 0, item);
    setWidgets(cp);
  }

  function handleDrop(targetIdx: number) {
    if (dragIdx === null || dragIdx === targetIdx) return;
    const cp = [...widgets];
    const [item] = cp.splice(dragIdx, 1);
    cp.splice(targetIdx, 0, item);
    setWidgets(cp);
    setDragIdx(null);
  }

  const fmtGB = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
  const fmtMbps = (bps: number) => `${(bps / 1_000_000).toFixed(2)} Mbps`;

  function renderSparkline(hist: Array<{ rx_bps: number; tx_bps: number }>) {
    if (!hist || hist.length < 2) {
      return <div className="h-10 flex items-center text-[10px] text-[var(--text-secondary)]">{t.collecting1sSamples}</div>;
    }
    const maxVal = Math.max(1000, ...hist.map((p) => p.rx_bps + p.tx_bps));
    const w = 220;
    const h = 40;
    const pts = hist
      .map((p, i) => {
        const x = (i / (hist.length - 1)) * w;
        const y = h - ((p.rx_bps + p.tx_bps) / maxVal) * (h - 4) - 2;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
    return (
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-10 overflow-visible">
        <polyline fill="none" stroke="#00E5FF" strokeWidth="1.8" points={pts} />
      </svg>
    );
  }

  function renderWidget(w: WidgetPref, idx: number) {
    if (!w.visible && !customizeMode) return null;

    const wrap = (content: React.ReactNode) => (
      <div
        key={w.id}
        draggable={customizeMode}
        onDragStart={() => setDragIdx(idx)}
        onDragOver={(e) => e.preventDefault()}
        onDrop={() => handleDrop(idx)}
        className={`space-y-2 ${customizeMode ? 'rounded-2xl border border-dashed border-[var(--accent-cyan)]/50 p-3' : ''} ${
          !w.visible ? 'opacity-45' : ''
        }`}
      >
        {customizeMode && (
          <div className="flex items-center justify-between text-xs pb-1">
            <span className="flex items-center gap-1.5 font-semibold text-[var(--accent-cyan)] cursor-grab">
              <GripVertical className="h-4 w-4" /> {widgetTitles[w.id]}
            </span>
            <div className="flex items-center gap-1.5">
              <button onClick={() => moveWidget(idx, -1)} className="rounded border border-[var(--border-glass)] p-1"><ArrowUp className="h-3 w-3" /></button>
              <button onClick={() => moveWidget(idx, 1)} className="rounded border border-[var(--border-glass)] p-1"><ArrowDown className="h-3 w-3" /></button>
              <button
                onClick={() => setWidgets((prev) => prev.map((x) => (x.id === w.id ? { ...x, visible: !x.visible } : x)))}
                className="rounded border border-[var(--border-glass)] p-1"
              >
                {w.visible ? <Eye className="h-3 w-3 text-emerald-400" /> : <EyeOff className="h-3 w-3 text-rose-400" />}
              </button>
            </div>
          </div>
        )}
        {w.visible && content}
      </div>
    );

    if (w.id === 'stats') {
      const st = dash?.stats;
      return wrap(
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="titan-hex-surface rounded-2xl p-4 neon-glow">
            <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
              <span>{t.statActiveTotalUsers}</span>
              <Users className="h-4 w-4 text-[var(--accent-cyan)]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-bold text-[var(--accent-cyan)]" dir="ltr">
              {st ? `${st.active_users} / ${st.total_users}` : '—'}
            </div>
          </div>
          <div className="titan-hex-surface rounded-2xl p-4">
            <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
              <span>{t.statLiveOnline}</span>
              <Activity className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-bold text-emerald-400" dir="ltr">
              {st ? st.online_now : '—'}
            </div>
          </div>
          <div className="titan-hex-surface rounded-2xl p-4">
            <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
              <span>{t.statTodayTraffic}</span>
              <BarChart3 className="h-4 w-4 text-[var(--accent-blue)]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-bold" dir="ltr">
              {st ? fmtGB(st.today_traffic_bytes) : '—'}
            </div>
          </div>
          <div onClick={() => onNavigate('wallet')} className="titan-hex-surface rounded-2xl p-4 cursor-pointer hover:border-[var(--accent-cyan)]">
            <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
              <span>{t.statResellerBalQuota}</span>
              <Coins className="h-4 w-4 text-amber-400" />
            </div>
            <div className="mt-2 font-mono-tech text-lg font-bold text-amber-300" dir="ltr">
              {st ? `${st.balance_amount.toFixed(2)} ${st.currency_code || 'USD'}` : '—'}
            </div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              {st ? (st.quota_bytes === 0 ? t.statUnlimitedQuota : `${fmtGB(st.quota_bytes - st.quota_used_bytes)} ${t.statRemainingSuffix}`) : ''}
            </div>
          </div>
        </div>
      );
    }

    if (w.id === 'resources') {
      return wrap(
        <div className="titan-glass rounded-2xl p-5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Server className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.resWidgetHeader}
            </h3>
            <button
              onClick={() => {
                setTorchNodeId(liveNodes[0]?.node_id || nodeList[0]?.id || '');
                setTorchOpen(true);
              }}
              className="flex items-center gap-1.5 rounded-xl bg-amber-500/20 border border-amber-500/40 px-3 py-1.5 text-amber-300"
            >
              <Flame className="h-3.5 w-3.5" /> {t.openLiveTorch}
            </button>
          </div>
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {liveNodes.length === 0 ? (
              <div className="text-[var(--text-secondary)]">{t.waitingWSFrames}</div>
            ) : (
              liveNodes.map((n) => (
                <div key={n.node_id} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/50 p-3.5 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">{n.node_name}</span>
                    <span className="font-mono-tech text-[10px] text-emerald-400" dir="ltr">{n.host}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-1 font-mono-tech text-[11px]">
                    <span>{t.cpuLabel}: <span dir="ltr">{n.cpu_percent.toFixed(1)}%</span></span>
                    <span>{t.loadLabel}: <span dir="ltr">{n.load1.toFixed(2)}</span></span>
                    <span>{t.ramLabel}: <span dir="ltr">{n.ram_used_mb}/{n.ram_total_mb} MB</span></span>
                    <span>{t.diskLabel}: <span dir="ltr">{n.disk_used_gb.toFixed(1)}/{n.disk_total_gb.toFixed(0)} GB</span></span>
                    <span className="text-[var(--accent-cyan)]" dir="ltr">↓ {fmtMbps(n.rx_bps)}</span>
                    <span className="text-emerald-300" dir="ltr">↑ {fmtMbps(n.tx_bps)}</span>
                  </div>
                  {renderSparkline(n.history_3m || [])}
                  <button
                    onClick={() => {
                      setTorchNodeId(n.node_id);
                      setTorchOpen(true);
                    }}
                    className="w-full rounded-lg border border-[var(--border-glass)] py-1 text-[11px] hover:border-amber-400 text-amber-300"
                  >
                    {t.liveTorchOnNode} {n.node_name}
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      );
    }

    if (w.id === 'analytics') {
      const an = dash?.analytics;
      const peakMax = Math.max(1, ...(an?.peak_hours_24h || []).map((h) => h.total_bytes));
      return wrap(
        <div className="titan-glass rounded-2xl p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <BarChart3 className="h-4 w-4 text-[var(--accent-blue)]" /> {t.analyticsHeader}
            </h3>
            {an && (
              <div className="font-mono-tech text-[11px] text-[var(--text-secondary)]">
                {t.onlinePeak24h}: <span dir="ltr">{an.online_peak_24h}</span> · {t.avgLabel}: <span dir="ltr">{an.online_avg_24h.toFixed(1)}</span>
              </div>
            )}
          </div>
          <div className="flex items-end gap-1 h-24 pt-2" dir="ltr">
            {(an?.peak_hours_24h || []).map((pt) => {
              const pct = Math.max(6, Math.round((pt.total_bytes / peakMax) * 100));
              return (
                <div key={pt.hour} title={`${pt.hour}:00 · ${fmtGB(pt.total_bytes)}`} className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                  <div className="w-full rounded-t bg-gradient-to-t from-[#00A3FF] to-[#00E5FF]" style={{ height: `${pct}%` }} />
                  {pt.hour % 4 === 0 && <span className="font-mono-tech text-[9px] text-[var(--text-secondary)]">{pt.hour}</span>}
                </div>
              );
            })}
          </div>
          {(an?.admin_breakdown || []).length > 0 && (
            <div className="grid gap-2 md:grid-cols-3 pt-1">
              {an!.admin_breakdown.slice(0, 6).map((a) => (
                <div key={a.admin_id} className="flex justify-between rounded-lg border border-[var(--border-glass)] px-3 py-1.5">
                  <span>{a.username} ({a.user_count})</span>
                  <span className="font-mono-tech text-[var(--accent-cyan)]" dir="ltr">{fmtGB(a.used_bytes)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      );
    }

    if (w.id === 'health') {
      const h = dash?.health;
      return wrap(
        <div className="titan-glass rounded-2xl p-5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <HeartPulse className="h-4 w-4 text-rose-400" /> {t.healthHeader}
            </h3>
            <span className="font-mono-tech text-base font-bold text-[var(--accent-cyan)]">
              {t.avgLabel} <span dir="ltr">{h?.average_score ?? 100}/100</span> · {h?.flagged_count ?? 0} {t.flaggedLabel}
            </span>
          </div>
          {(h?.disruption_alerts || []).map((al, i) => (
            <div key={i} className="rounded-xl border border-rose-500/50 bg-rose-500/15 p-3 flex items-center gap-2 text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{al.message}</span>
            </div>
          ))}
          <div className="grid gap-2 md:grid-cols-3">
            {(h?.users || []).slice(0, 6).map((u) => (
              <div key={u.user_id} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/40 p-2.5 flex items-center justify-between">
                <div>
                  <div className="font-medium">{u.username}</div>
                  <div className="text-[10px] text-[var(--text-secondary)]">{u.flags?.length ? u.flags.join(', ') : t.healthy}</div>
                </div>
                <span className={`font-mono-tech font-bold ${u.score < 50 ? 'text-rose-400' : u.score < 80 ? 'text-amber-300' : 'text-emerald-400'}`}>
                  {u.score}
                </span>
              </div>
            ))}
          </div>
        </div>
      );
    }

    if (w.id === 'isp') {
      const ispStatusLabel = (st: 'Good' | 'Medium' | 'Poor') =>
        st === 'Good' ? t.ispStatusGood : st === 'Medium' ? t.ispStatusMedium : t.ispStatusPoor;
      return wrap(
        <div className="titan-glass rounded-2xl p-5 space-y-3 text-xs">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <Wifi className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.ispMonitorHeader}
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-start">
              <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
                <tr>
                  <th className="p-2 text-start">{t.ispColISP}</th>
                  <th className="p-2 text-start">{t.ispColDevices}</th>
                  <th className="p-2 text-start">{t.ispColProtocols}</th>
                  <th className="p-2 text-start">{t.ispColMedianP95}</th>
                  <th className="p-2 text-start">{t.ispColLoss}</th>
                  <th className="p-2 text-end">{t.status}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-glass)]/30 font-mono-tech">
                {(dash?.isp_monitor || []).map((m) => (
                  <tr key={m.isp}>
                    <td className="p-2 font-sans font-medium">{m.isp}</td>
                    <td className="p-2">{m.device_count}</td>
                    <td className="p-2 text-[11px]">{(m.protocols || []).join(', ') || '—'}</td>
                    <td className="p-2" dir="ltr">{m.median_ping_ms} / {m.p95_ping_ms} ms</td>
                    <td className="p-2" dir="ltr">{m.packet_loss_pct.toFixed(1)}%</td>
                    <td className="p-2 text-end">
                      <span className={`font-sans rounded px-2 py-0.5 text-[10px] ${m.status === 'Good' ? 'bg-emerald-500/20 text-emerald-300' : m.status === 'Medium' ? 'bg-amber-500/20 text-amber-300' : 'bg-rose-500/20 text-rose-300'}`}>
                        {ispStatusLabel(m.status)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      );
    }

    if (w.id === 'iran_map') {
      const provs = dash?.iran_map?.provinces || [];
      const maxDev = Math.max(1, ...provs.map((p) => p.total_devices));
      return wrap(
        <div className="titan-glass rounded-2xl p-5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <MapPin className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.iranMapHeader}
            </h3>
            <span className="rounded-lg bg-[#00A3FF]/15 px-2.5 py-1 text-[11px] text-[var(--accent-cyan)]">
              {t.inferredMobileBadge}: {dash?.iran_map?.inferred_mobile_count ?? 0}
            </span>
          </div>
          <svg viewBox="0 0 700 280" className="w-full max-h-64">
            {provs.map((p) => {
              const pos = PROVINCE_GRID[p.code] || [0, 0];
              const x = 18 + pos[0] * 96;
              const y = 14 + pos[1] * 52;
              const intensity = p.total_devices > 0 ? 0.25 + (p.total_devices / maxDev) * 0.75 : 0.08;
              return (
                <g key={p.code}>
                  <rect
                    x={x}
                    y={y}
                    width={88}
                    height={44}
                    rx={8}
                    fill={`rgba(0, 229, 255, ${intensity.toFixed(2)})`}
                    stroke="rgba(0, 163, 255, 0.4)"
                  />
                  <text x={x + 44} y={y + 18} textAnchor="middle" fill="#E2E8F0" fontSize="9.5" fontWeight="600">
                    {lang === 'fa' ? p.name_fa : p.name_en.slice(0, 12)}
                  </text>
                  <text x={x + 44} y={y + 33} textAnchor="middle" fill="#94A3B8" fontSize="9">
                    {p.total_devices} ({p.inferred_mobile}m)
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      );
    }

    return wrap(
      <div className="grid gap-4 md:grid-cols-2 text-xs">
        <div className="titan-glass rounded-2xl p-5 space-y-2.5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold">{t.recentActivityFeed}</h3>
            <button onClick={() => onNavigate('audit')} className="text-[var(--accent-cyan)] hover:underline">
              {t.fourTabLogsLink}
            </button>
          </div>
          <div className="space-y-1.5 max-h-52 overflow-y-auto">
            {(dash?.recent_audit || []).length === 0 ? (
              <div className="py-4 text-center text-[var(--text-secondary)]">{t.noData}</div>
            ) : (
              (dash?.recent_audit || []).slice(0, 8).map((l) => (
                <div key={l.id} className="flex justify-between border-b border-[var(--border-glass)]/30 py-1.5">
                  <span>
                    <strong className="text-[var(--accent-cyan)]">{l.actor_username}</strong> · {l.action}
                  </span>
                  <span className="text-[var(--text-secondary)]">{formatDateLocalized(l.created_at, lang)}</span>
                </div>
              ))
            )}
          </div>
        </div>
        <div className="titan-hex-surface rounded-2xl p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold flex items-center gap-2">
              <Shield className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.securityPostureTitle}
            </span>
            <span className="font-mono-tech text-xl font-bold text-[var(--accent-cyan)]" dir="ltr">
              {posture ? `${posture.score}/100` : '—'}
            </span>
          </div>
          <div className="text-[var(--text-secondary)] font-mono-tech" dir="ltr">
            {posture ? `${posture.storage_mode} · ${posture.cache_mode}` : ''}
          </div>
          <button onClick={() => onNavigate('security')} className="text-[var(--accent-blue)] hover:underline">
            {t.configureSecurityLink}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">{t.dashTitle}</h2>
        <button
          onClick={() => setCustomizeMode((c) => !c)}
          className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs ${
            customizeMode ? 'border-[var(--accent-cyan)] bg-[#00A3FF]/20 text-[var(--accent-cyan)]' : 'border-[var(--border-glass)]'
          }`}
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          {customizeMode ? t.dashDoneCustomizing : t.dashCustomize}
        </button>
      </div>

      {(dash?.announcements || []).slice(0, 2).map((a) => (
        <div key={a.id} className="titan-glass rounded-xl border border-amber-500/40 px-4 py-2.5 flex items-center gap-2 text-xs">
          <Megaphone className="h-4 w-4 text-amber-400 shrink-0" />
          <strong className="text-amber-300">{a.title}:</strong>
          <span>{a.body}</span>
        </div>
      ))}

      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{err}</div>}

      <div className="space-y-5">{widgets.map((w, idx) => renderWidget(w, idx))}</div>

      <LiveTorchDrawer open={torchOpen} onClose={() => setTorchOpen(false)} nodes={nodeList} initialNodeId={torchNodeId} lang={lang} />
    </div>
  );
}
