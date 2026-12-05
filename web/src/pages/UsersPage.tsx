import { useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  CheckSquare,
  Copy,
  Edit3,
  ExternalLink,
  Laptop,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Square,
  Trash2,
  Unplug,
} from 'lucide-react';
import {
  apiRequest,
  NodeRecord,
  OutboundRecord,
  UsageSampleRecord,
  UserDeviceRecord,
  UserRecord,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

const WEEKDAYS: Array<{ key: string; label_fa: string; label_en: string }> = [
  { key: 'sat', label_fa: 'شنبه', label_en: 'Saturday' },
  { key: 'sun', label_fa: 'یکشنبه', label_en: 'Sunday' },
  { key: 'mon', label_fa: 'دوشنبه', label_en: 'Monday' },
  { key: 'tue', label_fa: 'سه‌شنبه', label_en: 'Tuesday' },
  { key: 'wed', label_fa: 'چهارشنبه', label_en: 'Wednesday' },
  { key: 'thu', label_fa: 'پنج‌شنبه', label_en: 'Thursday' },
  { key: 'fri', label_fa: 'جمعه', label_en: 'Friday' },
];

export function UsersPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [outbounds, setOutbounds] = useState<OutboundRecord[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [createdSubUrl, setCreatedSubUrl] = useState('');

  // Create / Edit User modal
  const [showModal, setShowModal] = useState(false);
  const [editingUser, setEditingUser] = useState<UserRecord | null>(null);
  const [form, setForm] = useState({
    username: '',
    download_password: '',
    quota_gb: 50,
    daily_quota_gb: 0,
    reset_cycle: 'none',
    duration_days: 30,
    conn_limit: 2,
    speed_limit_mbps: 20,
    burst_limit_mbps: 35,
    burst_time_sec: 10,
    fair_usage_enabled: false,
    fup_gb: 100,
    fup_speed_mbps: 2,
    domestic_free_enabled: false,
    auto_spillover: true,
    schedule_enabled: false,
    selected_outbound_id: '',
    note: '',
  });
  const [matrix, setMatrix] = useState<Record<string, { enabled: boolean; primary: boolean; protocols: string[] }>>({});
  const [schedDays, setSchedDays] = useState<Record<string, { enabled: boolean; start_hhmm: string; end_hhmm: string }>>({
    sat: { enabled: true, start_hhmm: '08:00', end_hhmm: '23:00' },
  });

  // Modals: Devices, Usage Chart, Bulk Report
  const [devicesUser, setDevicesUser] = useState<UserRecord | null>(null);
  const [devices, setDevices] = useState<UserDeviceRecord[]>([]);
  const [usageUser, setUsageUser] = useState<UserRecord | null>(null);
  const [usageRange, setUsageRange] = useState<'24h' | '7d' | '30d'>('7d');
  const [usageSamples, setUsageSamples] = useState<UsageSampleRecord[]>([]);
  const [bulkReport, setBulkReport] = useState<{ succeeded: string[]; failed: Array<{ user_id: string; error: string }> } | null>(null);

  async function loadAll() {
    try {
      const [uRes, nRes] = await Promise.all([
        apiRequest<{ items: UserRecord[] }>('/api/v1/users'),
        apiRequest<{ items: NodeRecord[] }>('/api/v1/nodes'),
      ]);
      setUsers(uRes.items || []);
      const nodeList = nRes.items || [];
      setNodes(nodeList);
      if (nodeList.length > 0) {
        apiRequest<{ items: OutboundRecord[] }>(`/api/v1/nodes/${nodeList[0].id}/outbounds`)
          .then((obRes) => setOutbounds(obRes.items || []))
          .catch(() => {});
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Load users failed');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  function openCreate() {
    setEditingUser(null);
    setForm({
      username: '',
      download_password: '',
      quota_gb: 50,
      daily_quota_gb: 0,
      reset_cycle: 'none',
      duration_days: 30,
      conn_limit: 2,
      speed_limit_mbps: 20,
      burst_limit_mbps: 35,
      burst_time_sec: 10,
      fair_usage_enabled: false,
      fup_gb: 100,
      fup_speed_mbps: 2,
      domestic_free_enabled: false,
      auto_spillover: true,
      schedule_enabled: false,
      selected_outbound_id: '',
      note: '',
    });
    const initMatrix: typeof matrix = {};
    nodes.forEach((n, idx) => {
      initMatrix[n.id] = { enabled: idx === 0, primary: idx === 0, protocols: ['wg', 'awg', 'openvpn'] };
    });
    setMatrix(initMatrix);
    setShowModal(true);
  }

  function openEdit(u: UserRecord) {
    setEditingUser(u);
    setForm({
      username: u.username,
      download_password: '',
      quota_gb: +(u.quota_bytes / 1024 ** 3).toFixed(2),
      daily_quota_gb: +(u.daily_quota_bytes / 1024 ** 3).toFixed(2),
      reset_cycle: u.reset_cycle || 'none',
      duration_days: 30,
      conn_limit: u.conn_limit || 1,
      speed_limit_mbps: u.speed_limit_mbps,
      burst_limit_mbps: u.burst_limit_mbps,
      burst_time_sec: u.burst_time_sec || 10,
      fair_usage_enabled: u.fair_usage_enabled,
      fup_gb: +(u.fup_bytes / 1024 ** 3).toFixed(2),
      fup_speed_mbps: u.fup_speed_mbps,
      domestic_free_enabled: u.domestic_free_enabled,
      auto_spillover: true,
      schedule_enabled: u.schedule?.enabled || false,
      selected_outbound_id: u.selected_outbound_id || '',
      note: u.note || '',
    });
    const initMatrix: typeof matrix = {};
    nodes.forEach((n) => {
      const b = u.bindings?.find((x) => x.node_id === n.id);
      initMatrix[n.id] = {
        enabled: !!b,
        primary: !!b?.is_primary,
        protocols: b?.protocols || ['wg'],
      };
    });
    setMatrix(initMatrix);
    if (u.schedule?.days) setSchedDays(u.schedule.days);
    setShowModal(true);
  }

  async function handleSaveUser(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    const bindings = Object.entries(matrix)
      .filter(([, v]) => v.enabled && v.protocols.length > 0)
      .map(([node_id, v]) => ({ node_id, is_primary: v.primary, protocols: v.protocols }));

    const payload = {
      ...form,
      quota_gb: Number(form.quota_gb) || 0,
      daily_quota_gb: Number(form.daily_quota_gb) || 0,
      duration_days: Number(form.duration_days) || 0,
      conn_limit: Math.max(1, Number(form.conn_limit) || 1),
      speed_limit_mbps: Number(form.speed_limit_mbps) || 0,
      burst_limit_mbps: Number(form.burst_limit_mbps) || 0,
      burst_time_sec: Number(form.burst_time_sec) || 0,
      fup_gb: Number(form.fup_gb) || 0,
      fup_speed_mbps: Number(form.fup_speed_mbps) || 0,
      selected_outbound_id: form.selected_outbound_id ? form.selected_outbound_id : undefined,
      schedule: { enabled: form.schedule_enabled, days: schedDays },
      bindings,
    };

    try {
      if (editingUser) {
        await apiRequest(`/api/v1/users/${editingUser.id}`, { method: 'PATCH', body: JSON.stringify(payload) });
        setMsg(lang === 'fa' ? `کاربر ${editingUser.username} به‌روزرسانی شد.` : `Updated ${editingUser.username}.`);
      } else {
        const created = await apiRequest<UserRecord>('/api/v1/users', { method: 'POST', body: JSON.stringify(payload) });
        const subUrl = `${window.location.origin}/sub/${created.sub_token}`;
        setCreatedSubUrl(subUrl);
        setMsg(lang === 'fa' ? `کاربر ${created.username} با موفقیت ساخته شد.` : `Created ${created.username}.`);
      }
      setShowModal(false);
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Save user failed');
    }
  }

  async function handleBulk(action: 'enable' | 'disable' | 'delete') {
    setErr('');
    try {
      const res = await apiRequest<{ succeeded: string[]; failed: Array<{ user_id: string; error: string }> }>('/api/v1/users/bulk', {
        method: 'POST',
        body: JSON.stringify({ action, user_ids: selected }),
      });
      setBulkReport(res);
      setSelected([]);
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Bulk action failed');
    }
  }

  async function openDevices(u: UserRecord) {
    setDevicesUser(u);
    try {
      const res = await apiRequest<{ items: UserDeviceRecord[] }>(`/api/v1/users/${u.id}/devices`);
      setDevices(res.items || []);
    } catch {
      setDevices([]);
    }
  }

  async function openUsage(u: UserRecord, rng: '24h' | '7d' | '30d' = usageRange) {
    setUsageUser(u);
    setUsageRange(rng);
    try {
      const res = await apiRequest<{ items: UsageSampleRecord[] }>(`/api/v1/users/${u.id}/usage?range=${rng}`);
      setUsageSamples(res.items || []);
    } catch {
      setUsageSamples([]);
    }
  }

  const fmtGB = (b: number) => (b === 0 ? '∞' : `${(b / 1024 ** 3).toFixed(2)} GiB`);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">{t.navUsers}</h2>
        <div className="flex flex-wrap gap-2 text-xs">
          {selected.length > 0 && (
            <>
              <button onClick={() => handleBulk('enable')} className="rounded-xl border border-emerald-500/40 px-3 py-2 text-emerald-300">{t.usersEnableSel} ({selected.length})</button>
              <button onClick={() => handleBulk('disable')} className="rounded-xl border border-amber-500/40 px-3 py-2 text-amber-300">{t.usersDisableSel} ({selected.length})</button>
              <button onClick={() => handleBulk('delete')} className="rounded-xl border border-rose-500/40 px-3 py-2 text-rose-300">{t.usersDeleteSel} ({selected.length})</button>
            </>
          )}
          <button onClick={openCreate} className="flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
            <Plus className="h-4 w-4" /> {t.usersCreateBtn}
          </button>
        </div>
      </div>

      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">{msg}</div>}
      {createdSubUrl && (
        <div className="rounded-xl border border-[var(--accent-cyan)]/40 bg-[#00A3FF]/10 p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="space-y-1 min-w-0">
            <div className="font-semibold text-[var(--accent-cyan)]">{t.usersSubCreatedTitle}</div>
            <div dir="ltr" className="font-mono-tech text-[11px] truncate">{createdSubUrl}</div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => navigator.clipboard?.writeText(createdSubUrl)}
              className="flex items-center gap-1 rounded-lg bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-2.5 py-1.5 text-[var(--accent-cyan)]"
            >
              <Copy className="h-3.5 w-3.5" /> {t.usersCopySubTip}
            </button>
            <a
              href={createdSubUrl}
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1 rounded-lg border border-[var(--border-glass)] px-2.5 py-1.5 hover:border-[var(--accent-cyan)]"
            >
              <ExternalLink className="h-3.5 w-3.5" /> {t.usersOpenPortalTip}
            </a>
          </div>
        </div>
      )}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{err}</div>}

      <div className="titan-glass overflow-x-auto rounded-2xl">
        <table className="w-full text-start text-xs">
          <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
            <tr>
              <th className="p-3 w-8"></th>
              <th className="p-3 text-start">{t.usersColUser}</th>
              <th className="p-3 text-start">{t.usersColStatusOnline}</th>
              <th className="p-3 text-start">{t.usersColUsageQuota}</th>
              <th className="p-3 text-start">{t.usersColSpeedBurst}</th>
              <th className="p-3 text-start">{t.usersColExpiry}</th>
              <th className="p-3 text-end">{t.actions}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-glass)]/40">
            {users.length === 0 ? (
              <tr><td colSpan={7} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
            ) : (
              users.map((u) => (
                <tr key={u.id} className="hover:bg-[#00A3FF]/5">
                  <td className="p-3">
                    <button onClick={() => setSelected((p) => (p.includes(u.id) ? p.filter((x) => x !== u.id) : [...p, u.id]))}>
                      {selected.includes(u.id) ? <CheckSquare className="h-4 w-4 text-[var(--accent-cyan)]" /> : <Square className="h-4 w-4 text-[var(--text-secondary)]" />}
                    </button>
                  </td>
                  <td className="p-3">
                    <div className="font-mono-tech font-semibold">{u.username}</div>
                    <div className="flex items-center gap-1.5 font-mono-tech text-[10px] text-[var(--text-secondary)]">
                      <span>/sub/{u.sub_token.slice(0, 10)}...</span>
                      <button
                        type="button"
                        title={t.usersCopySubTip}
                        onClick={() => {
                          const url = `${window.location.origin}/sub/${u.sub_token}`;
                          navigator.clipboard?.writeText(url);
                          setMsg(lang === 'fa' ? `لینک اشتراک ${u.username} کپی شد.` : `Copied sub link for ${u.username}.`);
                        }}
                        className="text-[var(--accent-cyan)] hover:underline"
                      >
                        <Copy className="h-3 w-3 inline" />
                      </button>
                      <a
                        title={t.usersOpenPortalTip}
                        href={`/sub/${u.sub_token}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-[var(--accent-blue)] hover:text-[var(--accent-cyan)]"
                      >
                        <ExternalLink className="h-3 w-3 inline" />
                      </a>
                    </div>
                  </td>
                  <td className="p-3">
                    <div className="flex items-center gap-2">
                      <span className={`h-2 w-2 rounded-full ${u.is_online ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-slate-500'}`} />
                      <span className="font-mono-tech">{u.status}</span>
                    </div>
                  </td>
                  <td className="p-3 font-mono-tech">{fmtGB(u.used_bytes)} / {fmtGB(u.quota_bytes)}</td>
                  <td className="p-3 font-mono-tech">
                    {u.speed_limit_mbps > 0 ? `${u.speed_limit_mbps}M` : '∞'}
                    {u.burst_limit_mbps > 0 ? ` (Burst ${u.burst_limit_mbps}M/${u.burst_time_sec}s)` : ''}
                  </td>
                  <td className="p-3 text-[var(--text-secondary)]">{u.expires_at ? formatDateLocalized(u.expires_at, lang, false) : '∞'}</td>
                  <td className="p-3 text-end">
                    <div className="flex items-center justify-end gap-1">
                      <button title={t.usersTipDevices} onClick={() => openDevices(u)} className="p-1 hover:text-[var(--accent-cyan)]"><Laptop className="h-4 w-4 inline" /></button>
                      <button title={t.usersTipUsageChart} onClick={() => openUsage(u)} className="p-1 hover:text-[var(--accent-cyan)]"><BarChart3 className="h-4 w-4 inline" /></button>
                      <button title={t.edit} onClick={() => openEdit(u)} className="p-1 hover:text-[var(--accent-cyan)]"><Edit3 className="h-4 w-4 inline" /></button>
                      <button
                        title={t.usersTipToggleStatus}
                        onClick={async () => {
                          try {
                            await apiRequest(`/api/v1/users/${u.id}/status`, { method: 'POST', body: JSON.stringify({ enabled: u.status !== 'active' }) });
                            await loadAll();
                          } catch (e) { setErr(e instanceof Error ? e.message : 'Status update failed'); }
                        }}
                        className="p-1 hover:text-amber-300"
                      >
                        <Power className="h-4 w-4 inline" />
                      </button>
                      <button
                        title={t.usersTipRevoke}
                        onClick={async () => {
                          try {
                            await apiRequest(`/api/v1/users/${u.id}/revoke`, { method: 'POST' });
                            setMsg(lang === 'fa' ? `کلیدها و لینک اشتراک ${u.username} ابطال و بازتولید شد.` : `Revoked & regenerated keys/sub for ${u.username}`);
                            await loadAll();
                          } catch (e) { setErr(e instanceof Error ? e.message : 'Revoke failed'); }
                        }}
                        className="p-1 hover:text-amber-300"
                      >
                        <RefreshCw className="h-4 w-4 inline" />
                      </button>
                      <button
                        title={t.usersTipResetUsage}
                        onClick={async () => {
                          try {
                            await apiRequest(`/api/v1/users/${u.id}/reset-usage`, { method: 'POST' });
                            await loadAll();
                          } catch (e) { setErr(e instanceof Error ? e.message : 'Reset usage failed'); }
                        }}
                        className="p-1 hover:text-emerald-300"
                      >
                        <RotateCcw className="h-4 w-4 inline" />
                      </button>
                      <button
                        title={t.delete}
                        onClick={async () => {
                          try {
                            await apiRequest(`/api/v1/users/${u.id}`, { method: 'DELETE' });
                            await loadAll();
                          } catch (e) { setErr(e instanceof Error ? e.message : 'Delete user failed'); }
                        }}
                        className="p-1 text-rose-400"
                      >
                        <Trash2 className="h-4 w-4 inline" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Create / Edit User Modal */}
      {showModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleSaveUser} className="w-full max-w-3xl max-h-[90vh] overflow-y-auto titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <h3 className="text-base font-semibold">{editingUser ? `${t.usersModalEditPrefix} ${editingUser.username}` : t.usersModalCreateTitle}</h3>
            <div className="grid gap-3 md:grid-cols-4">
              <input placeholder={t.username} value={form.username} disabled={!!editingUser} onChange={(e) => setForm({ ...form, username: e.target.value })} dir="ltr" required className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <label>{t.usersQuotaLabel}<input type="number" step="0.1" value={form.quota_gb} onChange={(e) => setForm({ ...form, quota_gb: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
              <label>{t.usersDailyCapLabel}<input type="number" step="0.1" value={form.daily_quota_gb} onChange={(e) => setForm({ ...form, daily_quota_gb: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
              <label>{t.usersDurationLabel}<input type="number" value={form.duration_days} onChange={(e) => setForm({ ...form, duration_days: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
            </div>

            <div className="grid gap-3 md:grid-cols-4">
              <label>{t.usersDevicesLimitLabel}<input type="number" value={form.conn_limit} onChange={(e) => setForm({ ...form, conn_limit: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
              <label>{t.usersSteadySpeedLabel}<input type="number" value={form.speed_limit_mbps} onChange={(e) => setForm({ ...form, speed_limit_mbps: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
              <label>{t.usersBurstCeilLabel}<input type="number" value={form.burst_limit_mbps} onChange={(e) => setForm({ ...form, burst_limit_mbps: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
              <label>{t.usersBurstTimeLabel}<input type="number" value={form.burst_time_sec} onChange={(e) => setForm({ ...form, burst_time_sec: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <input placeholder={t.usersDownloadPassPh} value={form.download_password} onChange={(e) => setForm({ ...form, download_password: e.target.value })} dir="ltr" className="w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" />
              <label className="flex items-center gap-2">
                <span className="text-[var(--text-secondary)] shrink-0">{t.usersOutboundLabel}:</span>
                <select
                  value={form.selected_outbound_id}
                  onChange={(e) => setForm({ ...form, selected_outbound_id: e.target.value })}
                  className="flex-1 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2.5 py-1.5"
                >
                  <option value="">{t.usersOutboundDirect}</option>
                  {outbounds.map((ob) => (
                    <option key={ob.id} value={ob.id}>{ob.name} ({ob.type})</option>
                  ))}
                </select>
              </label>
            </div>

            <div className="flex flex-wrap gap-4 pt-1">
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.fair_usage_enabled} onChange={(e) => setForm({ ...form, fair_usage_enabled: e.target.checked })} /> {t.usersFUPLabel}</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.domestic_free_enabled} onChange={(e) => setForm({ ...form, domestic_free_enabled: e.target.checked })} /> {t.usersDomesticFreeLabel}</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.auto_spillover} onChange={(e) => setForm({ ...form, auto_spillover: e.target.checked })} /> {t.usersAutoSpilloverLabel}</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.schedule_enabled} onChange={(e) => setForm({ ...form, schedule_enabled: e.target.checked })} /> {t.usersScheduleLabel}</label>
            </div>

            {form.fair_usage_enabled && (
              <div className="grid gap-3 md:grid-cols-2">
                <label>{t.usersFupThreshLabel}<input type="number" value={form.fup_gb} onChange={(e) => setForm({ ...form, fup_gb: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
                <label>{t.usersFupSpeedLabel}<input type="number" value={form.fup_speed_mbps} onChange={(e) => setForm({ ...form, fup_speed_mbps: +e.target.value })} dir="ltr" className="mt-1 w-full font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5" /></label>
              </div>
            )}

            {form.schedule_enabled && (
              <div className="rounded-xl border border-[var(--border-glass)] p-3 space-y-2">
                {WEEKDAYS.map((d) => {
                  const cur = schedDays[d.key] || { enabled: false, start_hhmm: '08:00', end_hhmm: '23:00' };
                  return (
                    <div key={d.key} className="flex flex-wrap items-center gap-2">
                      <label className="w-32 flex items-center gap-2">
                        <input type="checkbox" checked={cur.enabled} onChange={(e) => setSchedDays({ ...schedDays, [d.key]: { ...cur, enabled: e.target.checked } })} />
                        {lang === 'fa' ? d.label_fa : d.label_en}
                      </label>
                      <input value={cur.start_hhmm} onChange={(e) => setSchedDays({ ...schedDays, [d.key]: { ...cur, start_hhmm: e.target.value } })} dir="ltr" className="w-20 font-mono-tech rounded border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1" />
                      <span>→</span>
                      <input value={cur.end_hhmm} onChange={(e) => setSchedDays({ ...schedDays, [d.key]: { ...cur, end_hhmm: e.target.value } })} dir="ltr" className="w-20 font-mono-tech rounded border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1" />
                    </div>
                  );
                })}
              </div>
            )}

            <div className="space-y-2">
              <div className="font-semibold text-[var(--accent-cyan)]">{t.usersMatrixTitle}</div>
              {nodes.map((n) => {
                const row = matrix[n.id] || { enabled: false, primary: false, protocols: ['wg'] };
                return (
                  <div key={n.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/50 px-3 py-2">
                    <label className="flex items-center gap-2">
                      <input type="checkbox" checked={row.enabled} onChange={(e) => setMatrix({ ...matrix, [n.id]: { ...row, enabled: e.target.checked } })} />
                      <span>{n.name} ({n.host})</span>
                    </label>
                    {row.enabled && (
                      <div className="flex items-center gap-3 font-mono-tech">
                        {['wg', 'awg', 'openvpn'].map((p) => (
                          <label key={p} className="flex items-center gap-1 uppercase">
                            <input
                              type="checkbox"
                              checked={row.protocols.includes(p)}
                              onChange={(e) => {
                                const next = e.target.checked ? [...row.protocols, p] : row.protocols.filter((x) => x !== p);
                                setMatrix({ ...matrix, [n.id]: { ...row, protocols: next } });
                              }}
                            />
                            {p}
                          </label>
                        ))}
                        <label className="flex items-center gap-1 text-[var(--accent-cyan)] font-sans">
                          <input
                            type="radio"
                            checked={row.primary}
                            onChange={() => {
                              const next = { ...matrix };
                              Object.keys(next).forEach((k) => { next[k] = { ...next[k], primary: k === n.id }; });
                              setMatrix(next);
                            }}
                          />
                          {t.usersPrimaryLabel}
                        </label>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowModal(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">{t.save}</button>
            </div>
          </form>
        </div>
      )}

      {/* Connected Devices Modal */}
      {devicesUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-2xl titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold">{t.usersConnectedDevicesTitle} — {devicesUser.username}</h3>
              <button
                onClick={async () => {
                  await apiRequest(`/api/v1/users/${devicesUser.id}/disconnect`, { method: 'POST', body: JSON.stringify({ cooldown_sec: 300 }) });
                  setMsg(lang === 'fa' ? `اتصال ${devicesUser.username} قطع شد (مسدودیت ۵ دقیقه‌ای).` : `Disconnected ${devicesUser.username} (5m cooldown active).`);
                  await openDevices(devicesUser);
                  await loadAll();
                }}
                className="flex items-center gap-1.5 rounded-xl border border-rose-500/40 px-3 py-1.5 text-rose-300"
              >
                <Unplug className="h-3.5 w-3.5" /> {t.usersDisconnectBlockBtn}
              </button>
            </div>
            {devices.length === 0 ? (
              <div className="py-6 text-center text-[var(--text-secondary)]">{t.usersNoDevices}</div>
            ) : (
              <div className="space-y-2 max-h-72 overflow-y-auto">
                {devices.map((d) => (
                  <div key={d.id} className="flex items-center justify-between rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/50 p-3">
                    <div>
                      <div className="font-mono-tech font-semibold">{d.protocol.toUpperCase()} · {d.client_app || d.os || d.device_id}</div>
                      <div className="font-mono-tech text-[11px] text-[var(--text-secondary)]" dir="ltr">{d.public_ip} → {d.tunnel_ip} ({d.isp || 'ISP'})</div>
                    </div>
                    <span className={`font-mono-tech ${d.is_online ? 'text-emerald-400' : 'text-[var(--text-secondary)]'}`}>
                      {d.is_online ? t.online : t.offline}
                    </span>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end">
              <button onClick={() => setDevicesUser(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.close}</button>
            </div>
          </div>
        </div>
      )}

      {usageUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-xl titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold flex items-center gap-2">
                <Activity className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.usersUsageHistoryTitle} — {usageUser.username}
              </h3>
              <div className="flex gap-1">
                {(['24h', '7d', '30d'] as const).map((r) => (
                  <button
                    key={r}
                    onClick={() => openUsage(usageUser, r)}
                    className={`rounded-lg px-2.5 py-1 font-mono-tech ${usageRange === r ? 'bg-[#00A3FF]/25 text-[var(--accent-cyan)]' : 'border border-[var(--border-glass)]'}`}
                  >
                    {r}
                  </button>
                ))}
              </div>
            </div>
            {usageSamples.length === 0 ? (
              <div className="py-8 text-center text-[var(--text-secondary)]">{t.usersNoUsageSamples}</div>
            ) : (
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {usageSamples.map((s) => (
                  <div key={s.id} className="flex items-center justify-between rounded-xl bg-[var(--bg-obsidian)]/50 px-3 py-2 font-mono-tech">
                    <span>{formatDateLocalized(s.bucket_at, lang)}</span>
                    <span className="text-[var(--accent-cyan)]" dir="ltr">{((s.rx_bytes + s.tx_bytes) / 1024 ** 2).toFixed(2)} MiB ({(s.billable_bytes / 1024 ** 2).toFixed(2)} MiB)</span>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end">
              <button onClick={() => setUsageUser(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.close}</button>
            </div>
          </div>
        </div>
      )}

      {bulkReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md titan-hex-surface rounded-2xl p-6 space-y-3 text-xs">
            <h3 className="text-base font-semibold">{t.usersBulkReportTitle}</h3>
            <div className="text-emerald-300">{t.usersBulkSucceeded}: {bulkReport.succeeded.length}</div>
            <div className="text-rose-300">{t.usersBulkFailed}: {bulkReport.failed.length}</div>
            {bulkReport.failed.map((f) => (
              <div key={f.user_id} className="rounded-lg bg-rose-500/10 p-2 font-mono-tech text-rose-300" dir="ltr">{f.user_id}: {f.error}</div>
            ))}
            <div className="flex justify-end">
              <button onClick={() => setBulkReport(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.close}</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
