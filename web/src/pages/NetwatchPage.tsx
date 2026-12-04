import { useEffect, useState } from 'react';
import { Activity, Play, Plus, Radio, Trash2 } from 'lucide-react';
import { apiRequest, NetwatchRuleRecord } from '../lib/api';
import { Lang, translations } from '../i18n/translations';

export function NetwatchPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [rules, setRules] = useState<NetwatchRuleRecord[]>([]);
  const [alerts, setAlerts] = useState<Array<{ rule_name: string; state: string; actions_executed: string[]; detail: string; timestamp: string }>>([]);
  const [form, setForm] = useState({
    name: '',
    target_type: 'tunnel',
    target_id: '',
    probe_type: 'tcp' as 'ping' | 'tcp' | 'http',
    probe_target: '',
    fail_threshold: 3,
    actions: ['failover', 'telegram_alert'],
    webhook_url: '',
  });
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  async function load() {
    try {
      const res = await apiRequest<{ items: NetwatchRuleRecord[]; alerts: typeof alerts }>('/api/v1/netwatch');
      setRules(res.items || []);
      setAlerts(res.alerts || []);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load netwatch');
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/netwatch', {
        method: 'POST',
        body: JSON.stringify({ ...form, is_enabled: true }),
      });
      setForm({ ...form, name: '', probe_target: '', target_id: '', webhook_url: '' });
      setMsg(lang === 'fa' ? 'قانون Netwatch اضافه شد.' : 'Netwatch probe rule added.');
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create failed');
    }
  }

  async function handleRunNow() {
    setErr('');
    try {
      const res = await apiRequest<{ items: NetwatchRuleRecord[]; alerts: typeof alerts }>('/api/v1/netwatch/run', { method: 'POST' });
      setRules(res.items || []);
      setMsg(
        lang === 'fa'
          ? `${res.items?.length || 0} تست اجرا شد (${res.alerts?.length || 0} تغییر وضعیت).`
          : `Executed ${res.items?.length || 0} probes (${res.alerts?.length || 0} state transitions).`
      );
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Probe run failed');
    }
  }

  function toggleAction(act: string) {
    setForm((prev) => ({
      ...prev,
      actions: prev.actions.includes(act) ? prev.actions.filter((x) => x !== act) : [...prev.actions, act],
    }));
  }

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <Radio className="h-5 w-5 text-[var(--accent-cyan)]" /> {t.navNetwatch}
        </h2>
        <button onClick={handleRunNow} className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
          <Play className="h-4 w-4" /> {t.nwRunAllBtn}
        </button>
      </div>

      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-emerald-300">{msg}</div>}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-rose-300">{err}</div>}

      <form onSubmit={handleCreate} className="titan-glass rounded-2xl p-5 space-y-3">
        <h3 className="text-sm font-semibold">{t.nwAddRuleTitle}</h3>
        <div className="grid gap-3 md:grid-cols-4">
          <input placeholder={t.nwRuleNamePh} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          <select value={form.probe_type} onChange={(e) => setForm({ ...form, probe_type: e.target.value as 'ping' | 'tcp' | 'http' })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
            <option value="ping">{t.nwProbePing}</option>
            <option value="tcp">{t.nwProbeTCP}</option>
            <option value="http">{t.nwProbeHTTP}</option>
          </select>
          <input placeholder={t.nwTargetPh} value={form.probe_target} onChange={(e) => setForm({ ...form, probe_target: e.target.value })} dir="ltr" required className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          <input type="number" min="1" placeholder={t.nwFailThreshPh} value={form.fail_threshold} onChange={(e) => setForm({ ...form, fail_threshold: +e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
        </div>
        <div className="grid gap-3 md:grid-cols-3">
          <select value={form.target_type} onChange={(e) => setForm({ ...form, target_type: e.target.value })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
            <option value="tunnel">{t.nwTargetTunnel}</option>
            <option value="node">{t.nwTargetNode}</option>
            <option value="outbound">{t.nwTargetOutbound}</option>
            <option value="host">{t.nwTargetHost}</option>
          </select>
          <input placeholder={t.nwTargetUUIDPh} value={form.target_id} onChange={(e) => setForm({ ...form, target_id: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          <input placeholder={t.nwWebhookURLPh} value={form.webhook_url} onChange={(e) => setForm({ ...form, webhook_url: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-3 font-mono-tech">
            {(['failover', 'restart_interface', 'telegram_alert', 'webhook'] as const).map((a) => (
              <label key={a} className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={form.actions.includes(a)} onChange={() => toggleAction(a)} />
                {a}
              </label>
            ))}
          </div>
          <button type="submit" className="flex items-center gap-1.5 rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-[var(--accent-cyan)]">
            <Plus className="h-4 w-4" /> {t.nwAddRuleBtn}
          </button>
        </div>
      </form>

      <div className="titan-glass overflow-x-auto rounded-2xl">
        <table className="w-full text-start">
          <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
            <tr>
              <th className="p-3 text-start">{t.nwColRule}</th>
              <th className="p-3 text-start">{t.nwColProbeTarget}</th>
              <th className="p-3 text-start">{t.nwColStateLat}</th>
              <th className="p-3 text-start">{t.nwColTriggers}</th>
              <th className="p-3 text-end">{t.actions}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-glass)]/40">
            {rules.length === 0 ? (
              <tr><td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
            ) : (
              rules.map((r) => (
                <tr key={r.id}>
                  <td className="p-3 font-medium">{r.name}</td>
                  <td className="p-3 font-mono-tech" dir="ltr">{r.probe_type.toUpperCase()} · {r.probe_target}</td>
                  <td className="p-3 font-mono-tech" dir="ltr">
                    <span className={r.last_state === 'up' ? 'text-emerald-400' : r.last_state === 'down' ? 'text-rose-400' : 'text-[var(--text-secondary)]'}>
                      {r.last_state.toUpperCase()}
                    </span>{' '}
                    · {r.last_latency_ms}ms ({t.nwFailsLabel}: {r.consecutive_fails}/{r.fail_threshold})
                  </td>
                  <td className="p-3 font-mono-tech text-[var(--accent-cyan)]">{(r.actions || []).join(', ')}</td>
                  <td className="p-3 text-end">
                    <button onClick={async () => { await apiRequest(`/api/v1/netwatch/${r.id}`, { method: 'DELETE' }); await load(); }} className="text-rose-400">
                      <Trash2 className="h-4 w-4 inline" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {alerts.length > 0 && (
        <div className="titan-glass rounded-2xl p-4 space-y-2">
          <div className="font-semibold flex items-center gap-2"><Activity className="h-4 w-4 text-amber-400" /> {t.nwRecentTriggers}</div>
          {alerts.map((al, i) => (
            <div key={i} className="font-mono-tech text-[11px] text-[var(--text-secondary)]" dir="ltr">
              [{al.state}] {al.rule_name} · actions=[{(al.actions_executed || []).join(',')}] · {al.detail}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
