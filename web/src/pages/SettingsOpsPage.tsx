import { useEffect, useState } from 'react';
import {
  Archive,
  Bot,
  CalendarX2,
  CheckCircle2,
  Download,
  Lock,
  RefreshCw,
  Rocket,
  Settings,
  Star,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  apiRequest,
  DomainSSLRecord,
  getPanelBasePath,
  PurgePreviewResponse,
  TelegramConfigRecord,
  UpdaterRunRecord,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

type OpsTab = 'telegram' | 'ssl' | 'backup' | 'purge' | 'updater';

export function SettingsOpsPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [tab, setTab] = useState<OpsTab>('telegram');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const [tg, setTg] = useState<TelegramConfigRecord>({
    enabled: false,
    has_token: false,
    allowed_chat_ids: [],
    use_outbound_proxy: true,
    outbound_proxy_url: 'socks5://127.0.0.1:10808',
    alert_node_tunnel: true,
    alert_resources: true,
    alert_audit: false,
    alert_receipts: true,
    daily_summary_hour: 20,
    scheduled_backup: 'daily',
  });
  const [botTokenInput, setBotTokenInput] = useState('');
  const [chatIDsText, setChatIDsText] = useState('');

  const [domains, setDomains] = useState<DomainSSLRecord[]>([]);
  const [domName, setDomName] = useState('');
  const [domPurpose, setDomPurpose] = useState<'panel' | 'shared_sub' | 'reseller_sub'>('shared_sub');
  const [pemTargetId, setPemTargetId] = useState('');
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');

  const [hostIPHint, setHostIPHint] = useState('');
  const [restoreNewIP, setRestoreNewIP] = useState('');
  const [settingsJSONText, setSettingsJSONText] = useState('');

  const [startJalali, setStartJalali] = useState('1403/01/01');
  const [endJalali, setEndJalali] = useState('1404/12/29');
  const [purgePreview, setPurgePreview] = useState<PurgePreviewResponse | null>(null);
  const [maxAuditRows, setMaxAuditRows] = useState(5000);
  const [maxConnRows, setMaxConnRows] = useState(10000);

  const [channel, setChannel] = useState<'stable' | 'beta'>('stable');
  const [updaterHistory, setUpdaterHistory] = useState<UpdaterRunRecord[]>([]);

  async function loadAll() {
    try {
      const [tgRes, sslRes, upRes] = await Promise.all([
        apiRequest<TelegramConfigRecord>('/api/v1/telegram/config'),
        apiRequest<{ items: DomainSSLRecord[] }>('/api/v1/ssl/domains'),
        apiRequest<{ items: UpdaterRunRecord[] }>('/api/v1/updater/history'),
      ]);
      setTg(tgRes);
      setChatIDsText((tgRes.allowed_chat_ids || []).join(', '));
      setDomains(sslRes.items || []);
      setUpdaterHistory(upRes.items || []);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load settings');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function handleSaveTelegram(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      const ids = chatIDsText
        .split(',')
        .map((s) => Number(s.trim()))
        .filter((n) => !Number.isNaN(n) && n !== 0);
      await apiRequest('/api/v1/telegram/config', {
        method: 'PUT',
        body: JSON.stringify({
          ...tg,
          bot_token: botTokenInput || undefined,
          allowed_chat_ids: ids,
        }),
      });
      setBotTokenInput('');
      setMsg(lang === 'fa' ? 'تنظیمات ربات تلگرام ذخیره شد.' : 'Telegram Bot configuration saved.');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Save Telegram failed');
    }
  }

  async function handleAddDomain(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/ssl/domains', {
        method: 'POST',
        body: JSON.stringify({ domain: domName, purpose: domPurpose, auto_renew: true }),
      });
      setDomName('');
      setMsg(lang === 'fa' ? 'دامنه اضافه شد.' : 'Domain added.');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Add domain failed');
    }
  }

  async function handleDownloadBackup() {
    setErr('');
    const tok = localStorage.getItem('titancore_token') || '';
    const q = hostIPHint.trim() ? `?host_ip=${encodeURIComponent(hostIPHint.trim())}` : '';
    const res = await fetch(`${getPanelBasePath()}/api/v1/backup/download${q}`, {
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
    });
    if (!res.ok) {
      setErr(`Backup download failed: HTTP ${res.status}`);
      return;
    }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'titancore-backup.tar.gz';
    a.click();
    setMsg(lang === 'fa' ? 'بکاپ کامل قابل مهاجرت دانلود شد.' : 'Full migratable backup downloaded.');
  }

  async function handleRestoreBackup(file: File | undefined) {
    if (!file) return;
    setErr('');
    try {
      const fd = new FormData();
      fd.append('file', file);
      if (restoreNewIP.trim()) fd.append('new_host_ip', restoreNewIP.trim());
      const tok = localStorage.getItem('titancore_token') || '';
      const res = await fetch(`${getPanelBasePath()}/api/v1/backup/restore`, {
        method: 'POST',
        headers: tok ? { Authorization: `Bearer ${tok}` } : {},
        body: fd,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Restore failed');
      setMsg(
        lang === 'fa'
          ? `${data.nodes_restored} نود و ${data.users_restored} کاربر بازیابی شد (IP: ${data.ip_rewritten_to || 'بدون تغییر'}).`
          : `Restored ${data.nodes_restored} node(s), ${data.users_restored} user(s) (IP: ${data.ip_rewritten_to || 'kept'}).`
      );
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Restore failed');
    }
  }

  return (
    <div className="space-y-5 text-xs">
      <h2 className="text-lg font-semibold flex items-center gap-2">
        <Settings className="h-5 w-5 text-[var(--accent-cyan)]" /> {t.navSettingsOps}
      </h2>

      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-emerald-300">{msg}</div>}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-rose-300">{err}</div>}

      <div className="flex flex-wrap gap-2">
        {(
          [
            { id: 'telegram', label: t.opsTabTelegram, icon: Bot },
            { id: 'ssl', label: t.opsTabSSL, icon: Lock },
            { id: 'backup', label: t.opsTabBackup, icon: Archive },
            { id: 'purge', label: t.opsTabPurge, icon: CalendarX2 },
            { id: 'updater', label: t.opsTabUpdater, icon: Rocket },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`flex items-center gap-2 rounded-xl px-3.5 py-2 border transition ${
                tab === item.id ? 'border-[var(--accent-cyan)] bg-[#00A3FF]/20 text-[var(--accent-cyan)]' : 'border-[var(--border-glass)] text-[var(--text-secondary)]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      {tab === 'telegram' && (
        <form onSubmit={handleSaveTelegram} className="titan-glass rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">{t.tgHeader}</h3>
            <span className="font-mono-tech text-[11px] text-[var(--accent-cyan)]">
              {tg.has_token ? t.tgTokenConfigured : t.tgNoToken}
            </span>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <input
              type="password"
              placeholder={tg.has_token ? t.tgNewTokenPh : t.tgTokenPh}
              value={botTokenInput}
              onChange={(e) => setBotTokenInput(e.target.value)}
              dir="ltr"
              className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
            />
            <input
              placeholder={t.tgChatIDsPh}
              value={chatIDsText}
              onChange={(e) => setChatIDsText(e.target.value)}
              dir="ltr"
              className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
            />
            <input
              placeholder={t.tgProxyURLPh}
              value={tg.outbound_proxy_url}
              onChange={(e) => setTg({ ...tg, outbound_proxy_url: e.target.value })}
              dir="ltr"
              className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
            />
            <div className="flex gap-2">
              <input
                type="number"
                min={-1}
                max={23}
                placeholder={t.tgSummaryHourPh}
                value={tg.daily_summary_hour}
                onChange={(e) => setTg({ ...tg, daily_summary_hour: +e.target.value })}
                dir="ltr"
                className="font-mono-tech w-28 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
              />
              <select
                value={tg.scheduled_backup}
                onChange={(e) => setTg({ ...tg, scheduled_backup: e.target.value as TelegramConfigRecord['scheduled_backup'] })}
                className="flex-1 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2"
              >
                <option value="off">{t.tgBackupOff}</option>
                <option value="daily">{t.tgBackupDaily}</option>
                <option value="weekly">{t.tgBackupWeekly}</option>
              </select>
            </div>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2"><input type="checkbox" checked={tg.enabled} onChange={(e) => setTg({ ...tg, enabled: e.target.checked })} /> {t.tgEnableBot}</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tg.use_outbound_proxy} onChange={(e) => setTg({ ...tg, use_outbound_proxy: e.target.checked })} /> {t.tgRouteProxy}</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tg.alert_node_tunnel} onChange={(e) => setTg({ ...tg, alert_node_tunnel: e.target.checked })} /> {t.tgAlertNodeTunnel}</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tg.alert_resources} onChange={(e) => setTg({ ...tg, alert_resources: e.target.checked })} /> {t.tgAlertResources}</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tg.alert_receipts} onChange={(e) => setTg({ ...tg, alert_receipts: e.target.checked })} /> {t.tgAlertReceipts}</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={tg.alert_audit} onChange={(e) => setTg({ ...tg, alert_audit: e.target.checked })} /> {t.tgAlertAudit}</label>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
              {t.save}
            </button>
            <button
              type="button"
              onClick={async () => {
                const res = await apiRequest<{ summary: string; sent_chats: number }>('/api/v1/telegram/daily-summary', { method: 'POST' });
                setMsg(lang === 'fa' ? `خلاصه وضعیت به ${res.sent_chats} چت ارسال شد.` : `Summary triggered to ${res.sent_chats} chat(s).`);
              }}
              className="rounded-xl border border-[var(--border-glass)] px-4 py-2"
            >
              {t.tgSendSummaryNow}
            </button>
          </div>
        </form>
      )}

      {tab === 'ssl' && (
        <div className="space-y-4">
          <form onSubmit={handleAddDomain} className="titan-glass rounded-2xl p-4 flex flex-wrap gap-2 items-center">
            <input placeholder="sub.example.com" value={domName} onChange={(e) => setDomName(e.target.value)} dir="ltr" required className="font-mono-tech flex-1 min-w-52 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <select value={domPurpose} onChange={(e) => setDomPurpose(e.target.value as typeof domPurpose)} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
              <option value="panel">{t.sslPurposePanel}</option>
              <option value="shared_sub">{t.sslPurposeSharedSub}</option>
              <option value="reseller_sub">{t.sslPurposeResellerSub}</option>
            </select>
            <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
              {t.sslAddDomainBtn}
            </button>
            <button
              type="button"
              onClick={async () => {
                const r = await apiRequest<{ renewed: number }>('/api/v1/ssl/renew-due', { method: 'POST' });
                setMsg(lang === 'fa' ? `تمدید خودکار بررسی شد (${r.renewed} مورد تمدید شد).` : `Checked auto-renewals (${r.renewed} renewed).`);
                await loadAll();
              }}
              className="rounded-xl border border-[var(--border-glass)] px-3 py-2 flex items-center gap-1"
            >
              <RefreshCw className="h-3.5 w-3.5" /> {t.sslAutoRenewCheckBtn}
            </button>
          </form>

          <div className="titan-glass overflow-x-auto rounded-2xl">
            <table className="w-full text-start">
              <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3 text-start">{t.sslColDomain}</th>
                  <th className="p-3 text-start">{t.sslColPurpose}</th>
                  <th className="p-3 text-start">{t.sslColProviderStatus}</th>
                  <th className="p-3 text-start">{t.sslColExpires}</th>
                  <th className="p-3 text-end">{t.actions}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-glass)]/40">
                {domains.length === 0 ? (
                  <tr><td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
                ) : (
                  domains.map((d) => (
                    <tr key={d.id}>
                      <td className="p-3 font-mono-tech font-medium" dir="ltr">
                        {d.domain} {d.is_default_sub && <span className="ms-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">{t.sslDefaultBadge}</span>}
                      </td>
                      <td className="p-3 font-mono-tech">{d.purpose}</td>
                      <td className="p-3 font-mono-tech">
                        {d.provider} · <span className={d.status === 'active' ? 'text-emerald-400' : d.status === 'error' ? 'text-rose-400' : 'text-amber-300'}>{d.status}</span>
                      </td>
                      <td className="p-3">{d.expires_at ? formatDateLocalized(d.expires_at, lang, false) : '—'}</td>
                      <td className="p-3 text-end">
                        <div className="flex items-center justify-end gap-2 whitespace-nowrap">
                          <button
                            onClick={async () => {
                              const res = await apiRequest<{ used_outbound_fallback: boolean }>(`/api/v1/ssl/domains/${d.id}/issue`, { method: 'POST' });
                              setMsg(
                                lang === 'fa'
                                  ? `گواهی SSL برای ${d.domain} صادر شد (fallback: ${res.used_outbound_fallback ? 'بله' : 'خیر'}).`
                                  : `SSL issued for ${d.domain} (outbound fallback: ${res.used_outbound_fallback}).`
                              );
                              await loadAll();
                            }}
                            className="text-[var(--accent-cyan)] hover:underline"
                          >
                            {t.sslIssueRenewBtn}
                          </button>
                          <button onClick={() => setPemTargetId(d.id)} className="text-amber-300 hover:underline">
                            {t.sslUploadPemBtn}
                          </button>
                          {d.purpose === 'shared_sub' && !d.is_default_sub && (
                            <button
                              onClick={async () => {
                                await apiRequest(`/api/v1/ssl/domains/${d.id}/default-sub`, { method: 'POST' });
                                await loadAll();
                              }}
                              className="text-emerald-400 hover:underline"
                            >
                              <Star className="h-3.5 w-3.5 inline me-0.5" />{t.sslSetDefaultBtn}
                            </button>
                          )}
                          <button
                            onClick={async () => {
                              await apiRequest(`/api/v1/ssl/domains/${d.id}`, { method: 'DELETE' });
                              await loadAll();
                            }}
                            className="text-rose-400"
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

          {pemTargetId && (
            <div className="titan-hex-surface rounded-2xl p-4 space-y-3">
              <div className="font-semibold">{t.sslCustomPemTitle}</div>
              <div className="grid gap-3 md:grid-cols-2">
                <textarea rows={5} placeholder="-----BEGIN CERTIFICATE-----" value={certPem} onChange={(e) => setCertPem(e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-2.5" />
                <textarea rows={5} placeholder="-----BEGIN PRIVATE KEY-----" value={keyPem} onChange={(e) => setKeyPem(e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-2.5" />
              </div>
              <div className="flex gap-2">
                <button
                  onClick={async () => {
                    await apiRequest(`/api/v1/ssl/domains/${pemTargetId}/pem`, {
                      method: 'POST',
                      body: JSON.stringify({ cert_pem: certPem, key_pem: keyPem }),
                    });
                    setPemTargetId('');
                    setCertPem('');
                    setKeyPem('');
                    setMsg(lang === 'fa' ? 'گواهی PEM با موفقیت رمزگذاری و فعال شد.' : 'Custom PEM certificate encrypted and activated.');
                    await loadAll();
                  }}
                  className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]"
                >
                  {t.sslSavePemBtn}
                </button>
                <button onClick={() => setPemTargetId('')} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'backup' && (
        <div className="grid gap-5 md:grid-cols-2">
          <div className="titan-glass rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-semibold">{t.bakTitle}</h3>
            <p className="text-[var(--text-secondary)]">{t.bakDesc}</p>
            <div className="flex gap-2">
              <input placeholder={t.bakHostHintPh} value={hostIPHint} onChange={(e) => setHostIPHint(e.target.value)} dir="ltr" className="font-mono-tech flex-1 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <button onClick={handleDownloadBackup} className="flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
                <Download className="h-4 w-4" /> {t.bakDownloadBtn}
              </button>
            </div>
            <div className="border-t border-[var(--border-glass)] pt-3 space-y-2">
              <input placeholder={t.bakRestoreIPPh} value={restoreNewIP} onChange={(e) => setRestoreNewIP(e.target.value)} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <label className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-glass)] px-4 py-2 cursor-pointer hover:border-[var(--accent-cyan)]">
                <Upload className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.bakRestoreBtn}
                <input type="file" accept=".tar.gz,.gz" className="hidden" onChange={(e) => handleRestoreBackup(e.target.files?.[0])} />
              </label>
            </div>
          </div>

          <div className="titan-glass rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-semibold">{t.setPortTitle}</h3>
            <p className="text-[var(--text-secondary)]">{t.setPortDesc}</p>
            <div className="flex gap-2">
              <button
                onClick={async () => {
                  const res = await apiRequest<Record<string, unknown>>('/api/v1/settings/export');
                  setSettingsJSONText(JSON.stringify(res, null, 2));
                }}
                className="rounded-xl border border-[var(--border-glass)] px-3.5 py-2"
              >
                {t.setExportBtn}
              </button>
              <button
                onClick={async () => {
                  const parsed = JSON.parse(settingsJSONText);
                  const res = await apiRequest<{ imported_keys: number }>('/api/v1/settings/import', {
                    method: 'POST',
                    body: JSON.stringify(parsed),
                  });
                  setMsg(lang === 'fa' ? `${res.imported_keys} بخش تنظیمات وارد شد.` : `Imported ${res.imported_keys} setting group(s).`);
                }}
                className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3.5 py-2 text-[var(--accent-cyan)]"
              >
                {t.setImportBtn}
              </button>
            </div>
            <textarea rows={7} value={settingsJSONText} onChange={(e) => setSettingsJSONText(e.target.value)} dir="ltr" placeholder='{"traffic_settings": {...}}' className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-3" />
          </div>
        </div>
      )}

      {tab === 'purge' && (
        <div className="grid gap-5 md:grid-cols-2">
          <div className="titan-glass rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-semibold">{t.purgeTitle}</h3>
            <p className="text-[var(--text-secondary)]">{t.purgeDesc}</p>
            <div className="grid gap-2 md:grid-cols-2">
              <input placeholder={t.purgeStartPh} value={startJalali} onChange={(e) => setStartJalali(e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <input placeholder={t.purgeEndPh} value={endJalali} onChange={(e) => setEndJalali(e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            </div>
            <div className="flex gap-2">
              <button
                onClick={async () => {
                  const res = await apiRequest<PurgePreviewResponse>('/api/v1/maintenance/purge/preview', {
                    method: 'POST',
                    body: JSON.stringify({ start_jalali: startJalali, end_jalali: endJalali }),
                  });
                  setPurgePreview(res);
                }}
                className="rounded-xl border border-[var(--border-glass)] px-4 py-2"
              >
                {t.purgePreviewBtn}
              </button>
              <button
                onClick={async () => {
                  const res = await apiRequest<{ total_affected_records: number }>('/api/v1/maintenance/purge', {
                    method: 'POST',
                    body: JSON.stringify({ start_jalali: startJalali, end_jalali: endJalali }),
                  });
                  setMsg(lang === 'fa' ? `${res.total_affected_records} رکورد تاریخی پاک‌سازی شد.` : `Purged ${res.total_affected_records} historical row(s).`);
                  setPurgePreview(null);
                }}
                className="rounded-xl bg-rose-500/80 px-4 py-2 font-semibold text-white"
              >
                {t.purgeExecBtn}
              </button>
            </div>
            {purgePreview && (
              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 font-mono-tech text-[11px]" dir="ltr">
                UTC Window: {purgePreview.start_utc} → {purgePreview.end_utc}
                <div>
                  Audit={purgePreview.preview.audit_logs_count} · Connections={purgePreview.preview.connection_logs_count} · UsageSamples={purgePreview.preview.usage_samples_count} (Total={purgePreview.preview.total_affected_records})
                </div>
              </div>
            )}
          </div>

          <div className="titan-glass rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-semibold">{t.pruneTitle}</h3>
            <div className="grid gap-2 md:grid-cols-2">
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">{t.pruneMaxAudit}</span>
                <input type="number" value={maxAuditRows} onChange={(e) => setMaxAuditRows(+e.target.value)} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">{t.pruneMaxConn}</span>
                <input type="number" value={maxConnRows} onChange={(e) => setMaxConnRows(+e.target.value)} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              </label>
            </div>
            <button
              onClick={async () => {
                const r = await apiRequest<{ pruned_rows: number }>('/api/v1/maintenance/prune-logs', {
                  method: 'POST',
                  body: JSON.stringify({ max_audit_rows: maxAuditRows, max_conn_rows: maxConnRows }),
                });
                setMsg(lang === 'fa' ? `${r.pruned_rows} ردیف مازاد حذف شد.` : `Pruned ${r.pruned_rows} excess log rows.`);
              }}
              className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-[var(--accent-cyan)]"
            >
              {t.pruneBtn}
            </button>
          </div>
        </div>
      )}

      {tab === 'updater' && (
        <div className="titan-glass rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold">{t.upTitle}</h3>
              <p className="text-[var(--text-secondary)]">{t.upDesc}</p>
            </div>
            <div className="flex gap-2">
              <select value={channel} onChange={(e) => setChannel(e.target.value as 'stable' | 'beta')} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                <option value="stable">{t.upStable}</option>
                <option value="beta">{t.upBeta}</option>
              </select>
              <button
                onClick={async () => {
                  const run = await apiRequest<UpdaterRunRecord>('/api/v1/updater/run', {
                    method: 'POST',
                    body: JSON.stringify({ channel }),
                  });
                  setMsg(`Update ${run.status}: ${run.from_version} → ${run.to_version}`);
                  await loadAll();
                }}
                className="flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]"
              >
                <Rocket className="h-4 w-4" /> {t.upRunBtn}
              </button>
            </div>
          </div>
          <div className="space-y-2">
            {updaterHistory.length === 0 ? (
              <div className="py-4 text-center text-[var(--text-secondary)]">{t.noData}</div>
            ) : (
              updaterHistory.map((run) => (
                <div key={run.id} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-3 space-y-1">
                  <div className="flex items-center justify-between font-mono-tech">
                    <span className="flex items-center gap-1.5 text-[var(--accent-cyan)]" dir="ltr">
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      [{run.channel}] {run.from_version} → {run.to_version} ({run.status})
                    </span>
                    <span className="text-[var(--text-secondary)]">{formatDateLocalized(run.created_at, lang)}</span>
                  </div>
                  <pre className="font-mono-tech text-[11px] text-[var(--text-secondary)] whitespace-pre-wrap" dir="ltr">{run.output}</pre>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
