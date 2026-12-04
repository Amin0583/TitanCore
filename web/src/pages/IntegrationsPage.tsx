import { useEffect, useState } from 'react';
import { BookOpen, ExternalLink, Key, Plus, Send, Trash2, Webhook } from 'lucide-react';
import { APIKeyRecord, apiRequest, getPanelBasePath, WebhookRecord } from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

export function IntegrationsPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [keys, setKeys] = useState<APIKeyRecord[]>([]);
  const [keyName, setKeyName] = useState('');
  const [expireDays, setExpireDays] = useState(90);
  const [oneTimeSecret, setOneTimeSecret] = useState('');

  const [webhooks, setWebhooks] = useState<WebhookRecord[]>([]);
  const [eventsList, setEventsList] = useState<string[]>([
    'user.created',
    'user.expired',
    'user.quota_80',
    'user.quota_100',
    'node.down',
    'netwatch.trigger',
    'wallet.topup',
  ]);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>(['user.created', 'user.expired']);

  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  async function loadAll() {
    try {
      const [kRes, wRes] = await Promise.all([
        apiRequest<{ items: APIKeyRecord[] }>('/api/v1/api-keys'),
        apiRequest<{ items: WebhookRecord[]; supported_events?: string[] }>('/api/v1/webhooks'),
      ]);
      setKeys(kRes.items || []);
      setWebhooks(wRes.items || []);
      if (wRes.supported_events?.length) setEventsList(wRes.supported_events);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load integrations');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function handleCreateKey(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      const res = await apiRequest<{ api_key: APIKeyRecord; secret: string }>('/api/v1/api-keys', {
        method: 'POST',
        body: JSON.stringify({ name: keyName, expire_days: Number(expireDays) }),
      });
      setOneTimeSecret(res.secret);
      setKeyName('');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create API key failed');
    }
  }

  async function handleCreateWebhook(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/webhooks', {
        method: 'POST',
        body: JSON.stringify({ name: whName, url: whUrl, secret: whSecret, events: whEvents }),
      });
      setWhName('');
      setWhUrl('');
      setWhSecret('');
      setMsg(lang === 'fa' ? 'وب‌هوک خروجی ثبت شد.' : 'Outgoing webhook created.');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create webhook failed');
    }
  }

  const base = getPanelBasePath();

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <Key className="h-5 w-5 text-[var(--accent-cyan)]" /> {t.navIntegrations}
        </h2>
        <div className="flex gap-2">
          <a href={`${base}/api-docs`} target="_blank" rel="noreferrer" className="flex items-center gap-1.5 rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3.5 py-2 text-[var(--accent-cyan)]">
            <BookOpen className="h-3.5 w-3.5" /> {t.intOpenDocs} <ExternalLink className="h-3 w-3" />
          </a>
          <a href={`${base}/api/openapi.json`} target="_blank" rel="noreferrer" className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3.5 py-2">
            {t.intOpenAPIJson} <ExternalLink className="h-3 w-3" />
          </a>
        </div>
      </div>

      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-emerald-300">{msg}</div>}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-rose-300">{err}</div>}
      {oneTimeSecret && (
        <div className="rounded-xl border border-amber-500/50 bg-amber-500/10 p-3 space-y-1">
          <div className="font-semibold text-amber-300">{t.intCopyKeyOnce}</div>
          <code className="block font-mono-tech text-[var(--accent-cyan)] break-all" dir="ltr">{oneTimeSecret}</code>
        </div>
      )}

      <div className="titan-glass rounded-2xl p-5 space-y-3">
        <h3 className="text-sm font-semibold">{t.intScopedKeysTitle}</h3>
        <form onSubmit={handleCreateKey} className="flex flex-wrap gap-2">
          <input placeholder={t.intKeyNamePh} value={keyName} onChange={(e) => setKeyName(e.target.value)} required className="flex-1 min-w-48 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          <input type="number" placeholder={t.intExpireDaysPh} value={expireDays} onChange={(e) => setExpireDays(+e.target.value)} dir="ltr" className="font-mono-tech w-32 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          <button type="submit" className="flex items-center gap-1 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
            <Plus className="h-3.5 w-3.5" /> {t.createApiKey}
          </button>
        </form>
        <div className="overflow-x-auto">
          <table className="w-full text-start">
            <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
              <tr>
                <th className="p-2.5 text-start">{t.name}</th>
                <th className="p-2.5 text-start">{t.intColPrefix}</th>
                <th className="p-2.5 text-start">{t.status}</th>
                <th className="p-2.5 text-start">{t.created}</th>
                <th className="p-2.5 text-end">{t.intColRevoke}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-glass)]/40">
              {keys.length === 0 ? (
                <tr><td colSpan={5} className="p-4 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
              ) : (
                keys.map((k) => (
                  <tr key={k.id}>
                    <td className="p-2.5 font-medium">{k.name}</td>
                    <td className="p-2.5 font-mono-tech text-[var(--accent-cyan)]" dir="ltr">{k.key_prefix}...</td>
                    <td className="p-2.5">{k.revoked_at ? <span className="text-rose-400">{t.intRevoked}</span> : <span className="text-emerald-400">{t.active}</span>}</td>
                    <td className="p-2.5">{formatDateLocalized(k.created_at, lang)}</td>
                    <td className="p-2.5 text-end">
                      {!k.revoked_at && (
                        <button onClick={async () => { await apiRequest(`/api/v1/api-keys/${k.id}`, { method: 'DELETE' }); await loadAll(); }} className="text-rose-400">
                          <Trash2 className="h-4 w-4 inline" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="titan-glass rounded-2xl p-5 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Webhook className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.intWebhooksTitle}
        </h3>
        <form onSubmit={handleCreateWebhook} className="space-y-3">
          <div className="grid gap-2 md:grid-cols-3">
            <input placeholder={t.intWhNamePh} value={whName} onChange={(e) => setWhName(e.target.value)} required className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <input placeholder="https://bot.example.com/webhook" value={whUrl} onChange={(e) => setWhUrl(e.target.value)} dir="ltr" required className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <input type="password" placeholder={t.intWhSecretPh} value={whSecret} onChange={(e) => setWhSecret(e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-3">
              {eventsList.map((ev) => (
                <label key={ev} className="flex items-center gap-1.5 cursor-pointer font-mono-tech text-[11px]">
                  <input
                    type="checkbox"
                    checked={whEvents.includes(ev)}
                    onChange={(e) => setWhEvents((prev) => (e.target.checked ? [...prev, ev] : prev.filter((x) => x !== ev)))}
                  />
                  {ev}
                </label>
              ))}
            </div>
            <button type="submit" className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-[var(--accent-cyan)]">
              {t.intAddWebhookBtn}
            </button>
          </div>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-start">
            <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
              <tr>
                <th className="p-2.5 text-start">{t.name}</th>
                <th className="p-2.5 text-start">{t.intColTargetURL}</th>
                <th className="p-2.5 text-start">{t.intColEvents}</th>
                <th className="p-2.5 text-start">{t.intColLastDelivery}</th>
                <th className="p-2.5 text-end">{t.actions}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-glass)]/40">
              {webhooks.length === 0 ? (
                <tr><td colSpan={5} className="p-4 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
              ) : (
                webhooks.map((w) => (
                  <tr key={w.id}>
                    <td className="p-2.5 font-medium">{w.name}</td>
                    <td className="p-2.5 font-mono-tech" dir="ltr">{w.url}</td>
                    <td className="p-2.5 font-mono-tech text-[11px]">{(w.events || []).join(', ')}</td>
                    <td className="p-2.5 font-mono-tech" dir="ltr">
                      {w.last_status_code ? `HTTP ${w.last_status_code}` : w.last_error || t.intNever}
                    </td>
                    <td className="p-2.5 text-end">
                      <div className="flex items-center justify-end gap-2 whitespace-nowrap">
                        <button
                          onClick={async () => {
                            await apiRequest(`/api/v1/webhooks/${w.id}/test`, { method: 'POST' });
                            setMsg(lang === 'fa' ? 'تست وب‌هوک با موفقیت ارسال شد.' : 'Webhook test event delivered.');
                            await loadAll();
                          }}
                          className="text-[var(--accent-cyan)] hover:underline"
                        >
                          <Send className="h-3.5 w-3.5 inline me-0.5" />{t.intTestBtn}
                        </button>
                        <button
                          onClick={async () => {
                            await apiRequest(`/api/v1/webhooks/${w.id}`, { method: 'DELETE' });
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
      </div>
    </div>
  );
}
