import { useEffect, useState } from 'react';
import { Check, Coins, Megaphone, Plus, Send, Trash2, X } from 'lucide-react';
import {
  AdminRecord,
  AnnouncementRecord,
  apiRequest,
  WalletSettings,
  WalletSummary,
  WalletTransaction,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

export function WalletPage({ lang, isSuper }: { lang: Lang; isSuper: boolean }) {
  const t = translations[lang];
  const [summary, setSummary] = useState<WalletSummary | null>(null);
  const [settings, setSettings] = useState<WalletSettings>({ default_price_per_gb: 1, currency_code: 'USD', min_topup_amount: 1 });
  const [ledger, setLedger] = useState<WalletTransaction[]>([]);
  const [admins, setAdmins] = useState<AdminRecord[]>([]);
  const [announcements, setAnnouncements] = useState<AnnouncementRecord[]>([]);
  const [acctFilter, setAcctFilter] = useState<'' | 'money' | 'quota'>('');

  const [buyGB, setBuyGB] = useState(5);
  const [topAmount, setTopAmount] = useState(25);
  const [topRef, setTopRef] = useState('');
  const [topNote, setTopNote] = useState('');

  const [adjAdminId, setAdjAdminId] = useState('');
  const [adjAmount, setAdjAmount] = useState(0);
  const [adjQuotaGB, setAdjQuotaGB] = useState(0);
  const [adjNote, setAdjNote] = useState('');
  const [annTitle, setAnnTitle] = useState('');
  const [annBody, setAnnBody] = useState('');
  const [annSeverity, setAnnSeverity] = useState<'info' | 'warning' | 'critical'>('info');
  const [annPinned, setAnnPinned] = useState(true);

  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  async function loadAll() {
    try {
      const qs = acctFilter ? `?account_type=${acctFilter}` : '';
      const [sum, set, led, ann] = await Promise.all([
        apiRequest<WalletSummary>('/api/v1/wallet/summary'),
        apiRequest<WalletSettings>('/api/v1/wallet/settings'),
        apiRequest<{ items: WalletTransaction[] }>(`/api/v1/wallet/ledger${qs}`),
        apiRequest<{ items: AnnouncementRecord[] }>('/api/v1/announcements'),
      ]);
      setSummary(sum);
      setSettings(set);
      setLedger(led.items || []);
      setAnnouncements(ann.items || []);
      if (isSuper) {
        const ad = await apiRequest<{ items: AdminRecord[] }>('/api/v1/admins');
        setAdmins(ad.items || []);
        if (!adjAdminId && ad.items?.length) setAdjAdminId(ad.items[0].id);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load wallet');
    }
  }

  useEffect(() => {
    loadAll();
  }, [acctFilter]);

  async function handleBuyQuota(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/wallet/purchase-quota', {
        method: 'POST',
        body: JSON.stringify({ quota_gb: Number(buyGB), note: `Purchased ${buyGB} GiB` }),
      });
      setMsg(lang === 'fa' ? `حجم ${buyGB} GiB خریداری شد.` : `Purchased ${buyGB} GiB quota.`);
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Quota purchase failed');
    }
  }

  async function handleTopUpRequest(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/wallet/topup-requests', {
        method: 'POST',
        body: JSON.stringify({ amount: Number(topAmount), tx_ref: topRef, note: topNote }),
      });
      setTopRef('');
      setTopNote('');
      setMsg(lang === 'fa' ? 'درخواست شارژ برای بررسی سوپر ادمین ثبت شد.' : 'Top-up request submitted for Super Admin review.');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Top-up request failed');
    }
  }

  async function handleReview(id: string, approve: boolean) {
    setErr('');
    try {
      await apiRequest(`/api/v1/wallet/topup-requests/${id}/${approve ? 'approve' : 'reject'}`, {
        method: 'POST',
        body: JSON.stringify({ admin_note: approve ? 'Approved in panel' : 'Rejected in panel' }),
      });
      setMsg(lang === 'fa' ? (approve ? 'درخواست شارژ تایید شد.' : 'درخواست شارژ رد شد.') : `Top-up request ${approve ? 'approved' : 'rejected'}.`);
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Review failed');
    }
  }

  async function handleAdjustDirect(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/wallet/adjust', {
        method: 'POST',
        body: JSON.stringify({ admin_id: adjAdminId, amount: Number(adjAmount), quota_gb: Number(adjQuotaGB), note: adjNote }),
      });
      setAdjAmount(0);
      setAdjQuotaGB(0);
      setAdjNote('');
      setMsg(lang === 'fa' ? 'کیف پول ریسلر بروزرسانی شد.' : 'Reseller wallet adjusted.');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Adjust failed');
    }
  }

  async function handleCreateAnnouncement(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/announcements', {
        method: 'POST',
        body: JSON.stringify({ title: annTitle, body: annBody, severity: annSeverity, is_pinned: annPinned }),
      });
      setAnnTitle('');
      setAnnBody('');
      setMsg(lang === 'fa' ? 'اطلاعیه منتشر شد.' : 'Announcement published.');
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Announcement failed');
    }
  }

  const fmtGB = (b: number) => (b / (1024 ** 3)).toFixed(2);

  return (
    <div className="space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <Coins className="h-5 w-5 text-[var(--accent-cyan)]" /> {t.navWallet}
        </h2>
        {isSuper && (
          <div className="flex items-center gap-2">
            <span className="text-[var(--text-secondary)]">{t.walletGlobalPrice}:</span>
            <input
              type="number"
              step="0.1"
              value={settings.default_price_per_gb}
              onChange={(e) => setSettings({ ...settings, default_price_per_gb: +e.target.value })}
              dir="ltr"
              className="font-mono-tech w-20 rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1"
            />
            <button
              onClick={async () => {
                await apiRequest('/api/v1/wallet/settings', { method: 'PUT', body: JSON.stringify(settings) });
                setMsg(lang === 'fa' ? 'تنظیمات قیمت پایه ذخیره شد.' : 'Global wallet settings saved.');
              }}
              className="rounded-lg bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3 py-1 text-[var(--accent-cyan)]"
            >
              {t.save}
            </button>
          </div>
        )}
      </div>

      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-emerald-300">{msg}</div>}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-rose-300">{err}</div>}

      {summary && (
        <div className="grid gap-4 md:grid-cols-3">
          <div className="titan-hex-surface rounded-2xl p-5 neon-glow">
            <div className="text-[var(--text-secondary)]">{t.walletCurrencyBalance} ({summary.currency_code})</div>
            <div className="mt-2 font-mono-tech text-2xl font-bold text-[var(--accent-cyan)]" dir="ltr">
              {summary.balance_amount.toFixed(2)} {summary.currency_code}
            </div>
            <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
              {t.walletPricePerGiB}: {summary.effective_price_per_gb} · {t.walletDebtCeiling}:{' '}
              {summary.allow_negative_balance ? (summary.debt_limit > 0 ? `-${summary.debt_limit}` : t.unlimited) : t.walletDebtOff}
            </div>
          </div>

          <div className="titan-hex-surface rounded-2xl p-5">
            <div className="text-[var(--text-secondary)]">{t.walletDataQuotaAcct}</div>
            <div className="mt-2 font-mono-tech text-2xl font-bold text-emerald-400" dir="ltr">
              {summary.quota_bytes === 0 ? t.unlimited : `${fmtGB(summary.remaining_quota_bytes)} / ${fmtGB(summary.quota_bytes)} GiB`}
            </div>
            <div className="mt-1 text-[11px] text-[var(--text-secondary)]">{t.walletUsedLabel}: <span dir="ltr">{fmtGB(summary.used_bytes)} GiB</span></div>
          </div>

          <form onSubmit={handleBuyQuota} className="titan-hex-surface rounded-2xl p-5 space-y-2">
            <div className="font-semibold">{t.walletBuyTitle}</div>
            <div className="flex gap-2">
              <input
                type="number"
                min="1"
                step="0.5"
                value={buyGB}
                onChange={(e) => setBuyGB(+e.target.value)}
                dir="ltr"
                className="font-mono-tech flex-1 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5"
              />
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-1.5 font-semibold text-[#040812]">
                {t.walletBuyBtn}
              </button>
            </div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              {t.walletEstCost}: <span dir="ltr">{(buyGB * summary.effective_price_per_gb).toFixed(2)} {summary.currency_code}</span>
            </div>
          </form>
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-2">
        <form onSubmit={handleTopUpRequest} className="titan-glass rounded-2xl p-5 space-y-3">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <Send className="h-4 w-4 text-[var(--accent-cyan)]" /> {t.walletReqTopUpTitle}
          </h3>
          <div className="grid gap-2 md:grid-cols-2">
            <input type="number" step="0.5" placeholder={t.walletAmountPlaceholder} value={topAmount} onChange={(e) => setTopAmount(+e.target.value)} dir="ltr" required className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <input placeholder={t.walletTXRefPlaceholder} value={topRef} onChange={(e) => setTopRef(e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          </div>
          <input placeholder={t.walletNotePlaceholder} value={topNote} onChange={(e) => setTopNote(e.target.value)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
          <button type="submit" className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-[var(--accent-cyan)]">
            {t.walletSubmitTopUp}
          </button>
        </form>

        {isSuper && (
          <form onSubmit={handleAdjustDirect} className="titan-glass rounded-2xl p-5 space-y-3">
            <h3 className="text-sm font-semibold">{t.walletDirectAdjustTitle}</h3>
            <select value={adjAdminId} onChange={(e) => setAdjAdminId(e.target.value)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
              {admins.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.username} ({a.balance_amount.toFixed(2)})
                </option>
              ))}
            </select>
            <div className="grid gap-2 md:grid-cols-2">
              <input type="number" step="0.5" placeholder={t.walletCurrencyDeltaPlaceholder} value={adjAmount || ''} onChange={(e) => setAdjAmount(+e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <input type="number" step="1" placeholder={t.walletQuotaDeltaPlaceholder} value={adjQuotaGB || ''} onChange={(e) => setAdjQuotaGB(+e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            </div>
            <input placeholder={t.walletAuditReasonPlaceholder} value={adjNote} onChange={(e) => setAdjNote(e.target.value)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
              {t.walletExecLedgerBtn}
            </button>
          </form>
        )}
      </div>

      <div className="titan-glass rounded-2xl p-5 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Megaphone className="h-4 w-4 text-amber-400" /> {t.walletAnnouncementsTitle}
        </h3>
        {isSuper && (
          <form onSubmit={handleCreateAnnouncement} className="grid gap-2 md:grid-cols-4">
            <input placeholder={t.walletAnnTitlePlaceholder} value={annTitle} onChange={(e) => setAnnTitle(e.target.value)} required className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <input placeholder={t.walletAnnBodyPlaceholder} value={annBody} onChange={(e) => setAnnBody(e.target.value)} required className="md:col-span-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <div className="flex gap-2">
              <select value={annSeverity} onChange={(e) => setAnnSeverity(e.target.value as 'info' | 'warning' | 'critical')} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2 py-2">
                <option value="info">{t.walletSevInfo}</option>
                <option value="warning">{t.walletSevWarn}</option>
                <option value="critical">{t.walletSevCrit}</option>
              </select>
              <label className="flex items-center gap-1 cursor-pointer">
                <input type="checkbox" checked={annPinned} onChange={(e) => setAnnPinned(e.target.checked)} /> {t.walletPinLabel}
              </label>
              <button type="submit" className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3 py-2 text-[var(--accent-cyan)]">
                <Plus className="h-4 w-4" />
              </button>
            </div>
          </form>
        )}
        <div className="space-y-2">
          {announcements.length === 0 ? (
            <div className="text-center py-3 text-[var(--text-secondary)]">{t.noData}</div>
          ) : (
            announcements.map((a) => (
              <div key={a.id} className="flex items-start justify-between rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/40 p-3">
                <div>
                  <div className="font-semibold flex items-center gap-2">
                    <span className={a.severity === 'critical' ? 'text-rose-400' : a.severity === 'warning' ? 'text-amber-300' : 'text-[var(--accent-cyan)]'}>
                      [{a.severity.toUpperCase()}]
                    </span>
                    {a.title}
                  </div>
                  <div className="text-[var(--text-secondary)] mt-0.5">{a.body}</div>
                </div>
                {isSuper && (
                  <button
                    onClick={async () => {
                      await apiRequest(`/api/v1/announcements/${a.id}`, { method: 'DELETE' });
                      await loadAll();
                    }}
                    className="text-rose-400"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      <div className="titan-glass rounded-2xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">{t.walletLedgerTitle}</h3>
          <div className="flex gap-2">
            {([
              { id: '', label: t.walletFilterAll },
              { id: 'money', label: t.walletFilterMoney },
              { id: 'quota', label: t.walletFilterQuota },
            ] as const).map((f) => (
              <button
                key={f.id || 'all'}
                onClick={() => setAcctFilter(f.id)}
                className={`rounded-lg px-2.5 py-1 border ${acctFilter === f.id ? 'border-[var(--accent-cyan)] text-[var(--accent-cyan)]' : 'border-[var(--border-glass)]'}`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-start">
            <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
              <tr>
                <th className="p-2.5 text-start">{t.walletColKindStatus}</th>
                <th className="p-2.5 text-start">{t.walletColAmount}</th>
                <th className="p-2.5 text-start">{t.walletColQuota}</th>
                <th className="p-2.5 text-start">{t.walletColAfter}</th>
                <th className="p-2.5 text-start">{t.walletColRefNote}</th>
                <th className="p-2.5 text-start">{t.walletColDate}</th>
                {isSuper && <th className="p-2.5 text-end">{t.walletColReview}</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-glass)]/40">
              {ledger.length === 0 ? (
                <tr><td colSpan={isSuper ? 7 : 6} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
              ) : (
                ledger.map((tx) => (
                  <tr key={tx.id}>
                    <td className="p-2.5 font-mono-tech">
                      <span className="text-[var(--accent-cyan)]">{tx.kind}</span> ·{' '}
                      <span className={tx.status === 'pending' ? 'text-amber-300' : tx.status === 'rejected' ? 'text-rose-400' : 'text-emerald-400'}>
                        {tx.status}
                      </span>
                    </td>
                    <td className="p-2.5 font-mono-tech" dir="ltr">{tx.amount !== 0 ? tx.amount.toFixed(2) : '—'}</td>
                    <td className="p-2.5 font-mono-tech" dir="ltr">{tx.quota_bytes !== 0 ? `${fmtGB(tx.quota_bytes)} GiB` : '—'}</td>
                    <td className="p-2.5 font-mono-tech" dir="ltr">{tx.balance_after.toFixed(2)} / {fmtGB(tx.quota_after)} GiB</td>
                    <td className="p-2.5">{tx.tx_ref ? `[${tx.tx_ref}] ` : ''}{tx.note || tx.admin_note}</td>
                    <td className="p-2.5 text-[var(--text-secondary)]">{formatDateLocalized(tx.created_at, lang)}</td>
                    {isSuper && (
                      <td className="p-2.5 text-end">
                        <div className="flex items-center justify-end gap-2">
                          {tx.kind === 'topup_request' && tx.status === 'pending' && (
                            <>
                              <button onClick={() => handleReview(tx.id, true)} className="text-emerald-400 hover:underline"><Check className="h-4 w-4 inline" /></button>
                              <button onClick={() => handleReview(tx.id, false)} className="text-rose-400 hover:underline"><X className="h-4 w-4 inline" /></button>
                            </>
                          )}
                        </div>
                      </td>
                    )}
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
