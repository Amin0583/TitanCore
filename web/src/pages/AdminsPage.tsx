import { useEffect, useState } from 'react';
import { CheckSquare, Layers, Plus, Square, Trash2 } from 'lucide-react';
import { AdminRecord, apiRequest, BulkAdminDiff, RoleRecord } from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

export function AdminsPage({ lang, isSuper }: { lang: Lang; isSuper: boolean }) {
  const t = translations[lang];
  const [admins, setAdmins] = useState<AdminRecord[]>([]);
  const [roles, setRoles] = useState<RoleRecord[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [showCreate, setShowCreate] = useState(false);
  const [showBulk, setShowBulk] = useState(false);
  const [diffs, setDiffs] = useState<BulkAdminDiff[] | null>(null);
  const [error, setError] = useState('');

  const [form, setForm] = useState({
    username: '',
    password: '',
    role_id: '',
    quota_gb: 100,
    max_users: 50,
    username_prefix: '',
    brand_name: '',
    support_text: '',
    support_url: '',
    custom_sub_domain: '',
    price_per_gb: 0,
    min_quota_gb: 1,
    max_quota_gb: 500,
    min_duration_days: 1,
    max_duration_days: 365,
    min_speed_mbps: 1,
    max_speed_mbps: 100,
    min_devices: 1,
    max_devices: 5,
  });

  const [bulkForm, setBulkForm] = useState({
    quota_op: 'add',
    quota_gb: 20,
    price_per_gb: '',
    is_active: 'unchanged',
  });

  async function loadData() {
    try {
      const a = await apiRequest<{ items: AdminRecord[] }>('/api/v1/admins');
      setAdmins(a.items || []);
      if (isSuper) {
        const r = await apiRequest<{ items: RoleRecord[] }>('/api/v1/roles');
        setRoles(r.items || []);
        if (!form.role_id && r.items?.length) {
          const reseller = r.items.find((x) => x.name === 'Reseller') || r.items[0];
          setForm((prev) => ({ ...prev, role_id: reseller.id }));
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load admins');
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  function toggleSelect(id: string) {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/v1/admins', {
        method: 'POST',
        body: JSON.stringify({
          username: form.username,
          password: form.password,
          role_id: form.role_id,
          quota_gb: Number(form.quota_gb),
          max_users: Number(form.max_users),
          username_prefix: form.username_prefix,
          brand_name: form.brand_name,
          support_text: form.support_text,
          support_url: form.support_url,
          custom_sub_domain: form.custom_sub_domain,
          price_per_gb: Number(form.price_per_gb),
          guardrails: {
            min_quota_gb: Number(form.min_quota_gb),
            max_quota_gb: Number(form.max_quota_gb),
            min_duration_days: Number(form.min_duration_days),
            max_duration_days: Number(form.max_duration_days),
            min_speed_mbps: Number(form.min_speed_mbps),
            max_speed_mbps: Number(form.max_speed_mbps),
            min_devices: Number(form.min_devices),
            max_devices: Number(form.max_devices),
          },
        }),
      });
      setShowCreate(false);
      setForm((p) => ({ ...p, username: '', password: '' }));
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Create failed');
    }
  }

  async function handleDelete(id: string) {
    try {
      await apiRequest(`/api/v1/admins/${id}`, { method: 'DELETE' });
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Delete failed');
    }
  }

  function buildBulkPayload() {
    const payload: Record<string, unknown> = {
      admin_ids: selected,
      quota_op: bulkForm.quota_op,
      quota_gb: Number(bulkForm.quota_gb),
    };
    if (bulkForm.price_per_gb !== '') payload.price_per_gb = Number(bulkForm.price_per_gb);
    if (bulkForm.is_active === 'true') payload.is_active = true;
    if (bulkForm.is_active === 'false') payload.is_active = false;
    return payload;
  }

  async function handlePreviewBulk() {
    setError('');
    try {
      const res = await apiRequest<{ diffs: BulkAdminDiff[] }>('/api/v1/admins/bulk/preview', {
        method: 'POST',
        body: JSON.stringify(buildBulkPayload()),
      });
      setDiffs(res.diffs || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Preview failed');
    }
  }

  async function handleApplyBulk() {
    setError('');
    try {
      await apiRequest('/api/v1/admins/bulk/apply', {
        method: 'POST',
        body: JSON.stringify(buildBulkPayload()),
      });
      setShowBulk(false);
      setDiffs(null);
      setSelected([]);
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Apply failed');
    }
  }

  const fmtGB = (b: number) => (b === 0 ? '∞' : `${(b / (1024 ** 3)).toFixed(1)} GiB`);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">{t.navAdmins}</h2>
        {isSuper && (
          <div className="flex gap-2">
            {selected.length > 0 && (
              <button
                onClick={() => {
                  setDiffs(null);
                  setShowBulk(true);
                }}
                className="flex items-center gap-2 rounded-xl border border-[var(--accent-cyan)]/50 bg-[#00A3FF]/15 px-3.5 py-2 text-xs font-medium text-[var(--accent-cyan)]"
              >
                <Layers className="h-4 w-4" />
                {t.bulkEdit} ({selected.length})
              </button>
            )}
            <button
              onClick={() => setShowCreate(true)}
              className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]"
            >
              <Plus className="h-4 w-4" />
              {t.createAdmin}
            </button>
          </div>
        )}
      </div>

      {error && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="titan-glass overflow-x-auto rounded-2xl">
        <table className="w-full text-start text-sm">
          <thead className="border-b border-[var(--border-glass)] text-xs text-[var(--text-secondary)]">
            <tr>
              {isSuper && <th className="p-3 w-10"></th>}
              <th className="p-3 text-start">{t.username}</th>
              <th className="p-3 text-start">{t.adminsColRole}</th>
              <th className="p-3 text-start">{t.adminsColPrefixBrand}</th>
              <th className="p-3 text-start">{t.adminsColQuota}</th>
              <th className="p-3 text-start">{t.adminsCol2FA}</th>
              <th className="p-3 text-start">{t.adminsColCreated}</th>
              {isSuper && <th className="p-3 text-end">{t.actions}</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-glass)]/50">
            {admins.map((a) => (
              <tr key={a.id} className="hover:bg-[#00A3FF]/5">
                {isSuper && (
                  <td className="p-3">
                    <button onClick={() => toggleSelect(a.id)}>
                      {selected.includes(a.id) ? (
                        <CheckSquare className="h-4 w-4 text-[var(--accent-cyan)]" />
                      ) : (
                        <Square className="h-4 w-4 text-[var(--text-secondary)]" />
                      )}
                    </button>
                  </td>
                )}
                <td className="p-3 font-mono-tech font-medium">
                  {a.username}
                  {a.is_super && (
                    <span className="ms-2 rounded bg-[#00E5FF]/20 px-1.5 py-0.5 text-[10px] text-[var(--accent-cyan)]">
                      SUPER
                    </span>
                  )}
                </td>
                <td className="p-3 text-xs">{a.role_name}</td>
                <td className="p-3 text-xs">
                  <span className="font-mono-tech text-[var(--text-secondary)]">{a.username_prefix || '—'}</span>
                  {a.brand_name ? ` · ${a.brand_name}` : ''}
                </td>
                <td className="p-3 font-mono-tech text-xs">{fmtGB(a.quota_bytes)}</td>
                <td className="p-3 text-xs">{a.totp_enabled ? 'TOTP ON' : '—'}</td>
                <td className="p-3 text-xs text-[var(--text-secondary)]">{formatDateLocalized(a.created_at, lang)}</td>
                {isSuper && (
                  <td className="p-3 text-end">
                    {!a.is_super && (
                      <button
                        onClick={() => handleDelete(a.id)}
                        className="rounded-lg p-1.5 text-rose-400 hover:bg-rose-500/10"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleCreate} className="w-full max-w-2xl max-h-[90vh] overflow-y-auto titan-hex-surface rounded-2xl p-6 space-y-4">
            <h3 className="text-base font-semibold">{t.createAdmin}</h3>
            <div className="grid gap-3 md:grid-cols-3">
              <input
                placeholder={t.username}
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                dir="ltr"
                required
                className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
              />
              <input
                type="password"
                placeholder={t.password}
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                dir="ltr"
                required
                className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
              />
              <select
                value={form.role_id}
                onChange={(e) => setForm({ ...form, role_id: e.target.value })}
                className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2 text-xs"
              >
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="text-xs font-semibold text-[var(--accent-cyan)]">{t.whitelabelTitle}</div>
            <div className="grid gap-3 md:grid-cols-3">
              <input
                placeholder={t.adminsPrefixPh}
                value={form.username_prefix}
                onChange={(e) => setForm({ ...form, username_prefix: e.target.value })}
                dir="ltr"
                className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
              />
              <input
                placeholder={t.adminsBrandPh}
                value={form.brand_name}
                onChange={(e) => setForm({ ...form, brand_name: e.target.value })}
                className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
              />
              <input
                placeholder={t.adminsCustomSubPh}
                value={form.custom_sub_domain}
                onChange={(e) => setForm({ ...form, custom_sub_domain: e.target.value })}
                dir="ltr"
                className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
              />
            </div>

            <div className="text-xs font-semibold text-[var(--accent-cyan)]">{t.guardrailsTitle}</div>
            <div className="grid gap-2 grid-cols-2 md:grid-cols-4 text-xs">
              <label>
                Min GB
                <input type="number" value={form.min_quota_gb} onChange={(e) => setForm({ ...form, min_quota_gb: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Max GB
                <input type="number" value={form.max_quota_gb} onChange={(e) => setForm({ ...form, max_quota_gb: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Min Days
                <input type="number" value={form.min_duration_days} onChange={(e) => setForm({ ...form, min_duration_days: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Max Days
                <input type="number" value={form.max_duration_days} onChange={(e) => setForm({ ...form, max_duration_days: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Min Mbps
                <input type="number" value={form.min_speed_mbps} onChange={(e) => setForm({ ...form, min_speed_mbps: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Max Mbps
                <input type="number" value={form.max_speed_mbps} onChange={(e) => setForm({ ...form, max_speed_mbps: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Min Devices
                <input type="number" value={form.min_devices} onChange={(e) => setForm({ ...form, min_devices: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
              <label>
                Max Devices
                <input type="number" value={form.max_devices} onChange={(e) => setForm({ ...form, max_devices: +e.target.value })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1.5 font-mono-tech" />
              </label>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowCreate(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2 text-xs">
                {t.cancel}
              </button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
                {t.save}
              </button>
            </div>
          </form>
        </div>
      )}

      {showBulk && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-xl titan-hex-surface rounded-2xl p-6 space-y-4">
            <h3 className="text-base font-semibold">{t.bulkEdit}</h3>
            <div className="grid gap-3 md:grid-cols-3 text-xs">
              <select
                value={bulkForm.quota_op}
                onChange={(e) => setBulkForm({ ...bulkForm, quota_op: e.target.value })}
                className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2"
              >
                <option value="none">{t.adminsQuotaNoChange}</option>
                <option value="add">{t.adminsQuotaAdd}</option>
                <option value="sub">{t.adminsQuotaSub}</option>
                <option value="set">{t.adminsQuotaSet}</option>
                <option value="unlimited">{t.adminsQuotaUnlim}</option>
              </select>
              <input
                type="number"
                value={bulkForm.quota_gb}
                onChange={(e) => setBulkForm({ ...bulkForm, quota_gb: +e.target.value })}
                dir="ltr"
                className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
              />
              <select
                value={bulkForm.is_active}
                onChange={(e) => setBulkForm({ ...bulkForm, is_active: e.target.value })}
                className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2"
              >
                <option value="unchanged">{t.adminsStatusUnchanged}</option>
                <option value="true">{t.adminsStatusActive}</option>
                <option value="false">{t.adminsStatusDisabled}</option>
              </select>
            </div>

            {diffs && (
              <div className="max-h-48 overflow-y-auto rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/50 p-3 space-y-2 text-xs">
                {diffs.map((d) => (
                  <div key={d.admin_id} className="flex justify-between font-mono-tech">
                    <span>{d.username}</span>
                    <span>
                      {fmtGB(d.before.quota_bytes)} → <strong className="text-[var(--accent-cyan)]">{fmtGB(d.after.quota_bytes)}</strong>
                    </span>
                  </div>
                ))}
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button onClick={() => setShowBulk(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2 text-xs">
                {t.cancel}
              </button>
              <button onClick={handlePreviewBulk} className="rounded-xl border border-[var(--accent-blue)] px-4 py-2 text-xs text-[var(--accent-cyan)]">
                {t.previewDiff}
              </button>
              {diffs && (
                <button onClick={handleApplyBulk} className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
                  {t.applyChanges}
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
