import { useEffect, useState } from 'react';
import { Plus, Shield, Trash2 } from 'lucide-react';
import { apiRequest, RoleRecord } from '../lib/api';
import { Lang, translations } from '../i18n/translations';

export function RolesPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [roles, setRoles] = useState<RoleRecord[]>([]);
  const [catalog, setCatalog] = useState<string[]>([]);
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [selectedPerms, setSelectedPerms] = useState<string[]>(['menu.dashboard', 'menu.users']);
  const [error, setError] = useState('');

  async function load() {
    try {
      const [r, c] = await Promise.all([
        apiRequest<{ items: RoleRecord[] }>('/api/v1/roles'),
        apiRequest<{ permissions: string[] }>('/api/v1/permissions'),
      ]);
      setRoles(r.items || []);
      setCatalog(c.permissions || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load roles');
    }
  }

  useEffect(() => {
    load();
  }, []);

  function togglePerm(p: string) {
    setSelectedPerms((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]));
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/v1/roles', {
        method: 'POST',
        body: JSON.stringify({ name, description: desc, permissions: selectedPerms }),
      });
      setName('');
      setDesc('');
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Create role failed');
    }
  }

  async function handleDelete(id: string) {
    setError('');
    try {
      await apiRequest(`/api/v1/roles/${id}`, { method: 'DELETE' });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Delete failed');
    }
  }

  return (
    <div className="space-y-6">
      <h2 className="text-lg font-semibold">{t.navRoles}</h2>
      {error && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <form onSubmit={handleCreate} className="titan-hex-surface rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Plus className="h-4 w-4 text-[var(--accent-cyan)]" />
          {t.createRole}
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          <input
            placeholder={t.rolesNamePh}
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
          />
          <input
            placeholder={t.rolesDescPh}
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
            className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
          />
        </div>
        <div className="flex flex-wrap gap-2">
          {catalog.map((p) => {
            const active = selectedPerms.includes(p);
            return (
              <button
                key={p}
                type="button"
                onClick={() => togglePerm(p)}
                className={`font-mono-tech rounded-lg border px-2.5 py-1 text-[11px] transition ${
                  active
                    ? 'border-[var(--accent-cyan)] bg-[#00A3FF]/20 text-[var(--accent-cyan)]'
                    : 'border-[var(--border-glass)] text-[var(--text-secondary)]'
                }`}
              >
                {p}
              </button>
            );
          })}
        </div>
        <button className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
          {t.save}
        </button>
      </form>

      <div className="grid gap-4 md:grid-cols-2">
        {roles.map((r) => (
          <div key={r.id} className="titan-glass rounded-2xl p-4 space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-[var(--accent-blue)]" />
                <span className="font-semibold text-sm">{r.name}</span>
                {r.is_system && (
                  <span className="rounded bg-[#00A3FF]/15 px-2 py-0.5 text-[10px] text-[var(--accent-cyan)]">{t.rolesSystemBadge}</span>
                )}
              </div>
              {!r.is_system && (
                <button onClick={() => handleDelete(r.id)} className="text-rose-400 hover:text-rose-300">
                  <Trash2 className="h-4 w-4" />
                </button>
              )}
            </div>
            <p className="text-xs text-[var(--text-secondary)]">{r.description}</p>
            <div className="flex flex-wrap gap-1 pt-1">
              {(r.permissions || []).map((p) => (
                <span key={p} className="font-mono-tech rounded bg-[var(--bg-obsidian)]/60 px-2 py-0.5 text-[10px] text-[var(--text-secondary)]">
                  {p}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
