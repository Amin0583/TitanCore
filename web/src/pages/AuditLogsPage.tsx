import { useEffect, useState } from 'react';
import { apiRequest, AuditLogRecord } from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

export function AuditLogsPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [err, setErr] = useState('');

  useEffect(() => {
    apiRequest<{ items: AuditLogRecord[] }>('/api/v1/audit-logs?limit=100')
      .then((res) => setLogs(res.items || []))
      .catch((e) => setErr(e.message));
  }, []);

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold">{t.navAudit}</h2>
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{err}</div>}
      <div className="titan-glass overflow-x-auto rounded-2xl">
        <table className="w-full text-start text-xs">
          <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
            <tr>
              <th className="p-3 text-start">{t.logsColActor}</th>
              <th className="p-3 text-start">{t.logsColAction}</th>
              <th className="p-3 text-start">{t.logsColTarget}</th>
              <th className="p-3 text-start">{t.logsColIP}</th>
              <th className="p-3 text-start">{t.logsColTime}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-glass)]/40">
            {logs.length === 0 ? (
              <tr>
                <td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">
                  {t.noData}
                </td>
              </tr>
            ) : (
              logs.map((l) => (
                <tr key={l.id}>
                  <td className="p-3 font-mono-tech">{l.actor_username}</td>
                  <td className="p-3 font-mono-tech text-[var(--accent-cyan)]">{l.action}</td>
                  <td className="p-3 font-mono-tech" dir="ltr">{`${l.target_type}:${l.target_id}`}</td>
                  <td className="p-3 font-mono-tech" dir="ltr">{l.ip_address}</td>
                  <td className="p-3 text-[var(--text-secondary)]">{formatDateLocalized(l.created_at, lang)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
