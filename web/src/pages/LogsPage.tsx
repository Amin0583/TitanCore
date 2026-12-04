import { useEffect, useRef, useState } from 'react';
import { Download, RefreshCw, ScrollText } from 'lucide-react';
import {
  apiRequest,
  AuditLogRecord,
  ConnectionLogRecord,
  NodeRecord,
  RemoteNodeLogRecord,
  SystemLogRecord,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { formatDateLocalized } from '../i18n/jalali';

type LogTab = 'audit' | 'connections' | 'system' | 'node';

export function LogsPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [tab, setTab] = useState<LogTab>('audit');
  const [level, setLevel] = useState<'ALL' | 'INFO' | 'WARN' | 'ERROR'>('ALL');
  const [autoScroll, setAutoScroll] = useState(true);

  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [connLogs, setConnLogs] = useState<ConnectionLogRecord[]>([]);
  const [sysLogs, setSysLogs] = useState<SystemLogRecord[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [nodeId, setNodeId] = useState('');
  const [service, setService] = useState('titancore-agent');
  const [nodeLogs, setNodeLogs] = useState<RemoteNodeLogRecord[]>([]);
  const [err, setErr] = useState('');
  const boxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    apiRequest<{ items: NodeRecord[] }>('/api/v1/nodes')
      .then((res) => {
        const list = res.items || [];
        setNodes(list);
        if (list.length > 0) setNodeId(list[0].id);
      })
      .catch(() => {});
  }, []);

  async function loadCurrentTab() {
    setErr('');
    try {
      if (tab === 'audit') {
        const res = await apiRequest<{ items: AuditLogRecord[] }>('/api/v1/audit-logs?limit=150');
        setAuditLogs(res.items || []);
      } else if (tab === 'connections') {
        const res = await apiRequest<{ items: ConnectionLogRecord[] }>('/api/v1/logs/connections?limit=150');
        setConnLogs(res.items || []);
      } else if (tab === 'system') {
        const res = await apiRequest<{ items: SystemLogRecord[] }>(`/api/v1/logs/system?level=${level}&limit=200`);
        setSysLogs(res.items || []);
      } else if (tab === 'node' && nodeId) {
        const res = await apiRequest<{ items: RemoteNodeLogRecord[] }>(
          `/api/v1/logs/nodes/${nodeId}?service=${encodeURIComponent(service)}&level=${level}&limit=150`
        );
        setNodeLogs(res.items || []);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load logs');
    }
  }

  useEffect(() => {
    loadCurrentTab();
  }, [tab, level, nodeId, service]);

  useEffect(() => {
    if (autoScroll && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [auditLogs, connLogs, sysLogs, nodeLogs, autoScroll]);

  function downloadCurrentLog() {
    let lines: string[] = [];
    if (tab === 'audit') {
      lines = auditLogs.map((l) => `${l.created_at} [${l.actor_username}] ${l.action} ${l.target_type}:${l.target_id} ip=${l.ip_address}`);
    } else if (tab === 'connections') {
      lines = connLogs.map((l) => `${l.created_at} [${l.event}] user=${l.username} proto=${l.protocol} ip=${l.public_ip} isp=${l.isp}`);
    } else if (tab === 'system') {
      lines = sysLogs.map((l) => `${l.timestamp} [${l.level}] ${l.message}`);
    } else {
      lines = nodeLogs.map((l) => `${l.timestamp} [${l.level}] (${l.service}) ${l.message}`);
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `titancore-${tab}.log`;
    a.click();
  }

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <ScrollText className="h-5 w-5 text-[var(--accent-cyan)]" /> {t.navAudit}
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          <select value={level} onChange={(e) => setLevel(e.target.value as typeof level)} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2.5 py-1.5">
            <option value="ALL">{t.logsLevelAll}</option>
            <option value="INFO">INFO</option>
            <option value="WARN">WARN</option>
            <option value="ERROR">ERROR</option>
          </select>
          <label className="flex items-center gap-1.5 cursor-pointer px-2">
            <input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} />
            {t.logsAutoScroll}
          </label>
          <button onClick={loadCurrentTab} className="rounded-xl border border-[var(--border-glass)] px-3 py-1.5 flex items-center gap-1">
            <RefreshCw className="h-3.5 w-3.5" /> {t.refresh}
          </button>
          <button onClick={downloadCurrentLog} className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3 py-1.5 text-[var(--accent-cyan)] flex items-center gap-1">
            <Download className="h-3.5 w-3.5" /> .log
          </button>
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        {(
          [
            { id: 'audit', label: t.logsTabAudit },
            { id: 'connections', label: t.logsTabConnections },
            { id: 'system', label: t.logsTabSystem },
            { id: 'node', label: t.logsTabRemoteNode },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            onClick={() => setTab(item.id)}
            className={`rounded-xl px-3.5 py-2 border transition ${
              tab === item.id ? 'border-[var(--accent-cyan)] bg-[#00A3FF]/20 text-[var(--accent-cyan)]' : 'border-[var(--border-glass)] text-[var(--text-secondary)]'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab === 'node' && (
        <div className="flex flex-wrap gap-2">
          <select value={nodeId} onChange={(e) => setNodeId(e.target.value)} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-1.5">
            {nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.host})</option>)}
          </select>
          <select value={service} onChange={(e) => setService(e.target.value)} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-1.5">
            <option value="titancore-agent">titancore-agent</option>
            <option value="wg">WireGuard (wg0)</option>
            <option value="awg">AmneziaWG (awg0)</option>
            <option value="openvpn">OpenVPN</option>
            <option value="sing-box">sing-box</option>
          </select>
        </div>
      )}

      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-rose-300">{err}</div>}

      <div ref={boxRef} className="titan-glass max-h-[540px] overflow-auto rounded-2xl">
        {tab === 'audit' && (
          <table className="w-full text-start">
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
              {auditLogs.length === 0 ? (
                <tr><td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
              ) : (
                auditLogs.map((l) => (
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
        )}

        {tab === 'connections' && (
          <table className="w-full text-start">
            <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
              <tr>
                <th className="p-3 text-start">{t.logsColUser}</th>
                <th className="p-3 text-start">{t.logsColProtoEvent}</th>
                <th className="p-3 text-start">{t.logsColPublicISP}</th>
                <th className="p-3 text-start">{t.logsColProvince}</th>
                <th className="p-3 text-start">{t.logsColTime}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-glass)]/40">
              {connLogs.length === 0 ? (
                <tr><td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
              ) : (
                connLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="p-3 font-mono-tech">{l.username}</td>
                    <td className="p-3 font-mono-tech text-[var(--accent-cyan)]">{l.protocol} · {l.event}</td>
                    <td className="p-3 font-mono-tech" dir="ltr">{l.public_ip} ({l.isp || '—'})</td>
                    <td className="p-3">{l.province || '—'}</td>
                    <td className="p-3 text-[var(--text-secondary)]">{formatDateLocalized(l.created_at, lang)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}

        {(tab === 'system' || tab === 'node') && (
          <div className="p-4 space-y-1 font-mono-tech text-[11px]" dir="ltr">
            {(tab === 'system' ? sysLogs : nodeLogs).length === 0 ? (
              <div className="py-6 text-center text-[var(--text-secondary)]">{t.noData}</div>
            ) : (
              (tab === 'system' ? sysLogs : nodeLogs).map((line, i) => (
                <div key={i} className="flex gap-2 border-b border-[var(--border-glass)]/20 py-1">
                  <span className="text-[var(--text-secondary)] shrink-0">{line.timestamp}</span>
                  <span className={`shrink-0 ${line.level === 'ERROR' ? 'text-rose-400' : line.level === 'WARN' ? 'text-amber-300' : 'text-[var(--accent-cyan)]'}`}>
                    [{line.level}]
                  </span>
                  <span className="break-all">{line.message}</span>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
}
