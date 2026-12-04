import { useEffect, useState } from 'react';
import { Flame, Square, X } from 'lucide-react';
import { buildWebSocketURL, NodeRecord, TorchSnapshot } from '../lib/api';
import { Lang, translations } from '../i18n/translations';

interface LiveTorchDrawerProps {
  open: boolean;
  onClose: () => void;
  nodes: NodeRecord[];
  initialNodeId?: string;
  lang: Lang;
}

export function LiveTorchDrawer({ open, onClose, nodes, initialNodeId, lang }: LiveTorchDrawerProps) {
  const t = translations[lang];
  const [nodeId, setNodeId] = useState(initialNodeId || '');
  const [filterIP, setFilterIP] = useState('');
  const [streaming, setStreaming] = useState(true);
  const [snap, setSnap] = useState<TorchSnapshot | null>(null);
  const [statusKey, setStatusKey] = useState<'torchIdle' | 'torchStreaming' | 'torchWSError' | 'torchClosed'>('torchIdle');

  useEffect(() => {
    if (initialNodeId) setNodeId(initialNodeId);
    else if (!nodeId && nodes.length > 0) setNodeId(nodes[0].id);
  }, [initialNodeId, nodes]);

  useEffect(() => {
    if (!open || !nodeId || !streaming) return;
    setStatusKey('torchStreaming');
    const q = new URLSearchParams({ node_id: nodeId });
    if (filterIP.trim()) q.set('filter_ip', filterIP.trim());
    const ws = new WebSocket(buildWebSocketURL(`/api/v1/ws/torch?${q.toString()}`));
    ws.onmessage = (ev) => {
      try {
        setSnap(JSON.parse(ev.data) as TorchSnapshot);
      } catch {
        // ignore malformed frame
      }
    };
    ws.onerror = () => setStatusKey('torchWSError');
    ws.onclose = () => setStatusKey('torchClosed');
    return () => ws.close();
  }, [open, nodeId, filterIP, streaming]);

  if (!open) return null;

  const fmtBps = (bps: number) =>
    bps >= 1_000_000 ? `${(bps / 1_000_000).toFixed(2)} Mbps` : `${(bps / 1000).toFixed(1)} Kbps`;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm" onClick={onClose}>
      <div
        className="h-full w-full max-w-3xl titan-hex-surface border-s border-[var(--border-glass)] p-5 overflow-y-auto space-y-4 text-xs"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[var(--border-glass)] pb-3">
          <div className="flex items-center gap-2">
            <Flame className="h-5 w-5 text-amber-400" />
            <div>
              <h3 className="text-sm font-semibold">{t.torchTitle}</h3>
              <div className="text-[11px] text-[var(--text-secondary)]">{t[statusKey]}</div>
            </div>
          </div>
          <button onClick={onClose} className="rounded-lg border border-[var(--border-glass)] p-1.5">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-wrap gap-2 items-center">
          <select
            value={nodeId}
            onChange={(e) => setNodeId(e.target.value)}
            className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-1.5"
          >
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.host})
              </option>
            ))}
          </select>
          <input
            placeholder={t.torchFilterPlaceholder}
            value={filterIP}
            onChange={(e) => setFilterIP(e.target.value)}
            dir="ltr"
            className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-1.5"
          />
          <button
            onClick={() => setStreaming((s) => !s)}
            className={`flex items-center gap-1.5 rounded-xl px-3 py-1.5 font-semibold ${
              streaming ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40' : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
            }`}
          >
            <Square className="h-3 w-3" />
            {streaming ? t.torchPause : t.torchResume}
          </button>
        </div>

        {snap && (
          <>
            <div className="grid gap-3 md:grid-cols-2">
              <div className="titan-glass rounded-xl p-3 space-y-1.5">
                <div className="font-semibold text-[var(--accent-cyan)]">{t.torchTopPorts}</div>
                {(snap.top_ports || []).map((p, idx) => (
                  <div key={idx} className="flex justify-between font-mono-tech text-[11px]" dir="ltr">
                    <span>
                      {p.protocol}:{p.port} ({p.flows} {t.torchFlowsUnit})
                    </span>
                    <span className="text-amber-300">{fmtBps(p.total_bps)}</span>
                  </div>
                ))}
              </div>
              <div className="titan-glass rounded-xl p-3 space-y-1.5">
                <div className="font-semibold text-[var(--accent-cyan)]">{t.torchProtocolMix}</div>
                {Object.entries(snap.by_protocol || {}).map(([proto, bps]) => (
                  <div key={proto} className="flex justify-between font-mono-tech text-[11px]" dir="ltr">
                    <span>{proto}</span>
                    <span className="text-emerald-300">{fmtBps(bps)}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="titan-glass overflow-x-auto rounded-xl">
              <table className="w-full text-start text-[11px]">
                <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
                  <tr>
                    <th className="p-2.5 text-start">{t.torchColProto}</th>
                    <th className="p-2.5 text-start">{t.torchColUser}</th>
                    <th className="p-2.5 text-start">{t.torchColSrcIP}</th>
                    <th className="p-2.5 text-start">{t.torchColDstPort}</th>
                    <th className="p-2.5 text-end">{t.torchColRate}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-glass)]/40 font-mono-tech" dir="ltr">
                  {(snap.flows || []).map((f, i) => (
                    <tr key={i}>
                      <td className="p-2.5 text-[var(--accent-cyan)]">{f.protocol}</td>
                      <td className="p-2.5">{f.username || '—'}</td>
                      <td className="p-2.5">{f.src_ip}</td>
                      <td className="p-2.5">
                        {f.dst_ip}:{f.dst_port}
                      </td>
                      <td className="p-2.5 text-end text-emerald-300">
                        ↓{fmtBps(f.rx_bps)} · ↑{fmtBps(f.tx_bps)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
