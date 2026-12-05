import { useState } from 'react';
import { Background, Controls, Edge, MiniMap, Node, ReactFlow } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { VisualRoutingMapData } from '../lib/api';
import { Lang, translations } from '../i18n/translations';

interface VisualRoutingMapProps {
  data: VisualRoutingMapData | null;
  lang?: Lang;
  onQuickAddRule?: (targetType: 'outbound' | 'pool' | 'direct' | 'block', targetId?: string) => void;
}

const categoryColors: Record<string, string> = {
  inbound: '#00A3FF',
  rule: '#A855F7',
  pool: '#F59E0B',
  outbound: '#00E5FF',
  exit: '#10B981',
};

export function VisualRoutingMap({ data, lang = 'fa', onQuickAddRule }: VisualRoutingMapProps) {
  const t = translations[lang];
  const [selected, setSelected] = useState<Node | null>(null);

  if (!data) {
    return <div className="titan-glass rounded-2xl p-8 text-center text-xs text-[var(--text-secondary)]">{t.vrmLoading}</div>;
  }

  const rfNodes: Node[] = data.nodes.map((n) => {
    const borderColor = categoryColors[n.category] || '#00A3FF';
    const label = String(n.data.label || n.id);
    const lat = typeof n.data.latency_ms === 'number' && n.data.latency_ms > 0 ? ` (${n.data.latency_ms}ms)` : '';
    return {
      id: n.id,
      type: n.type === 'output' ? 'output' : 'default',
      position: n.position,
      data: { ...n.data, label: `${label}${lat}` },
      style: {
        background: '#0A1326',
        color: '#E2E8F0',
        border: `1px solid ${borderColor}`,
        borderRadius: '12px',
        fontSize: '11px',
        fontFamily: '"Vazirmatn", "Inter", system-ui, sans-serif',
        padding: '8px 12px',
        boxShadow: `0 0 14px ${borderColor}25`,
      },
    };
  });

  const rfEdges: Edge[] = data.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label,
    animated: e.animated,
    style: { stroke: '#00A3FF', strokeWidth: 1.5 },
    labelStyle: { fill: '#94A3B8', fontSize: 10, fontFamily: '"Vazirmatn", "Inter", sans-serif' },
  }));

  const selKind = selected?.data?.kind as string | undefined;

  return (
    <div className="space-y-3">
      <div dir="ltr" className="h-[440px] w-full rounded-2xl border border-[var(--border-glass)] bg-[#040812] overflow-hidden">
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          fitView
          onNodeClick={(_, node) => setSelected(node)}
        >
          <Background color="#00A3FF" gap={24} size={1} />
          <Controls />
          <MiniMap nodeColor="#00A3FF" maskColor="rgba(4,8,18,0.75)" />
        </ReactFlow>
      </div>

      {selected && (
        <div className="titan-hex-surface rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="space-y-1">
            <div className="font-semibold text-[var(--accent-cyan)]">{String(selected.data.label)}</div>
            <div className="font-mono-tech text-[11px] text-[var(--text-secondary)]">
              {JSON.stringify(selected.data)}
            </div>
          </div>
          {onQuickAddRule && (selKind === 'outbound' || selKind === 'pool' || selKind === 'direct' || selKind === 'block') && (
            <button
              onClick={() => {
                const targetId =
                  selKind === 'outbound'
                    ? (selected.data.outbound_id as string)
                    : selKind === 'pool'
                    ? (selected.data.pool_id as string)
                    : undefined;
                onQuickAddRule(selKind, targetId);
              }}
              className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-3.5 py-2 text-xs font-semibold text-[#040812]"
            >
              {t.vrmQuickAddRule}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
