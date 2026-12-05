import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeftRight,
  CheckCircle2,
  Code2,
  GitBranch,
  Globe,
  Layers,
  ListFilter,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react';
import {
  AddressListRecord,
  ApiError,
  apiRequest,
  getPanelBasePath,
  NodeRecord,
  NodeRouteRecord,
  OutboundPoolRecord,
  OutboundRecord,
  ProgressStep,
  RoutingRuleRecord,
  TunnelRecord,
  VisualRoutingMapData,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';
import { VisualRoutingMap } from '../components/VisualRoutingMap';

type RoutingTab = 'outbounds' | 'tunnels' | 'pools' | 'rules' | 'map' | 'json';

const TUNNEL_METHODS = [
  { value: 'amneziawg', label: 'AmneziaWG (Anti-DPI)', group: 'Anti-DPI' },
  { value: 'awg_wss', label: 'AmneziaWG + WSS (Cloudflare CDN)', group: 'Anti-DPI' },
  { value: 'spoof', label: 'Spoof Tunnel (Packet Header Masking)', group: 'Anti-DPI' },
  { value: 'icmp', label: 'ICMP Tunnel (DNS/TCP over Ping)', group: 'Anti-DPI' },
  { value: 'gost', label: 'GOST (Relay + Multiplexing)', group: 'Anti-DPI' },
  { value: 'waterwall', label: 'WaterWall (Multi-Hop Anti-DPI)', group: 'Anti-DPI' },
  { value: 'gre', label: 'GRE (Low-Latency Gaming)', group: 'Gaming' },
  { value: 'ip6gre', label: 'IP6GRE (IPv6 Low-Latency Gaming)', group: 'Gaming' },
  { value: 'ipip', label: 'IPIP (Minimal Overhead Gaming)', group: 'Gaming' },
] as const;

export function RoutingPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [tab, setTab] = useState<RoutingTab>('outbounds');

  const [outbounds, setOutbounds] = useState<OutboundRecord[]>([]);
  const [pools, setPools] = useState<OutboundPoolRecord[]>([]);
  const [tunnels, setTunnels] = useState<TunnelRecord[]>([]);
  const [route, setRoute] = useState<NodeRouteRecord | null>(null);
  const [lists, setLists] = useState<AddressListRecord[]>([]);
  const [rules, setRules] = useState<RoutingRuleRecord[]>([]);
  const [vmap, setVmap] = useState<VisualRoutingMapData | null>(null);
  const [sbJSON, setSbJSON] = useState('');
  const [customPatchText, setCustomPatchText] = useState('{}');

  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  // Inter-Node Tunnel Setup Modal (Step-by-Step)
  const [showTunnelModal, setShowTunnelModal] = useState(false);
  const [tunnelStep, setTunnelStep] = useState<1 | 2 | 3>(1);
  const [tunnelBusy, setTunnelBusy] = useState(false);
  const [tunnelStepsLog, setTunnelStepsLog] = useState<ProgressStep[]>([]);
  const [tunnelForm, setTunnelForm] = useState({
    name: '',
    method: 'amneziawg',
    entry_node_id: '',
    exit_node_id: '',
    mode: 'normal' as 'normal' | 'reverse',
    use_ipv6: false,
    port: 0,
    connect_host: '',
    mtu: 0,
    iran_direct: true,
    rotate_interval: 'none',
    backup_tunnel_id: '',
  });
  const [orphanConfirm, setOrphanConfirm] = useState<{
    tunnelId: string;
    action: 'deactivate' | 'delete';
    nodes: string[];
  } | null>(null);

  // Add Outbound Modal
  const [showAddOb, setShowAddOb] = useState(false);
  const [obForm, setObForm] = useState({
    kind: 'ovpn',
    name: '',
    raw_config: '',
    username: '',
    password: '',
    kill_switch: true,
    chain_outbound_id: '',
  });

  // Bulk Sub Modal
  const [showSub, setShowSub] = useState(false);
  const [subUrl, setSubUrl] = useState('');
  const [subRaw, setSubRaw] = useState('');

  // Pool Modal
  const [showPool, setShowPool] = useState(false);
  const [poolName, setPoolName] = useState('');
  const [poolStrategy, setPoolStrategy] = useState<'lowest_ping' | 'least_load' | 'sticky' | 'random' | 'round_robin'>('lowest_ping');
  const [poolMembers, setPoolMembers] = useState<string[]>([]);
  const [poolKillSwitch, setPoolKillSwitch] = useState(false);

  // Rule & Address List state
  const [ruleName, setRuleName] = useState('');
  const [rulePriority, setRulePriority] = useState(50);
  const [ruleDomains, setRuleDomains] = useState('');
  const [ruleListId, setRuleListId] = useState('');
  const [ruleTargetType, setRuleTargetType] = useState<'outbound' | 'pool' | 'direct' | 'block'>('outbound');
  const [ruleTargetId, setRuleTargetId] = useState('');
  const [newListName, setNewListName] = useState('');
  const [newListEntries, setNewListEntries] = useState('');

  useEffect(() => {
    apiRequest<{ items: NodeRecord[] }>('/api/v1/nodes')
      .then((res) => {
        const list = res.items || [];
        setNodes(list);
        if (list.length > 0 && !selectedNodeId) {
          setSelectedNodeId(list[0].id);
        }
      })
      .catch((e) => setErr(e.message));
  }, []);

  async function loadNodeRouting(nodeId: string) {
    if (!nodeId) return;
    try {
      const [obs, pls, tuns, rt, al, rl, vm, js] = await Promise.all([
        apiRequest<{ items: OutboundRecord[] }>(`/api/v1/nodes/${nodeId}/outbounds`),
        apiRequest<{ items: OutboundPoolRecord[] }>(`/api/v1/nodes/${nodeId}/pools`),
        apiRequest<{ items: TunnelRecord[] }>('/api/v1/tunnels'),
        apiRequest<NodeRouteRecord>(`/api/v1/nodes/${nodeId}/route`),
        apiRequest<{ items: AddressListRecord[] }>('/api/v1/address-lists'),
        apiRequest<{ items: RoutingRuleRecord[] }>(`/api/v1/routing-rules?node_id=${encodeURIComponent(nodeId)}`),
        apiRequest<VisualRoutingMapData>(`/api/v1/nodes/${nodeId}/route/map`),
        apiRequest<{ sing_box_json: unknown }>(`/api/v1/nodes/${nodeId}/route/json`),
      ]);
      setOutbounds(obs.items || []);
      setPools(pls.items || []);
      setTunnels(tuns.items || []);
      setRoute(rt);
      setCustomPatchText(JSON.stringify(rt.custom_json_override || {}, null, 2));
      setLists(al.items || []);
      setRules(rl.items || []);
      setVmap(vm);
      setSbJSON(JSON.stringify(js.sing_box_json, null, 2));
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load routing state');
    }
  }

  useEffect(() => {
    if (selectedNodeId) {
      loadNodeRouting(selectedNodeId);
    }
  }, [selectedNodeId]);

  async function saveNodeRoute(updated: NodeRouteRecord) {
    setErr('');
    try {
      await apiRequest(`/api/v1/nodes/${selectedNodeId}/route`, {
        method: 'PUT',
        body: JSON.stringify(updated),
      });
      setMsg('Route settings saved.');
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Save route failed');
    }
  }

  async function applyRoutingToAgent() {
    setErr('');
    try {
      const res = await apiRequest<{ message: string }>(`/api/v1/nodes/${selectedNodeId}/route/apply`, { method: 'POST' });
      setMsg(res.message || 'Applied sing-box & PBR config to node agent.');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Apply routing failed');
    }
  }

  async function handleCreateOutbound(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest(`/api/v1/nodes/${selectedNodeId}/outbounds`, {
        method: 'POST',
        body: JSON.stringify({
          kind: obForm.kind,
          name: obForm.name,
          raw_config: obForm.raw_config,
          username: obForm.username,
          password: obForm.password,
          kill_switch: obForm.kill_switch,
          chain_outbound_id: obForm.chain_outbound_id || undefined,
        }),
      });
      setShowAddOb(false);
      setObForm({ kind: 'ovpn', name: '', raw_config: '', username: '', password: '', kill_switch: true, chain_outbound_id: '' });
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create outbound failed');
    }
  }

  async function handleZipUpload(file: File | undefined) {
    if (!file || !selectedNodeId) return;
    setErr('');
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('kill_switch', 'true');
      const token = localStorage.getItem('titancore_token') || '';
      const res = await fetch(`${getPanelBasePath()}/api/v1/nodes/${selectedNodeId}/outbounds/import-zip`, {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: fd,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'ZIP import failed');
      setMsg(`Imported ${data.count} outbound(s) from ZIP.`);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'ZIP import failed');
    }
  }

  async function handleImportSub(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      const res = await apiRequest<{ added: number; skipped: number }>(`/api/v1/nodes/${selectedNodeId}/outbounds/import-sub`, {
        method: 'POST',
        body: JSON.stringify({ sub_url: subUrl, raw_payload: subRaw, run_ping: true }),
      });
      setShowSub(false);
      setSubUrl('');
      setSubRaw('');
      setMsg(`Imported ${res.added} outbounds (${res.skipped} skipped/duplicates).`);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Subscription import failed');
    }
  }

  async function handleTestAll() {
    setErr('');
    try {
      await apiRequest(`/api/v1/nodes/${selectedNodeId}/outbounds/test-all`, { method: 'POST' });
      setMsg('Parallel probe finished and sorted best-to-worst.');
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Test all failed');
    }
  }

  async function handleRemoveFailed() {
    setErr('');
    try {
      const res = await apiRequest<{ removed: number }>(`/api/v1/nodes/${selectedNodeId}/outbounds/remove-failed`, { method: 'POST' });
      setMsg(`Removed ${res.removed} failed outbound(s).`);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Remove failed error');
    }
  }

  async function handleAutoCountryPools() {
    setErr('');
    try {
      await apiRequest(`/api/v1/nodes/${selectedNodeId}/pools/auto-country`, { method: 'POST' });
      setMsg('Auto-grouped outbounds by country.');
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Auto-country failed');
    }
  }

  async function handleCreatePool(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest(`/api/v1/nodes/${selectedNodeId}/pools`, {
        method: 'POST',
        body: JSON.stringify({
          name: poolName,
          strategy: poolStrategy,
          member_ids: poolMembers,
          kill_switch: poolKillSwitch,
          is_visible_to_users: true,
        }),
      });
      setShowPool(false);
      setPoolName('');
      setPoolMembers([]);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create pool failed');
    }
  }

  async function handleCreateRule(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/routing-rules', {
        method: 'POST',
        body: JSON.stringify({
          node_id: selectedNodeId,
          name: ruleName,
          priority: Number(rulePriority),
          is_enabled: true,
          match: {
            address_list_ids: ruleListId ? [ruleListId] : [],
            domains: ruleDomains.split(',').map((s) => s.trim()).filter(Boolean),
          },
          target_type: ruleTargetType,
          target_id: ruleTargetId || undefined,
        }),
      });
      setRuleName('');
      setRuleDomains('');
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create rule failed');
    }
  }

  async function handleCreateAddressList(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/address-lists', {
        method: 'POST',
        body: JSON.stringify({
          name: newListName,
          type: 'mixed',
          entries: newListEntries.split('\n').map((s) => s.trim()).filter(Boolean),
        }),
      });
      setNewListName('');
      setNewListEntries('');
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create address list failed');
    }
  }

  async function handleSyncIranDirect() {
    setErr('');
    try {
      const res = await apiRequest<{ message: string }>('/api/v1/routing/iran-direct/sync', {
        method: 'POST',
        body: JSON.stringify({ fallback_proxy: 'http://127.0.0.1:10809' }),
      });
      setMsg(res.message);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Iran Direct sync failed');
    }
  }

  function openTunnelModal() {
    setTunnelStep(1);
    setTunnelStepsLog([]);
    setTunnelForm({
      name: '',
      method: 'amneziawg',
      entry_node_id: selectedNodeId || nodes[0]?.id || '',
      exit_node_id: nodes.find((n) => n.id !== selectedNodeId)?.id || nodes[0]?.id || '',
      mode: 'normal',
      use_ipv6: false,
      port: 0,
      connect_host: '',
      mtu: 0,
      iran_direct: true,
      rotate_interval: 'none',
      backup_tunnel_id: '',
    });
    setShowTunnelModal(true);
  }

  async function handleProvisionTunnel() {
    setErr('');
    setTunnelBusy(true);
    try {
      const res = await apiRequest<{ tunnel: TunnelRecord; steps: ProgressStep[] }>('/api/v1/tunnels', {
        method: 'POST',
        body: JSON.stringify({
          ...tunnelForm,
          port: Number(tunnelForm.port) || 0,
          mtu: Number(tunnelForm.mtu) || 0,
          backup_tunnel_id: tunnelForm.backup_tunnel_id || undefined,
        }),
      });
      setTunnelStepsLog(res.steps || []);
      setTunnelStep(3);
      setMsg(`Tunnel "${res.tunnel.name}" provisioned on both sides.`);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Tunnel provisioning failed');
    } finally {
      setTunnelBusy(false);
    }
  }

  async function handleRotateTunnel(id: string) {
    setErr('');
    try {
      const res = await apiRequest<{ tunnel: TunnelRecord }>(`/api/v1/tunnels/${id}/rotate`, { method: 'POST' });
      setMsg(`Rotated signature & port for "${res.tunnel.name}" -> :${res.tunnel.port}`);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Rotate failed');
    }
  }

  async function handleTunnelHealthCheck() {
    setErr('');
    try {
      const res = await apiRequest<{ failovers: number }>('/api/v1/tunnels/health-check', { method: 'POST' });
      setMsg(`Tunnel health check complete (${res.failovers} failover(s) triggered).`);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Health check failed');
    }
  }

  async function handleTunnelAction(id: string, action: 'deactivate' | 'delete', force = false) {
    setErr('');
    try {
      const qs = force ? '?force=true' : '';
      if (action === 'deactivate') {
        await apiRequest(`/api/v1/tunnels/${id}/deactivate${qs}`, { method: 'POST' });
        setMsg('Tunnel deactivated.');
      } else {
        await apiRequest(`/api/v1/tunnels/${id}${qs}`, { method: 'DELETE' });
        setMsg('Tunnel deleted.');
      }
      setOrphanConfirm(null);
      await loadNodeRouting(selectedNodeId);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.payload.orphan_warning) {
        const refNodes = Array.isArray(e.payload.referencing_nodes) ? (e.payload.referencing_nodes as string[]) : [];
        setOrphanConfirm({ tunnelId: id, action, nodes: refNodes });
        return;
      }
      setErr(e instanceof Error ? e.message : `Tunnel ${action} failed`);
    }
  }

  function nodeLabel(id: string) {
    const found = nodes.find((n) => n.id === id);
    return found ? `${found.name} (${found.host})` : id;
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold">{t.navRouting}</h2>
          <select
            value={selectedNodeId}
            onChange={(e) => setSelectedNodeId(e.target.value)}
            className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-1.5 text-xs"
          >
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.host})
              </option>
            ))}
          </select>
        </div>

        <button
          onClick={applyRoutingToAgent}
          disabled={!selectedNodeId}
          className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812] disabled:opacity-50"
        >
          <Zap className="h-4 w-4" />
          {t.rtApplyBtn}
        </button>
      </div>

      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">{msg}</div>}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{err}</div>}

      {/* Global Node Routing Toggles */}
      {route && (
        <div className="titan-hex-surface rounded-2xl p-4 grid gap-3 md:grid-cols-4 text-xs items-center">
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={route.iran_direct}
              onChange={(e) => saveNodeRoute({ ...route, iran_direct: e.target.checked })}
            />
            {t.rtIranDirectToggle}
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={route.udp_via_outbound}
              onChange={(e) => saveNodeRoute({ ...route, udp_via_outbound: e.target.checked })}
            />
            {t.rtUDPViaOutbound}
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={route.block_quic}
              onChange={(e) => saveNodeRoute({ ...route, block_quic: e.target.checked })}
            />
            {t.rtBlockQUIC}
          </label>
          <div className="flex gap-2">
            <input
              placeholder={t.rtHostOverridePh}
              value={route.config_host_override || ''}
              onChange={(e) => setRoute({ ...route, config_host_override: e.target.value })}
              dir="ltr"
              className="font-mono-tech flex-1 rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2.5 py-1.5"
            />
            <button
              onClick={() => saveNodeRoute(route)}
              className="rounded-lg border border-[var(--accent-blue)]/50 px-2.5 py-1.5 text-[var(--accent-cyan)]"
            >
              {t.save}
            </button>
          </div>
          <div className="md:col-span-4 flex flex-wrap items-center gap-2 border-t border-[var(--border-glass)]/50 pt-2">
            <span className="text-[var(--text-secondary)]">{t.rtDefaultTunnelLabel}</span>
            <select
              value={
                route.exit_type === 'tunnel' && route.tunnel_id
                  ? `tunnel:${route.tunnel_id}`
                  : route.exit_type === 'outbound' && route.default_target_id
                  ? `outbound:${route.default_target_id}`
                  : route.exit_type === 'pool' && route.default_target_id
                  ? `pool:${route.default_target_id}`
                  : 'direct'
              }
              onChange={(e) => {
                const v = e.target.value;
                if (v.startsWith('tunnel:')) {
                  saveNodeRoute({ ...route, exit_type: 'tunnel', tunnel_id: v.slice(7), default_target_id: undefined });
                } else if (v.startsWith('outbound:')) {
                  saveNodeRoute({ ...route, exit_type: 'outbound', default_target_id: v.slice(9), tunnel_id: '' });
                } else if (v.startsWith('pool:')) {
                  saveNodeRoute({ ...route, exit_type: 'pool', default_target_id: v.slice(5), tunnel_id: '' });
                } else {
                  saveNodeRoute({ ...route, exit_type: 'direct', default_target_id: undefined, tunnel_id: '' });
                }
              }}
              className="rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2.5 py-1"
            >
              <option value="direct">{t.rtDirectDefaultOpt}</option>
              {outbounds.map((ob) => (
                <option key={ob.id} value={`outbound:${ob.id}`}>
                  Outbound: {ob.name} ({ob.type})
                </option>
              ))}
              {pools.map((pl) => (
                <option key={pl.id} value={`pool:${pl.id}`}>
                  Pool: {pl.name} ({pl.strategy})
                </option>
              ))}
              {tunnels.map((tun) => (
                <option key={tun.id} value={`tunnel:${tun.id}`}>
                  Tunnel: {tun.name} ({tun.method})
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 text-xs">
        {(
          [
            { id: 'outbounds', label: t.rtTabOutbounds, icon: Globe },
            { id: 'tunnels', label: t.rtTabTunnels, icon: ArrowLeftRight },
            { id: 'pools', label: t.rtTabPools, icon: Layers },
            { id: 'rules', label: t.rtTabRules, icon: ListFilter },
            { id: 'map', label: t.rtTabMap, icon: GitBranch },
            { id: 'json', label: t.rtTabJSON, icon: Code2 },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`flex items-center gap-2 rounded-xl px-3.5 py-2 border transition ${
                active
                  ? 'border-[var(--accent-cyan)] bg-[#00A3FF]/20 text-[var(--accent-cyan)]'
                  : 'border-[var(--border-glass)] text-[var(--text-secondary)]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      {/* Tab: Outbounds */}
      {tab === 'outbounds' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 text-xs">
            <button onClick={() => setShowAddOb(true)} className="flex items-center gap-1.5 rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3.5 py-2 text-[var(--accent-cyan)]">
              <Plus className="h-3.5 w-3.5" /> {t.rtAddOutboundBtn}
            </button>
            <label className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3.5 py-2 cursor-pointer hover:border-[var(--accent-cyan)]">
              <Upload className="h-3.5 w-3.5 text-[var(--accent-blue)]" /> {t.rtImportZipBtn}
              <input type="file" accept=".zip" className="hidden" onChange={(e) => handleZipUpload(e.target.files?.[0])} />
            </label>
            <button onClick={() => setShowSub(true)} className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3.5 py-2">
              {t.rtBulkSubBtn}
            </button>
            <button onClick={handleTestAll} className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3.5 py-2">
              <Activity className="h-3.5 w-3.5 text-emerald-400" /> {t.rtTestAllSortBtn}
            </button>
            <button onClick={handleRemoveFailed} className="flex items-center gap-1.5 rounded-xl border border-rose-500/40 px-3.5 py-2 text-rose-300">
              {t.rtRemoveFailedBtn}
            </button>
          </div>

          <div className="titan-glass overflow-x-auto rounded-2xl">
            <table className="w-full text-start text-xs">
              <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3 text-start">{t.name}</th>
                  <th className="p-3 text-start">{t.type}</th>
                  <th className="p-3 text-start">{t.rtColPBR}</th>
                  <th className="p-3 text-start">{t.rtColHealthPing}</th>
                  <th className="p-3 text-end">{t.actions}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-glass)]/40">
                {outbounds.length === 0 ? (
                  <tr><td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
                ) : (
                  outbounds.map((ob) => (
                    <tr key={ob.id}>
                      <td className="p-3 font-medium">
                        {ob.country_code ? `[${ob.country_code}] ` : ''}{ob.name}
                      </td>
                      <td className="p-3 font-mono-tech text-[var(--accent-cyan)]">{ob.type}</td>
                      <td className="p-3 font-mono-tech text-[var(--text-secondary)]">
                        {ob.iface_name ? `${ob.iface_name} (t:${ob.table_id})` : 'sing-box'}
                      </td>
                      <td className="p-3 font-mono-tech">
                        {ob.health_status} {ob.latency_ms > 0 ? `· ${ob.latency_ms}ms` : ''}
                      </td>
                      <td className="p-3 text-end">
                        <button
                          onClick={async () => {
                            try {
                              await apiRequest(`/api/v1/outbounds/${ob.id}`, { method: 'DELETE' });
                              await loadNodeRouting(selectedNodeId);
                            } catch (e) {
                              setErr(e instanceof Error ? e.message : 'Delete blocked');
                            }
                          }}
                          className="text-rose-400 hover:text-rose-300"
                        >
                          <Trash2 className="h-4 w-4 inline" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab: Tunnels */}
      {tab === 'tunnels' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 text-xs">
            <button onClick={openTunnelModal} className="flex items-center gap-1.5 rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3.5 py-2 text-[var(--accent-cyan)]">
              <Plus className="h-3.5 w-3.5" /> {t.rtSetupTunnelBtn}
            </button>
            <button onClick={handleTunnelHealthCheck} className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3.5 py-2">
              <Activity className="h-3.5 w-3.5 text-emerald-400" /> {t.rtHealthFailoverBtn}
            </button>
          </div>

          <div className="titan-glass overflow-x-auto rounded-2xl">
            <table className="w-full text-start text-xs">
              <thead className="border-b border-[var(--border-glass)] text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3 text-start">{t.rtColTunnelMethod}</th>
                  <th className="p-3 text-start">{t.rtColRouteEntryExit}</th>
                  <th className="p-3 text-start">{t.rtColParamsIPPortMTU}</th>
                  <th className="p-3 text-start">{t.rtColHealth24h}</th>
                  <th className="p-3 text-end">{t.actions}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-glass)]/40">
                {tunnels.length === 0 ? (
                  <tr><td colSpan={5} className="p-6 text-center text-[var(--text-secondary)]">{t.noData}</td></tr>
                ) : (
                  tunnels.map((tun) => (
                    <tr key={tun.id}>
                      <td className="p-3">
                        <div className="font-semibold">{tun.name}</div>
                        <div className="mt-1 flex flex-wrap gap-1 font-mono-tech text-[10px]">
                          <span className="rounded bg-[#00A3FF]/20 px-1.5 py-0.5 text-[var(--accent-cyan)]">{tun.method}</span>
                          <span className="rounded border border-[var(--border-glass)] px-1.5 py-0.5">{tun.mode}</span>
                          <span className="rounded border border-[var(--border-glass)] px-1.5 py-0.5">{tun.use_ipv6 ? 'IPv6' : 'IPv4'}</span>
                          {tun.iran_direct && <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-emerald-300">Iran Direct</span>}
                        </div>
                      </td>
                      <td className="p-3">
                        <div>{nodeLabel(tun.entry_node_id)} → {nodeLabel(tun.exit_node_id)}</div>
                        {tun.backup_tunnel_id && (
                          <div className="text-[10px] text-[var(--text-secondary)] font-mono-tech">
                            Backup: {tunnels.find((x) => x.id === tun.backup_tunnel_id)?.name || tun.backup_tunnel_id}
                          </div>
                        )}
                      </td>
                      <td className="p-3 font-mono-tech text-[11px]" dir="ltr">
                        <div>:{tun.port} · MTU {tun.mtu} · rot:{tun.rotate_interval || 'none'}</div>
                        <div className="text-[var(--text-secondary)]">
                          {tun.connect_host ? tun.connect_host : (tun.use_ipv6 ? 'IPv6' : 'IPv4') + ' auto-plan'}
                        </div>
                      </td>
                      <td className="p-3 font-mono-tech text-[11px]" dir="ltr">
                        <span className={!tun.is_active ? 'text-slate-400' : tun.health_status === 'healthy' ? 'text-emerald-400' : tun.health_status === 'degraded' ? 'text-amber-400' : 'text-rose-400'}>
                          {tun.is_active ? tun.health_status : 'inactive'}
                        </span>
                        <div className="text-[var(--text-secondary)]">
                          {tun.latency_ms}ms · loss {tun.packet_loss.toFixed(1)}% · {tun.speed_mbps.toFixed(1)} Mbps · {tun.stability_24h.toFixed(1)}% (24h)
                        </div>
                      </td>
                      <td className="p-3 text-end">
                        <div className="flex items-center justify-end gap-2 whitespace-nowrap">
                          <button onClick={() => handleRotateTunnel(tun.id)} title={t.rtRotateBtn} className="text-[var(--accent-cyan)] hover:underline">
                            <RefreshCw className="h-3.5 w-3.5 inline me-1" />{t.rtRotateBtn}
                          </button>
                          {tun.is_active && (
                            <button onClick={() => handleTunnelAction(tun.id, 'deactivate')} className="text-amber-400 hover:underline">
                              {t.rtDeactivateBtn}
                            </button>
                          )}
                          <button onClick={() => handleTunnelAction(tun.id, 'delete')} className="text-rose-400 hover:text-rose-300">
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
      )}

      {/* Tab: Pools */}
      {tab === 'pools' && (
        <div className="space-y-4">
          <div className="flex gap-2 text-xs">
            <button onClick={() => setShowPool(true)} className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-3.5 py-2 text-[var(--accent-cyan)]">
              {t.rtCreateManualPoolBtn}
            </button>
            <button onClick={handleAutoCountryPools} className="rounded-xl border border-[var(--border-glass)] px-3.5 py-2">
              {t.rtAutoCountryPoolBtn}
            </button>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {pools.map((p) => (
              <div key={p.id} className="titan-glass rounded-2xl p-4 flex items-center justify-between text-xs">
                <div>
                  <div className="font-semibold">{p.name}</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    {p.strategy} · {p.member_ids?.length || 0} members {p.kill_switch ? '· KILL-SWITCH' : ''}
                  </div>
                </div>
                <button
                  onClick={async () => {
                    try {
                      await apiRequest(`/api/v1/pools/${p.id}`, { method: 'DELETE' });
                      await loadNodeRouting(selectedNodeId);
                    } catch (e) { setErr(e instanceof Error ? e.message : 'Delete pool failed'); }
                  }}
                  className="text-rose-400"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tab: Rules & Address Lists */}
      {tab === 'rules' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="titan-glass rounded-2xl p-5 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm">{t.rtRulesTitle}</h3>
              <button onClick={handleSyncIranDirect} className="flex items-center gap-1 rounded-lg border border-[var(--border-glass)] px-2.5 py-1">
                <RefreshCw className="h-3 w-3" /> {t.rtSyncIranGeoBtn}
              </button>
            </div>
            <form onSubmit={handleCreateRule} className="grid gap-2 md:grid-cols-2">
              <input placeholder={t.rtRuleNamePh} value={ruleName} onChange={(e) => setRuleName(e.target.value)} required className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <input type="number" placeholder={t.rtPriorityPh} value={rulePriority} onChange={(e) => setRulePriority(+e.target.value)} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <input placeholder={t.rtDomainsPh} value={ruleDomains} onChange={(e) => setRuleDomains(e.target.value)} dir="ltr" className="font-mono-tech md:col-span-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <select value={ruleListId} onChange={(e) => setRuleListId(e.target.value)} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                <option value="">{t.rtOptAddrList}</option>
                {lists.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
              </select>
              <select value={ruleTargetType} onChange={(e) => setRuleTargetType(e.target.value as 'outbound' | 'pool' | 'direct' | 'block')} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                <option value="outbound">Outbound</option>
                <option value="pool">Pool</option>
                <option value="direct">Direct</option>
                <option value="block">Block</option>
              </select>
              {(ruleTargetType === 'outbound' || ruleTargetType === 'pool') && (
                <select value={ruleTargetId} onChange={(e) => setRuleTargetId(e.target.value)} className="md:col-span-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                  <option value="">{t.rtSelectTargetOpt}</option>
                  {ruleTargetType === 'outbound'
                    ? outbounds.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)
                    : pools.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                </select>
              )}
              <button className="md:col-span-2 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] py-2 font-semibold text-[#040812]">
                {t.rtAddRuleBtn}
              </button>
            </form>
            <div className="space-y-2">
              {rules.map((r) => (
                <div key={r.id} className="flex items-center justify-between rounded-xl bg-[var(--bg-obsidian)]/50 px-3 py-2">
                  <span>#{r.priority} · {r.name} → <strong className="text-[var(--accent-cyan)]">{r.target_type}</strong></span>
                  <button onClick={async () => { try { await apiRequest(`/api/v1/routing-rules/${r.id}`, { method: 'DELETE' }); await loadNodeRouting(selectedNodeId); } catch (e) { setErr(e instanceof Error ? e.message : 'Delete rule failed'); } }} className="text-rose-400">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="titan-glass rounded-2xl p-5 space-y-4 text-xs">
            <h3 className="font-semibold text-sm">{t.rtAddrListsTitle}</h3>
            <form onSubmit={handleCreateAddressList} className="space-y-2">
              <input placeholder={t.rtListNamePh} value={newListName} onChange={(e) => setNewListName(e.target.value)} required className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <textarea placeholder={t.rtListEntriesPh} value={newListEntries} onChange={(e) => setNewListEntries(e.target.value)} rows={3} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              <button className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-[var(--accent-cyan)]">{t.rtAddListBtn}</button>
            </form>
            <div className="space-y-2">
              {lists.map((l) => (
                <div key={l.id} className="rounded-xl bg-[var(--bg-obsidian)]/50 p-3">
                  <div className="font-semibold">{l.name} ({l.entries?.length || 0})</div>
                  <div className="font-mono-tech text-[11px] text-[var(--text-secondary)] truncate">{(l.entries || []).join(', ')}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Tab: Visual Routing Map */}
      {tab === 'map' && (
        <VisualRoutingMap
          data={vmap}
          lang={lang}
          onQuickAddRule={(targetType, targetId) => {
            setRuleTargetType(targetType);
            setRuleTargetId(targetId || '');
            setTab('rules');
          }}
        />
      )}

      {/* Tab: JSON Inspector */}
      {tab === 'json' && route && (
        <div className="grid gap-4 lg:grid-cols-2 text-xs">
          <div className="titan-glass rounded-2xl p-4 space-y-2">
            <div className="font-semibold">{t.rtGenSingBoxTitle}</div>
            <pre dir="ltr" className="font-mono-tech max-h-96 overflow-auto rounded-xl bg-[#040812] p-3 text-[11px] text-[#00E5FF]">
              {sbJSON}
            </pre>
          </div>
          <div className="titan-glass rounded-2xl p-4 space-y-2">
            <div className="font-semibold">{t.rtCustomPatchTitle}</div>
            <textarea
              dir="ltr"
              rows={16}
              value={customPatchText}
              onChange={(e) => setCustomPatchText(e.target.value)}
              className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[#040812] p-3 text-[11px]"
            />
            <button
              onClick={() => {
                try {
                  const parsed = JSON.parse(customPatchText);
                  saveNodeRoute({ ...route, custom_json_override: parsed });
                } catch {
                  setErr('Invalid JSON override syntax');
                }
              }}
              className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]"
            >
              {t.rtSaveJSONBtn}
            </button>
          </div>
        </div>
      )}

      {/* Add Outbound Modal */}
      {showAddOb && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleCreateOutbound} className="w-full max-w-lg titan-hex-surface rounded-2xl p-6 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold">{t.rtAddObModalTitle}</h3>
              <label className="cursor-pointer rounded-lg border border-[var(--accent-blue)]/40 px-2.5 py-1 text-[var(--accent-cyan)] hover:bg-[#00A3FF]/10">
                <Upload className="h-3.5 w-3.5 inline me-1" />
                {t.rtUploadConfigFileBtn}
                <input
                  type="file"
                  accept=".ovpn,.conf,.txt"
                  className="hidden"
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    if (!f) return;
                    const text = await f.text();
                    const lower = f.name.toLowerCase();
                    const detectedKind = lower.endsWith('.ovpn')
                      ? 'ovpn'
                      : text.includes('Jc') || text.includes('Jmin')
                      ? 'awg'
                      : lower.endsWith('.conf')
                      ? 'wg'
                      : obForm.kind;
                    setObForm((prev) => ({
                      ...prev,
                      kind: detectedKind,
                      name: prev.name || f.name.replace(/\.(ovpn|conf|txt)$/i, ''),
                      raw_config: text,
                    }));
                  }}
                />
              </label>
            </div>
            <div className="grid gap-2 md:grid-cols-2">
              <select value={obForm.kind} onChange={(e) => setObForm({ ...obForm, kind: e.target.value })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                <option value="ovpn">OpenVPN (.ovpn + route-nopull)</option>
                <option value="wg">WireGuard (.conf / wireguard://)</option>
                <option value="awg">AmneziaWG (.conf / amneziawg://)</option>
                <option value="proxy_uri">Proxy URI (VLESS/VMess/Trojan/SS/Hy2/TUIC/SOCKS5/WARP)</option>
              </select>
              <input placeholder={t.rtObDisplayNamePh} value={obForm.name} onChange={(e) => setObForm({ ...obForm, name: e.target.value })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            </div>
            <textarea
              placeholder={t.rtObRawConfigPh}
              rows={6}
              value={obForm.raw_config}
              onChange={(e) => setObForm({ ...obForm, raw_config: e.target.value })}
              dir="ltr"
              required
              className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-3"
            />
            {obForm.kind === 'ovpn' && (
              <div className="grid gap-2 md:grid-cols-2">
                <input placeholder={t.rtObUserPh} value={obForm.username} onChange={(e) => setObForm({ ...obForm, username: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                <input type="password" placeholder={t.rtObPassPh} value={obForm.password} onChange={(e) => setObForm({ ...obForm, password: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
              </div>
            )}
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={obForm.kill_switch} onChange={(e) => setObForm({ ...obForm, kill_switch: e.target.checked })} />
                {t.rtEnableKillSwitch}
              </label>
              <select value={obForm.chain_outbound_id} onChange={(e) => setObForm({ ...obForm, chain_outbound_id: e.target.value })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2.5 py-1.5">
                <option value="">{t.rtNoChainOpt}</option>
                {outbounds.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowAddOb(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">{t.save}</button>
            </div>
          </form>
        </div>
      )}

      {/* Bulk Subscription Modal */}
      {showSub && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleImportSub} className="w-full max-w-lg titan-hex-surface rounded-2xl p-6 space-y-3 text-xs">
            <h3 className="text-base font-semibold">{t.rtBulkSubModalTitle}</h3>
            <input placeholder={t.rtSubUrlPh} value={subUrl} onChange={(e) => setSubUrl(e.target.value)} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <textarea placeholder={t.rtSubRawPh} rows={5} value={subRaw} onChange={(e) => setSubRaw(e.target.value)} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-3" />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowSub(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">{t.rtImportPingBtn}</button>
            </div>
          </form>
        </div>
      )}

      {/* Create Pool Modal */}
      {showPool && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleCreatePool} className="w-full max-w-md titan-hex-surface rounded-2xl p-6 space-y-3 text-xs">
            <h3 className="text-base font-semibold">{t.rtPoolModalTitle}</h3>
            <input placeholder={t.rtPoolNamePh} value={poolName} onChange={(e) => setPoolName(e.target.value)} required className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <select value={poolStrategy} onChange={(e) => setPoolStrategy(e.target.value as typeof poolStrategy)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
              <option value="lowest_ping">Lowest Ping</option>
              <option value="least_load">Least Load</option>
              <option value="sticky">Sticky</option>
              <option value="random">Random</option>
              <option value="round_robin">Round-Robin</option>
            </select>
            <div className="max-h-36 overflow-y-auto space-y-1 border border-[var(--border-glass)] rounded-xl p-2">
              {outbounds.map((o) => (
                <label key={o.id} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={poolMembers.includes(o.id)}
                    onChange={(e) => setPoolMembers((prev) => e.target.checked ? [...prev, o.id] : prev.filter((x) => x !== o.id))}
                  />
                  {o.name}
                </label>
              ))}
            </div>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={poolKillSwitch} onChange={(e) => setPoolKillSwitch(e.target.checked)} />
              {t.rtPoolKillSwitch}
            </label>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowPool(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">{t.save}</button>
            </div>
          </form>
        </div>
      )}

      {/* Step-by-Step Inter-Node Tunnel Setup Modal */}
      {showTunnelModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-xl titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold">{t.rtTunModalTitle} ({t.rtStepLabel} {tunnelStep}/3)</h3>
              <div className="flex gap-1.5 font-mono-tech text-[10px]">
                {[1, 2, 3].map((s) => (
                  <span key={s} className={`rounded-full px-2 py-0.5 ${tunnelStep >= s ? 'bg-[#00A3FF]/30 text-[var(--accent-cyan)]' : 'border border-[var(--border-glass)] text-[var(--text-secondary)]'}`}>
                    {t.rtStepLabel} {s}
                  </span>
                ))}
              </div>
            </div>

            {tunnelStep === 1 && (
              <div className="space-y-3">
                <input
                  placeholder={t.rtTunNamePh}
                  value={tunnelForm.name}
                  onChange={(e) => setTunnelForm({ ...tunnelForm, name: e.target.value })}
                  className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
                />
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[var(--text-secondary)]">{t.rtEntryNodeLabel}</label>
                    <select value={tunnelForm.entry_node_id} onChange={(e) => setTunnelForm({ ...tunnelForm, entry_node_id: e.target.value })} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                      {nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.host})</option>)}
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-[var(--text-secondary)]">{t.rtExitNodeLabel}</label>
                    <select value={tunnelForm.exit_node_id} onChange={(e) => setTunnelForm({ ...tunnelForm, exit_node_id: e.target.value })} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                      {nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.host})</option>)}
                    </select>
                  </div>
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[var(--text-secondary)]">{t.rtDirectionLabel}</label>
                    <select value={tunnelForm.mode} onChange={(e) => setTunnelForm({ ...tunnelForm, mode: e.target.value as 'normal' | 'reverse' })} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                      <option value="normal">{t.rtModeNormal}</option>
                      <option value="reverse">{t.rtModeReverse}</option>
                    </select>
                  </div>
                  <label className="flex items-center gap-2 pt-5 cursor-pointer">
                    <input type="checkbox" checked={tunnelForm.use_ipv6} onChange={(e) => setTunnelForm({ ...tunnelForm, use_ipv6: e.target.checked })} />
                    {t.rtUseIPv6Label}
                  </label>
                </div>
                <div className="flex justify-end gap-2 pt-2">
                  <button type="button" onClick={() => setShowTunnelModal(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
                  <button type="button" disabled={!tunnelForm.name || !tunnelForm.entry_node_id || !tunnelForm.exit_node_id} onClick={() => setTunnelStep(2)} className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812] disabled:opacity-50">
                    {t.rtNextMethodBtn}
                  </button>
                </div>
              </div>
            )}

            {tunnelStep === 2 && (
              <div className="space-y-3">
                <div>
                  <label className="mb-1 block text-[var(--text-secondary)]">{t.rtTunMethodLabel}</label>
                  <select value={tunnelForm.method} onChange={(e) => setTunnelForm({ ...tunnelForm, method: e.target.value })} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                    {TUNNEL_METHODS.map((m) => <option key={m.value} value={m.value}>[{m.group}] {m.label}</option>)}
                  </select>
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  <input type="number" placeholder={t.rtPortAutoPh} value={tunnelForm.port || ''} onChange={(e) => setTunnelForm({ ...tunnelForm, port: +e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <input type="number" placeholder={t.rtMTUAutoPh} value={tunnelForm.mtu || ''} onChange={(e) => setTunnelForm({ ...tunnelForm, mtu: +e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <select value={tunnelForm.rotate_interval} onChange={(e) => setTunnelForm({ ...tunnelForm, rotate_interval: e.target.value })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                    <option value="none">{t.rtNoRotationOpt}</option>
                    <option value="6h">{t.rtRotate6h}</option>
                    <option value="daily">{t.rtRotateDaily}</option>
                    <option value="weekly">{t.rtRotateWeekly}</option>
                  </select>
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <input placeholder={t.rtConnectHostPh} value={tunnelForm.connect_host} onChange={(e) => setTunnelForm({ ...tunnelForm, connect_host: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <select value={tunnelForm.backup_tunnel_id} onChange={(e) => setTunnelForm({ ...tunnelForm, backup_tunnel_id: e.target.value })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                    <option value="">{t.rtNoBackupOpt}</option>
                    {tunnels.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
                  </select>
                </div>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={tunnelForm.iran_direct} onChange={(e) => setTunnelForm({ ...tunnelForm, iran_direct: e.target.checked })} />
                  {t.rtBypassIranLabel}
                </label>
                <div className="flex justify-between pt-2">
                  <button type="button" onClick={() => setTunnelStep(1)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.back}</button>
                  <button type="button" disabled={tunnelBusy} onClick={handleProvisionTunnel} className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812] disabled:opacity-50">
                    {tunnelBusy ? t.rtProvisioningBtn : t.rtProvisionBtn}
                  </button>
                </div>
              </div>
            )}

            {tunnelStep === 3 && (
              <div className="space-y-3">
                <div className="space-y-2 max-h-60 overflow-y-auto">
                  {tunnelStepsLog.map((st, idx) => (
                    <div key={idx} className="flex items-start gap-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/50 p-2.5">
                      <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="font-mono-tech text-[11px] font-semibold text-[var(--accent-cyan)]">{st.step} · {st.status}</div>
                        <div className="text-[var(--text-secondary)]">{st.message}</div>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="flex justify-end">
                  <button type="button" onClick={() => setShowTunnelModal(false)} className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">
                    {t.done}
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Orphan Tunnel Warning Modal */}
      {orphanConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md titan-hex-surface rounded-2xl border border-amber-500/40 p-6 space-y-3 text-xs">
            <div className="flex items-center gap-2 text-amber-400 text-sm font-semibold">
              <ShieldAlert className="h-5 w-5" /> {t.rtOrphanTitle}
            </div>
            <p className="text-[var(--text-secondary)]">
              {t.rtOrphanDescA}{' '}
              <span className="font-mono-tech text-[var(--text-primary)]" dir="ltr">
                {orphanConfirm.nodes.map(nodeLabel).join(', ')}
              </span>{' '}
              {t.rtOrphanDescB}
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setOrphanConfirm(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button
                type="button"
                onClick={() => handleTunnelAction(orphanConfirm.tunnelId, orphanConfirm.action, true)}
                className="rounded-xl bg-rose-500/80 px-4 py-2 font-semibold text-white hover:bg-rose-500"
              >
                {orphanConfirm.action === 'delete' ? t.rtForceDeleteBtn : t.rtForceDeactivateBtn}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
