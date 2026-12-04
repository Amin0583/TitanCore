import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Stethoscope,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  apiRequest,
  AWGConfig,
  DoctorResponse,
  NodeRecord,
  OVPNConfig,
  ProgressStep,
  WGConfig,
} from '../lib/api';
import { Lang, translations } from '../i18n/translations';

type ProtoTab = 'wg' | 'awg' | 'openvpn';

export function NodesPage({ lang }: { lang: Lang }) {
  const t = translations[lang];
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [error, setError] = useState('');

  // Create node modal
  const [showAdd, setShowAdd] = useState(false);
  const [addForm, setAddForm] = useState({
    name: '',
    host: '127.0.0.1',
    is_local: true,
    ssh_user: 'root',
    ssh_port: 22,
    ssh_password: '',
    max_users: 200,
    auto_spillover: true,
  });

  // Live step-by-step progress modal
  const [progressTitle, setProgressTitle] = useState('');
  const [progressSteps, setProgressSteps] = useState<ProgressStep[] | null>(null);
  const [progressRunning, setProgressRunning] = useState(false);

  // Doctor modal
  const [doctorNode, setDoctorNode] = useState<NodeRecord | null>(null);
  const [doctorReport, setDoctorReport] = useState<DoctorResponse | null>(null);

  // Protocols modal
  const [protoNode, setProtoNode] = useState<NodeRecord | null>(null);
  const [protoTab, setProtoTab] = useState<ProtoTab>('wg');
  const [wgForm, setWgForm] = useState<WGConfig | null>(null);
  const [awgForm, setAwgForm] = useState<AWGConfig | null>(null);
  const [ovpnForm, setOvpnForm] = useState<OVPNConfig | null>(null);

  // Kernel BBR/QoS modal
  const [kernelNode, setKernelNode] = useState<NodeRecord | null>(null);
  const [bbrProfile, setBbrProfile] = useState('balanced');
  const [qosMode, setQosMode] = useState('cake');
  const [kernelIface, setKernelIface] = useState('eth0');

  // Rebuild modal
  const [rebuildNode, setRebuildNode] = useState<NodeRecord | null>(null);
  const [rebuildHost, setRebuildHost] = useState('');
  const [rebuildPass, setRebuildPass] = useState('');

  // Safe delete modal
  const [deleteNode, setDeleteNode] = useState<NodeRecord | null>(null);
  const [migrateTo, setMigrateTo] = useState('');

  async function loadNodes() {
    try {
      const res = await apiRequest<{ items: NodeRecord[] }>('/api/v1/nodes');
      setNodes(res.items || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load nodes');
    }
  }

  useEffect(() => {
    loadNodes();
  }, []);

  async function handleCreateNode(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/v1/nodes', { method: 'POST', body: JSON.stringify(addForm) });
      setShowAdd(false);
      setAddForm({ ...addForm, name: '', ssh_password: '' });
      await loadNodes();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Create node failed');
    }
  }

  async function handleBootstrap(node: NodeRecord) {
    setProgressTitle(`${lang === 'fa' ? 'راه‌اندازی ایجنت سرور' : 'Bootstrapping Agent'}: ${node.name}`);
    setProgressSteps([{ step: 'init', status: 'running', message: 'Connecting to node & issuing mTLS X.509 cert...' }]);
    setProgressRunning(true);
    try {
      const res = await apiRequest<{ steps: ProgressStep[] }>(`/api/v1/nodes/${node.id}/bootstrap`, { method: 'POST' });
      setProgressSteps(res.steps || []);
      await loadNodes();
    } catch (e) {
      setProgressSteps([{ step: 'error', status: 'failed', message: e instanceof Error ? e.message : 'Bootstrap failed' }]);
    } finally {
      setProgressRunning(false);
    }
  }

  async function handleDoctor(node: NodeRecord) {
    setDoctorNode(node);
    setDoctorReport(null);
    try {
      const rep = await apiRequest<DoctorResponse>(`/api/v1/nodes/${node.id}/doctor`, { method: 'POST' });
      setDoctorReport(rep);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Doctor failed');
      setDoctorNode(null);
    }
  }

  function openProtocols(node: NodeRecord) {
    setProtoNode(node);
    setProtoTab('wg');
    setWgForm(node.wg_config);
    setAwgForm(node.awg_config);
    setOvpnForm(node.ovpn_config);
  }

  async function applyProtocolAction(action: 'install' | 'restart' | 'stop') {
    if (!protoNode) return;
    const payload = protoTab === 'wg' ? wgForm : protoTab === 'awg' ? awgForm : ovpnForm;
    setProgressTitle(`${protoTab.toUpperCase()} (${action}) — ${protoNode.name}`);
    setProgressSteps([{ step: 'validate', status: 'running', message: `Sending ${protoTab} config over mTLS gRPC...` }]);
    setProgressRunning(true);
    try {
      const res = await apiRequest<{ response: { steps: string[]; message: string } }>(
        `/api/v1/nodes/${protoNode.id}/protocols/${protoTab}`,
        { method: 'POST', body: JSON.stringify({ action, config: payload }) }
      );
      setProgressSteps(
        (res.response?.steps || [res.response?.message || 'Done']).map((msg, idx) => ({
          step: `step-${idx + 1}`,
          status: 'done',
          message: msg,
        }))
      );
      await loadNodes();
    } catch (e) {
      setProgressSteps([{ step: 'error', status: 'failed', message: e instanceof Error ? e.message : 'Action failed' }]);
    } finally {
      setProgressRunning(false);
    }
  }

  async function handleDetectMTU() {
    if (!protoNode || !wgForm) return;
    try {
      const res = await apiRequest<{ recommended_mtu: number; detail: string }>(
        `/api/v1/nodes/${protoNode.id}/protocols/wg/detect-mtu`,
        { method: 'POST', body: JSON.stringify({ target_host: '1.1.1.1' }) }
      );
      setWgForm({ ...wgForm, mtu: res.recommended_mtu });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'MTU probe failed');
    }
  }

  async function handleGenerateObfs() {
    if (!awgForm) return;
    try {
      const obfs = await apiRequest<AWGConfig['obfs']>('/api/v1/nodes/awg/generate-obfs');
      setAwgForm({ ...awgForm, obfs });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to generate obfuscation params');
    }
  }

  async function handleApplyKernel(e: React.FormEvent) {
    e.preventDefault();
    if (!kernelNode) return;
    try {
      await apiRequest(`/api/v1/nodes/${kernelNode.id}/kernel`, {
        method: 'POST',
        body: JSON.stringify({ bbr_profile: bbrProfile, qos_mode: qosMode, interface: kernelIface }),
      });
      setKernelNode(null);
      await loadNodes();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Kernel profile failed');
    }
  }

  async function handleRebuild(e: React.FormEvent) {
    e.preventDefault();
    if (!rebuildNode) return;
    const target = rebuildNode;
    setRebuildNode(null);
    setProgressTitle(`${lang === 'fa' ? 'بازسازی بدون تغییر کانفیگ' : 'Zero-Config Rebuild'}: ${target.name}`);
    setProgressSteps([{ step: 'rebuild', status: 'running', message: 'Decrypting Master key backup & restoring services...' }]);
    setProgressRunning(true);
    try {
      const res = await apiRequest<{ steps: ProgressStep[] }>(`/api/v1/nodes/${target.id}/rebuild`, {
        method: 'POST',
        body: JSON.stringify({ new_host: rebuildHost, new_ssh_password: rebuildPass }),
      });
      setProgressSteps(res.steps || []);
      await loadNodes();
    } catch (e) {
      setProgressSteps([{ step: 'error', status: 'failed', message: e instanceof Error ? e.message : 'Rebuild failed' }]);
    } finally {
      setProgressRunning(false);
    }
  }

  async function handleSafeDelete(e: React.FormEvent) {
    e.preventDefault();
    if (!deleteNode) return;
    setError('');
    try {
      const qs = migrateTo ? `?migrate_to=${encodeURIComponent(migrateTo)}` : '';
      await apiRequest(`/api/v1/nodes/${deleteNode.id}${qs}`, { method: 'DELETE' });
      setDeleteNode(null);
      setMigrateTo('');
      await loadNodes();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Delete failed');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">{t.navNodes}</h2>
        <button
          onClick={() => setShowAdd(true)}
          className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]"
        >
          <Plus className="h-4 w-4" />
          {t.nodesAddBtn}
        </button>
      </div>

      {error && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

      <div className="grid gap-4 md:grid-cols-2">
        {nodes.length === 0 ? (
          <div className="titan-glass rounded-2xl p-8 text-center text-sm text-[var(--text-secondary)] md:col-span-2">
            {t.noData}
          </div>
        ) : (
          nodes.map((n) => (
            <div key={n.id} className="titan-hex-surface rounded-2xl p-5 space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#00A3FF]/15 border border-[#00A3FF]/40">
                    <Server className="h-5 w-5 text-[var(--accent-cyan)]" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm">{n.name}</span>
                      <span className="rounded bg-[#00A3FF]/15 px-1.5 py-0.5 text-[10px] font-mono-tech text-[var(--accent-cyan)]">
                        {n.is_local ? t.nodesLocalBadge : t.nodesRemoteBadge}
                      </span>
                    </div>
                    <div className="font-mono-tech text-xs text-[var(--text-secondary)]" dir="ltr">
                      {n.host}:{n.agent_port}
                    </div>
                  </div>
                </div>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                    n.status === 'online'
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                  }`}
                >
                  {n.status}
                </span>
              </div>

              <div className="flex flex-wrap gap-2 text-[11px] font-mono-tech">
                <span className={`rounded-lg px-2 py-1 border ${n.wg_config?.enabled ? 'border-emerald-500/40 text-emerald-300' : 'border-[var(--border-glass)] text-[var(--text-secondary)]'}`}>
                  WG:{n.wg_config?.port || 51820}
                </span>
                <span className={`rounded-lg px-2 py-1 border ${n.awg_config?.enabled ? 'border-emerald-500/40 text-emerald-300' : 'border-[var(--border-glass)] text-[var(--text-secondary)]'}`}>
                  AWG:{n.awg_config?.port || 41820}
                </span>
                <span className={`rounded-lg px-2 py-1 border ${n.ovpn_config?.enabled ? 'border-emerald-500/40 text-emerald-300' : 'border-[var(--border-glass)] text-[var(--text-secondary)]'}`}>
                  OVPN:{n.ovpn_config?.protocol || 'both'}
                </span>
                <span className="rounded-lg px-2 py-1 border border-[var(--border-glass)] text-[var(--text-secondary)]">
                  BBR:{n.bbr_profile} / {n.qos_mode}
                </span>
                {n.has_key_backup && (
                  <span className="rounded-lg px-2 py-1 border border-[#00E5FF]/40 text-[var(--accent-cyan)]">
                    {t.nodesKeyBackupOk}
                  </span>
                )}
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <button onClick={() => handleBootstrap(n)} className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3 py-1.5 text-xs hover:border-[var(--accent-cyan)]">
                  <Activity className="h-3.5 w-3.5 text-[var(--accent-cyan)]" />
                  {n.status === 'online' ? t.nodesSyncAgent : t.nodesBootstrap}
                </button>
                <button onClick={() => handleDoctor(n)} className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3 py-1.5 text-xs hover:border-[var(--accent-cyan)]">
                  <Stethoscope className="h-3.5 w-3.5 text-emerald-400" />
                  {t.nodesDoctor}
                </button>
                <button onClick={() => openProtocols(n)} className="flex items-center gap-1.5 rounded-xl border border-[var(--accent-blue)]/50 bg-[#00A3FF]/10 px-3 py-1.5 text-xs text-[var(--accent-cyan)]">
                  <Shield className="h-3.5 w-3.5" />
                  {t.nodesProtocols}
                </button>
                <button
                  onClick={() => {
                    setKernelNode(n);
                    setBbrProfile(n.bbr_profile || 'balanced');
                    setQosMode(n.qos_mode || 'cake');
                  }}
                  className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3 py-1.5 text-xs hover:border-[var(--accent-cyan)]"
                >
                  <Cpu className="h-3.5 w-3.5 text-[var(--accent-blue)]" />
                  BBR/QoS
                </button>
                {n.has_key_backup && (
                  <button
                    onClick={() => {
                      setRebuildNode(n);
                      setRebuildHost(n.host);
                      setRebuildPass('');
                    }}
                    className="flex items-center gap-1.5 rounded-xl border border-[var(--border-glass)] px-3 py-1.5 text-xs hover:border-amber-400"
                  >
                    <RefreshCw className="h-3.5 w-3.5 text-amber-400" />
                    {t.nodesRebuild}
                  </button>
                )}
                <button
                  onClick={() => {
                    setDeleteNode(n);
                    setMigrateTo('');
                  }}
                  className="ms-auto rounded-xl p-1.5 text-rose-400 hover:bg-rose-500/10"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Add Node Modal */}
      {showAdd && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleCreateNode} className="w-full max-w-lg titan-hex-surface rounded-2xl p-6 space-y-4">
            <h3 className="text-base font-semibold">{t.nodesAddModalTitle}</h3>
            <div className="flex gap-4 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="radio"
                  checked={addForm.is_local}
                  onChange={() => setAddForm({ ...addForm, is_local: true, host: '127.0.0.1' })}
                />
                {t.nodesLocalRadio}
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="radio"
                  checked={!addForm.is_local}
                  onChange={() => setAddForm({ ...addForm, is_local: false, host: '' })}
                />
                {t.nodesRemoteRadio}
              </label>
            </div>
            <div className="grid gap-3 md:grid-cols-2 text-xs">
              <input
                placeholder={t.nodesNamePh}
                value={addForm.name}
                onChange={(e) => setAddForm({ ...addForm, name: e.target.value })}
                required
                className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
              />
              <input
                placeholder={t.nodesHostPh}
                value={addForm.host}
                onChange={(e) => setAddForm({ ...addForm, host: e.target.value })}
                dir="ltr"
                required
                className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
              />
              {!addForm.is_local && (
                <>
                  <input
                    placeholder={t.nodesSSHUserPh}
                    value={addForm.ssh_user}
                    onChange={(e) => setAddForm({ ...addForm, ssh_user: e.target.value })}
                    dir="ltr"
                    className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
                  />
                  <input
                    type="number"
                    placeholder={t.nodesSSHPortPh}
                    value={addForm.ssh_port}
                    onChange={(e) => setAddForm({ ...addForm, ssh_port: +e.target.value })}
                    dir="ltr"
                    className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
                  />
                  <input
                    type="password"
                    placeholder={t.nodesSSHPassPh}
                    value={addForm.ssh_password}
                    onChange={(e) => setAddForm({ ...addForm, ssh_password: e.target.value })}
                    dir="ltr"
                    className="font-mono-tech md:col-span-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
                  />
                </>
              )}
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowAdd(false)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2 text-xs">
                {t.cancel}
              </button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
                {t.save}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Protocols Configuration Modal */}
      {protoNode && wgForm && awgForm && ovpnForm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto titan-hex-surface rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold">{t.nodesProtoModalPrefix} — {protoNode.name}</h3>
              <div className="flex gap-1.5 text-xs">
                {(['wg', 'awg', 'openvpn'] as ProtoTab[]).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setProtoTab(tab)}
                    className={`rounded-lg px-3 py-1.5 font-mono-tech uppercase ${
                      protoTab === tab ? 'bg-[#00A3FF]/25 text-[var(--accent-cyan)] border border-[#00A3FF]/50' : 'border border-[var(--border-glass)]'
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>
            </div>

            {protoTab === 'wg' && (
              <div className="space-y-3 text-xs">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={wgForm.enabled} onChange={(e) => setWgForm({ ...wgForm, enabled: e.target.checked })} />
                  {t.nodesEnableWG}
                </label>
                <div className="grid gap-3 md:grid-cols-3">
                  <input value={wgForm.interface} onChange={(e) => setWgForm({ ...wgForm, interface: e.target.value })} placeholder="wg0" dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <input type="number" value={wgForm.port} onChange={(e) => setWgForm({ ...wgForm, port: +e.target.value })} placeholder="51820" dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <input value={wgForm.cidr} onChange={(e) => setWgForm({ ...wgForm, cidr: e.target.value })} placeholder="CIDR" dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                </div>
                <div className="flex items-center gap-2">
                  <input type="number" value={wgForm.mtu} onChange={(e) => setWgForm({ ...wgForm, mtu: +e.target.value })} dir="ltr" className="font-mono-tech w-32 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <button type="button" onClick={handleDetectMTU} className="rounded-xl border border-[var(--accent-cyan)]/50 px-3 py-2 text-[var(--accent-cyan)]">
                    {t.nodesDetectMTU}
                  </button>
                </div>
              </div>
            )}

            {protoTab === 'awg' && (
              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={awgForm.enabled} onChange={(e) => setAwgForm({ ...awgForm, enabled: e.target.checked })} />
                    {t.nodesEnableAWG}
                  </label>
                  <button type="button" onClick={handleGenerateObfs} className="rounded-xl border border-[var(--accent-cyan)]/50 px-3 py-1.5 text-[var(--accent-cyan)]">
                    {t.nodesGenObfs}
                  </button>
                </div>
                <div className="grid gap-2 grid-cols-3">
                  <input value={awgForm.interface} onChange={(e) => setAwgForm({ ...awgForm, interface: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <input type="number" value={awgForm.port} onChange={(e) => setAwgForm({ ...awgForm, port: +e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <input value={awgForm.cidr} onChange={(e) => setAwgForm({ ...awgForm, cidr: e.target.value })} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                </div>
                <div className="grid gap-2 grid-cols-3 md:grid-cols-5 font-mono-tech">
                  {(['jc', 'jmin', 'jmax', 's1', 's2'] as const).map((k) => (
                    <label key={k}>
                      {k.toUpperCase()}
                      <input type="number" value={awgForm.obfs[k]} onChange={(e) => setAwgForm({ ...awgForm, obfs: { ...awgForm.obfs, [k]: +e.target.value } })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1" />
                    </label>
                  ))}
                  {(['h1', 'h2', 'h3', 'h4'] as const).map((k) => (
                    <label key={k}>
                      {k.toUpperCase()}
                      <input type="number" value={awgForm.obfs[k]} onChange={(e) => setAwgForm({ ...awgForm, obfs: { ...awgForm.obfs, [k]: +e.target.value } })} dir="ltr" className="mt-1 w-full rounded-lg border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-2 py-1" />
                    </label>
                  ))}
                </div>
              </div>
            )}

            {protoTab === 'openvpn' && (
              <div className="space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={ovpnForm.enabled} onChange={(e) => setOvpnForm({ ...ovpnForm, enabled: e.target.checked })} />
                    {t.nodesEnableOVPN}
                  </label>
                  <label className="flex items-center gap-2 font-mono-tech">
                    <input type="checkbox" checked={ovpnForm.tls_crypt} onChange={(e) => setOvpnForm({ ...ovpnForm, tls_crypt: e.target.checked })} />
                    tls-crypt
                  </label>
                </div>
                <div className="grid gap-3 md:grid-cols-4">
                  <select value={ovpnForm.mode} onChange={(e) => setOvpnForm({ ...ovpnForm, mode: e.target.value as 'shared' | 'vip' })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2.5 py-2">
                    <option value="shared">{t.nodesOVPNShared}</option>
                    <option value="vip">{t.nodesOVPNVip}</option>
                  </select>
                  <select value={ovpnForm.protocol} onChange={(e) => setOvpnForm({ ...ovpnForm, protocol: e.target.value as 'udp' | 'tcp' | 'both' })} className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-2.5 py-2">
                    <option value="both">{t.nodesOVPNBoth}</option>
                    <option value="udp">{t.nodesOVPNUdp}</option>
                    <option value="tcp">{t.nodesOVPNTcp}</option>
                  </select>
                  <input type="number" value={ovpnForm.port} onChange={(e) => setOvpnForm({ ...ovpnForm, port: +e.target.value })} placeholder={t.nodesOVPNUdpPortPh} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                  <input type="number" value={ovpnForm.tcp_port} onChange={(e) => setOvpnForm({ ...ovpnForm, tcp_port: +e.target.value })} placeholder={t.nodesOVPNTcpPortPh} dir="ltr" className="font-mono-tech rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
                </div>
                <div className="grid gap-2 md:grid-cols-2">
                  <input
                    value={ovpnForm.reject_messages?.quota_exceeded_fa || ''}
                    onChange={(e) => setOvpnForm({ ...ovpnForm, reject_messages: { ...ovpnForm.reject_messages, quota_exceeded_fa: e.target.value } })}
                    placeholder={t.nodesRejectFaPh}
                    className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
                  />
                  <input
                    value={ovpnForm.reject_messages?.quota_exceeded_en || ''}
                    onChange={(e) => setOvpnForm({ ...ovpnForm, reject_messages: { ...ovpnForm.reject_messages, quota_exceeded_en: e.target.value } })}
                    placeholder={t.nodesRejectEnPh}
                    dir="ltr"
                    className="rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2"
                  />
                </div>
              </div>
            )}

            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <button onClick={() => setProtoNode(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2 text-xs">
                {t.cancel}
              </button>
              <button onClick={() => applyProtocolAction('stop')} className="rounded-xl border border-rose-500/40 px-4 py-2 text-xs text-rose-300">
                {t.nodesStopBtn}
              </button>
              <button onClick={() => applyProtocolAction('install')} className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
                {t.nodesApplyStartBtn}
              </button>
            </div>
          </div>
        </div>
      )}

      {progressSteps && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg titan-hex-surface rounded-2xl p-6 space-y-4 neon-glow">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Wrench className="h-4 w-4 text-[var(--accent-cyan)]" />
              {progressTitle}
            </div>
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {progressSteps.map((st, idx) => (
                <div key={idx} className="flex items-start gap-2.5 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 p-3 text-xs">
                  {st.status === 'done' ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                  ) : st.status === 'failed' ? (
                    <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  ) : (
                    <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-[var(--accent-cyan)]" />
                  )}
                  <span className="font-mono-tech">{st.message}</span>
                </div>
              ))}
            </div>
            <div className="flex justify-end">
              <button disabled={progressRunning} onClick={() => setProgressSteps(null)} className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-xs text-[var(--accent-cyan)] disabled:opacity-50">
                {t.close}
              </button>
            </div>
          </div>
        </div>
      )}

      {doctorNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-xl titan-hex-surface rounded-2xl p-6 space-y-4">
            <h3 className="text-base font-semibold">{t.nodesDoctorPrefix} — {doctorNode.name}</h3>
            {!doctorReport ? (
              <div className="py-6 text-center text-xs text-[var(--accent-cyan)]">{t.nodesDoctorRunning}</div>
            ) : (
              <div className="max-h-80 overflow-y-auto space-y-2">
                {doctorReport.checks.map((c) => (
                  <div key={c.id} className="flex items-start gap-2.5 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/50 p-3 text-xs">
                    {c.passed ? <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" /> : <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />}
                    <div>
                      <div className="font-medium">{c.name}</div>
                      <div className="font-mono-tech text-[11px] text-[var(--text-secondary)]">{c.detail}</div>
                      {!c.passed && c.fix_hint && <div className="mt-1 text-[11px] text-amber-300">{c.fix_hint}</div>}
                    </div>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end">
              <button onClick={() => setDoctorNode(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2 text-xs">
                {t.close}
              </button>
            </div>
          </div>
        </div>
      )}

      {kernelNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleApplyKernel} className="w-full max-w-md titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <h3 className="text-base font-semibold">{t.nodesKernelPrefix} — {kernelNode.name}</h3>
            <select value={bbrProfile} onChange={(e) => setBbrProfile(e.target.value)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
              <option value="turbo">{t.nodesBBRTurbo}</option>
              <option value="balanced">{t.nodesBBRBalanced}</option>
              <option value="default">{t.nodesBBRDefault}</option>
            </select>
            <select value={qosMode} onChange={(e) => setQosMode(e.target.value)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
              <option value="cake">{t.nodesQoSCake}</option>
              <option value="htb">{t.nodesQoSHTB}</option>
              <option value="off">{t.nodesQoSOff}</option>
            </select>
            <input value={kernelIface} onChange={(e) => setKernelIface(e.target.value)} dir="ltr" placeholder={t.nodesWANIfacePh} className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setKernelNode(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 font-semibold text-[#040812]">{t.save}</button>
            </div>
          </form>
        </div>
      )}

      {rebuildNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleRebuild} className="w-full max-w-md titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <h3 className="text-base font-semibold">{t.nodesRebuildPrefix} — {rebuildNode.name}</h3>
            <p className="text-[var(--text-secondary)]">
              {t.nodesRebuildDesc}
            </p>
            <input value={rebuildHost} onChange={(e) => setRebuildHost(e.target.value)} placeholder={t.nodesRebuildIPPh} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            {!rebuildNode.is_local && (
              <input type="password" value={rebuildPass} onChange={(e) => setRebuildPass(e.target.value)} placeholder={t.nodesRebuildSSHPh} dir="ltr" className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2" />
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setRebuildNode(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-amber-400 px-4 py-2 font-semibold text-[#040812]">{t.nodesRebuildBtn}</button>
            </div>
          </form>
        </div>
      )}

      {deleteNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleSafeDelete} className="w-full max-w-md titan-hex-surface rounded-2xl p-6 space-y-4 text-xs">
            <h3 className="text-base font-semibold text-rose-300">{t.nodesSafeDeletePrefix} — {deleteNode.name}</h3>
            {deleteNode.assigned_users > 0 ? (
              <>
                <p>
                  {t.nodesSafeDeleteWarnA} <strong>{deleteNode.assigned_users}</strong> {t.nodesSafeDeleteWarnB}
                </p>
                <select required value={migrateTo} onChange={(e) => setMigrateTo(e.target.value)} className="w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/80 px-3 py-2">
                  <option value="">{t.nodesSelectTargetOpt}</option>
                  {nodes.filter((x) => x.id !== deleteNode.id).map((x) => (
                    <option key={x.id} value={x.id}>{x.name} ({x.host})</option>
                  ))}
                </select>
              </>
            ) : (
              <p className="text-[var(--text-secondary)]">{t.nodesSafeDeleteEmpty}</p>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setDeleteNode(null)} className="rounded-xl border border-[var(--border-glass)] px-4 py-2">{t.cancel}</button>
              <button type="submit" className="rounded-xl bg-rose-500 px-4 py-2 font-semibold text-white">{t.nodesDeleteBtn}</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
