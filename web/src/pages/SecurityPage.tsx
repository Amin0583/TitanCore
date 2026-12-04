import { useEffect, useState } from 'react';
import { Fingerprint, Key, KeyRound, Lock, RefreshCw } from 'lucide-react';
import { AdminRecord, APIKeyRecord, apiRequest, PostureReport } from '../lib/api';
import { Lang, translations } from '../i18n/translations';

export function SecurityPage({ lang, admin, isSuper }: { lang: Lang; admin: AdminRecord; isSuper: boolean }) {
  const t = translations[lang];
  const [posture, setPosture] = useState<PostureReport | null>(null);
  const [totpSetup, setTotpSetup] = useState<{ secret: string; otp_url: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpEnabled, setTotpEnabled] = useState(admin.totp_enabled);
  const [passkeys, setPasskeys] = useState<Array<{ id: string; name: string }>>([]);
  const [apiKeys, setApiKeys] = useState<APIKeyRecord[]>([]);
  const [newKeyName, setNewKeyName] = useState('');
  const [newKeySecret, setNewKeySecret] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  async function load() {
    try {
      const [p, pk, ak] = await Promise.all([
        apiRequest<PostureReport>('/api/v1/security/posture'),
        apiRequest<{ items: Array<{ id: string; name: string }> }>('/api/v1/auth/passkeys'),
        apiRequest<{ items: APIKeyRecord[] }>('/api/v1/api-keys').catch(() => ({ items: [] })),
      ]);
      setPosture(p);
      setPasskeys(pk.items || []);
      setApiKeys(ak.items || []);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Load failed');
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleStartTotp() {
    setErr('');
    try {
      const res = await apiRequest<{ secret: string; otp_url: string }>('/api/v1/auth/totp/setup', { method: 'POST' });
      setTotpSetup(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'TOTP setup failed');
    }
  }

  async function handleConfirmTotp(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      await apiRequest('/api/v1/auth/totp/enable', { method: 'POST', body: JSON.stringify({ code: totpCode }) });
      setTotpEnabled(true);
      setTotpSetup(null);
      setTotpCode('');
      setMsg('TOTP 2FA enabled.');
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Verify failed');
    }
  }

  async function handleRegisterPasskey() {
    setErr('');
    if (!window.PublicKeyCredential) {
      setErr('WebAuthn not supported in this browser.');
      return;
    }
    try {
      const begin = await apiRequest<{ session_id: string; options: { publicKey: PublicKeyCredentialCreationOptions } }>(
        '/api/v1/auth/passkey/register/begin',
        { method: 'POST' }
      );
      const pk = begin.options.publicKey;
      const decodeB64Url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
      const encodeB64Url = (buf: ArrayBuffer) =>
        btoa(String.fromCharCode(...new Uint8Array(buf)))
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=+$/, '');

      const cred = (await navigator.credentials.create({
        publicKey: {
          ...pk,
          challenge: decodeB64Url(pk.challenge as unknown as string),
          user: { ...pk.user, id: decodeB64Url(pk.user.id as unknown as string) },
        },
      })) as PublicKeyCredential | null;
      if (!cred) return;
      const resp = cred.response as AuthenticatorAttestationResponse;
      await apiRequest(`/api/v1/auth/passkey/register/finish?session_id=${encodeURIComponent(begin.session_id)}&name=BrowserPasskey`, {
        method: 'POST',
        body: JSON.stringify({
          id: cred.id,
          rawId: encodeB64Url(cred.rawId),
          type: cred.type,
          response: {
            attestationObject: encodeB64Url(resp.attestationObject),
            clientDataJSON: encodeB64Url(resp.clientDataJSON),
          },
        }),
      });
      setMsg('Passkey registered.');
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Passkey registration failed');
    }
  }

  async function handleRandomizePath() {
    setErr('');
    try {
      const saved = await apiRequest<{ panel_path: string }>('/api/v1/security/panel-path/randomize', { method: 'POST' });
      localStorage.setItem('titancore_panel_path', saved.panel_path);
      setMsg(`Secret panel path updated to ${saved.panel_path}`);
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to randomize panel path');
    }
  }

  async function handleCreateApiKey(e: React.FormEvent) {
    e.preventDefault();
    setErr('');
    try {
      const res = await apiRequest<{ secret: string }>('/api/v1/api-keys', {
        method: 'POST',
        body: JSON.stringify({ name: newKeyName, expire_days: 90 }),
      });
      setNewKeySecret(res.secret);
      setNewKeyName('');
      await load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Create API key failed');
    }
  }

  return (
    <div className="space-y-6">
      <h2 className="text-lg font-semibold">{t.navSecurity}</h2>
      {msg && <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">{msg}</div>}
      {err && <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{err}</div>}

      <div className="grid gap-4 md:grid-cols-2">
        <div className="titan-hex-surface rounded-2xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <KeyRound className="h-4 w-4 text-[var(--accent-cyan)]" />
            TOTP 2FA ({totpEnabled ? t.active : t.inactive})
          </div>
          {!totpEnabled && !totpSetup && (
            <button onClick={handleStartTotp} className="rounded-xl bg-[#00A3FF]/20 border border-[#00A3FF]/40 px-4 py-2 text-xs text-[var(--accent-cyan)]">
              {t.enableTotp}
            </button>
          )}
          {totpSetup && (
            <form onSubmit={handleConfirmTotp} className="space-y-3">
              <div className="font-mono-tech rounded-xl bg-[var(--bg-obsidian)]/70 p-3 text-xs break-all" dir="ltr">
                {t.secSecretLabel} {totpSetup.secret}
              </div>
              <input
                placeholder={t.secSixDigitPh}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                dir="ltr"
                required
                className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
              />
              <button className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
                {t.verifyTotp}
              </button>
            </form>
          )}
        </div>

        <div className="titan-hex-surface rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Fingerprint className="h-4 w-4 text-[var(--accent-cyan)]" />
              Passkeys ({passkeys.length})
            </div>
            <button onClick={handleRegisterPasskey} className="rounded-xl border border-[var(--border-glass)] px-3 py-1.5 text-xs hover:border-[var(--accent-cyan)]">
              {t.registerPasskey}
            </button>
          </div>
          {passkeys.map((pk) => (
            <div key={pk.id} className="rounded-xl bg-[var(--bg-obsidian)]/50 px-3 py-2 text-xs font-mono-tech">
              {pk.name}
            </div>
          ))}
        </div>
      </div>

      {isSuper && posture && (
        <div className="titan-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Lock className="h-4 w-4 text-[var(--accent-blue)]" />
              {t.secSecretPanelPath}
            </div>
            <div className="font-mono-tech text-xs text-[var(--accent-cyan)]" dir="ltr">{posture.settings.panel_path}</div>
          </div>
          <button onClick={handleRandomizePath} className="flex items-center gap-2 rounded-xl border border-[var(--accent-blue)]/50 px-3.5 py-2 text-xs text-[var(--accent-cyan)]">
            <RefreshCw className="h-3.5 w-3.5" />
            {t.randomizePath}
          </button>
        </div>
      )}

      <div className="titan-glass rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Key className="h-4 w-4 text-[var(--accent-cyan)]" />
          {t.apiKeys}
        </div>
        <form onSubmit={handleCreateApiKey} className="flex gap-2">
          <input
            placeholder={t.secKeyNamePh}
            value={newKeyName}
            onChange={(e) => setNewKeyName(e.target.value)}
            required
            className="flex-1 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3 py-2 text-xs"
          />
          <button className="rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] px-4 py-2 text-xs font-semibold text-[#040812]">
            {t.createApiKey}
          </button>
        </form>
        {newKeySecret && (
          <div className="font-mono-tech rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300 break-all">
            {newKeySecret}
          </div>
        )}
        <div className="space-y-2">
          {apiKeys.map((k) => (
            <div key={k.id} className="flex items-center justify-between rounded-xl bg-[var(--bg-obsidian)]/50 px-3 py-2 text-xs">
              <span>{k.name}</span>
              <span className="font-mono-tech text-[var(--text-secondary)]">{k.key_prefix}***</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
