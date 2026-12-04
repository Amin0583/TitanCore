import { useState } from 'react';
import { Fingerprint, Globe, Lock, Moon, ShieldCheck, Sun } from 'lucide-react';
import { apiRequest, AdminRecord } from '../lib/api';
import { Lang, translations } from '../i18n/translations';

interface LoginViewProps {
  lang: Lang;
  theme: 'dark' | 'light';
  onToggleLang: () => void;
  onToggleTheme: () => void;
  onSuccess: (token: string, admin: AdminRecord, permissions: string[]) => void;
}

export function LoginView({ lang, theme, onToggleLang, onToggleTheme, onSuccess }: LoginViewProps) {
  const t = translations[lang];
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handlePasswordLogin(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await apiRequest<{
        token?: string;
        mfa_required: boolean;
        mfa_token?: string;
        admin?: AdminRecord;
        permissions?: string[];
      }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      if (res.mfa_required && res.mfa_token) {
        setMfaToken(res.mfa_token);
      } else if (res.token && res.admin) {
        onSuccess(res.token, res.admin, res.permissions || []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t.loginFailed);
    } finally {
      setBusy(false);
    }
  }

  async function handleTotpSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!mfaToken) return;
    setError('');
    setBusy(true);
    try {
      const res = await apiRequest<{
        token: string;
        admin: AdminRecord;
        permissions: string[];
      }>('/api/v1/auth/mfa/totp', {
        method: 'POST',
        body: JSON.stringify({ mfa_token: mfaToken, code: totpCode }),
      });
      onSuccess(res.token, res.admin, res.permissions || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : t.invalidTotp);
    } finally {
      setBusy(false);
    }
  }

  async function handlePasskeyLogin() {
    setError('');
    if (!window.PublicKeyCredential) {
      setError(t.passkeyUnsupported);
      return;
    }
    setBusy(true);
    try {
      const begin = await apiRequest<{ session_id: string; options: { publicKey: PublicKeyCredentialRequestOptions } }>(
        '/api/v1/auth/passkey/login/begin',
        { method: 'POST', body: JSON.stringify({ username }) }
      );
      const pk = begin.options.publicKey;
      const decodeB64Url = (s: string) => {
        const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
        const bin = atob(b64);
        return Uint8Array.from(bin, (c) => c.charCodeAt(0));
      };
      const encodeB64Url = (buf: ArrayBuffer) =>
        btoa(String.fromCharCode(...new Uint8Array(buf)))
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=+$/, '');

      const cred = (await navigator.credentials.get({
        publicKey: {
          ...pk,
          challenge: decodeB64Url(pk.challenge as unknown as string),
          allowCredentials: (pk.allowCredentials || []).map((c) => ({
            ...c,
            id: decodeB64Url(c.id as unknown as string),
          })),
        },
      })) as PublicKeyCredential | null;

      if (!cred) throw new Error('Passkey cancelled');
      const resp = cred.response as AuthenticatorAssertionResponse;
      const finish = await apiRequest<{ token: string; admin: AdminRecord; permissions: string[] }>(
        `/api/v1/auth/passkey/login/finish?session_id=${encodeURIComponent(begin.session_id)}`,
        {
          method: 'POST',
          body: JSON.stringify({
            id: cred.id,
            rawId: encodeB64Url(cred.rawId),
            type: cred.type,
            response: {
              authenticatorData: encodeB64Url(resp.authenticatorData),
              clientDataJSON: encodeB64Url(resp.clientDataJSON),
              signature: encodeB64Url(resp.signature),
              userHandle: resp.userHandle ? encodeB64Url(resp.userHandle) : null,
            },
          }),
        }
      );
      onSuccess(finish.token, finish.admin, finish.permissions || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey authentication failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen cyber-dot-mesh flex flex-col justify-between p-6">
      <div className="flex justify-end gap-2">
        <button
          onClick={onToggleLang}
          className="titan-glass flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium hover:border-[var(--accent-blue)] transition"
        >
          <Globe className="h-4 w-4 text-[var(--accent-cyan)]" />
          {t.langToggle}
        </button>
        <button
          onClick={onToggleTheme}
          className="titan-glass flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium hover:border-[var(--accent-blue)] transition"
        >
          {theme === 'dark' ? <Sun className="h-4 w-4 text-[var(--accent-cyan)]" /> : <Moon className="h-4 w-4 text-[var(--accent-blue)]" />}
        </button>
      </div>

      <div className="mx-auto w-full max-w-md titan-hex-surface rounded-3xl p-8 neon-glow">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[#00A3FF]/15 border border-[#00E5FF]/40">
            <ShieldCheck className="h-7 w-7 text-[var(--accent-cyan)]" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-wide text-[var(--text-primary)]">{t.brand}</h1>
            <p className="text-xs text-[var(--text-secondary)]">{t.subtitle}</p>
          </div>
        </div>

        <h2 className="text-lg font-semibold mb-1">{t.loginTitle}</h2>
        <p className="text-xs text-[var(--text-secondary)] mb-6">{t.loginDesc}</p>

        {error && (
          <div className="mb-4 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        {!mfaToken ? (
          <form onSubmit={handlePasswordLogin} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs text-[var(--text-secondary)]">{t.username}</label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                dir="ltr"
                required
                className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3.5 py-2.5 text-sm outline-none focus:border-[var(--accent-cyan)]"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs text-[var(--text-secondary)]">{t.password}</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                dir="ltr"
                required
                className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3.5 py-2.5 text-sm outline-none focus:border-[var(--accent-cyan)]"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] py-2.5 text-sm font-semibold text-[#040812] shadow-lg shadow-[#00A3FF]/25 hover:opacity-95 disabled:opacity-60 transition"
            >
              <Lock className="h-4 w-4" />
              {t.signIn}
            </button>
            <button
              type="button"
              onClick={handlePasskeyLogin}
              disabled={busy}
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-[var(--border-glass)] py-2.5 text-xs font-medium hover:border-[var(--accent-cyan)] transition"
            >
              <Fingerprint className="h-4 w-4 text-[var(--accent-cyan)]" />
              {t.passkeyLogin}
            </button>
          </form>
        ) : (
          <form onSubmit={handleTotpSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs text-[var(--text-secondary)]">{t.totpPrompt}</label>
              <input
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                dir="ltr"
                placeholder="000000"
                maxLength={6}
                required
                className="font-mono-tech w-full rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/60 px-3.5 py-3 text-center text-lg tracking-[0.4em] outline-none focus:border-[var(--accent-cyan)]"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-gradient-to-r from-[#00A3FF] to-[#00E5FF] py-2.5 text-sm font-semibold text-[#040812]"
            >
              {t.verifyTotp}
            </button>
            <button
              type="button"
              onClick={() => {
                setMfaToken(null);
                setTotpCode('');
              }}
              className="w-full rounded-xl border border-[var(--border-glass)] py-2 text-xs text-[var(--text-secondary)]"
            >
              {t.backToLogin}
            </button>
          </form>
        )}
      </div>

      <div className="text-center text-xs text-[var(--text-secondary)]">
        {t.loginFooter}
      </div>
    </div>
  );
}
