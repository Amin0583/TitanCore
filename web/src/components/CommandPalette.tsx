import { useEffect, useState } from 'react';
import { Coins, Command, GitBranch, Globe, KeyRound, LayoutDashboard, Moon, Radio, ScrollText, Server, Settings, Shield, Sun, Users, Webhook } from 'lucide-react';
import { Lang, translations } from '../i18n/translations';

export type NavPage = 'dashboard' | 'users' | 'nodes' | 'routing' | 'wallet' | 'netwatch' | 'admins' | 'roles' | 'security' | 'audit' | 'settings_ops' | 'integrations';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  lang: Lang;
  onNavigate: (page: NavPage) => void;
  onToggleTheme: () => void;
  onToggleLang: () => void;
}

export function CommandPalette({
  open,
  onClose,
  lang,
  onNavigate,
  onToggleTheme,
  onToggleLang,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const t = translations[lang];

  useEffect(() => {
    if (!open) setQuery('');
  }, [open]);

  if (!open) return null;

  const actions = [
    { id: 'dash', label: t.navDashboard, icon: LayoutDashboard, run: () => onNavigate('dashboard') },
    { id: 'users', label: t.navUsers, icon: Users, run: () => onNavigate('users') },
    { id: 'nodes', label: t.navNodes, icon: Server, run: () => onNavigate('nodes') },
    { id: 'routing', label: t.navRouting, icon: GitBranch, run: () => onNavigate('routing') },
    { id: 'wallet', label: t.navWallet, icon: Coins, run: () => onNavigate('wallet') },
    { id: 'netwatch', label: t.navNetwatch, icon: Radio, run: () => onNavigate('netwatch') },
    { id: 'admins', label: t.navAdmins, icon: Users, run: () => onNavigate('admins') },
    { id: 'roles', label: t.navRoles, icon: KeyRound, run: () => onNavigate('roles') },
    { id: 'sec', label: t.navSecurity, icon: Shield, run: () => onNavigate('security') },
    { id: 'audit', label: t.navAudit, icon: ScrollText, run: () => onNavigate('audit') },
    { id: 'settings_ops', label: t.navSettingsOps, icon: Settings, run: () => onNavigate('settings_ops') },
    { id: 'integrations', label: t.navIntegrations, icon: Webhook, run: () => onNavigate('integrations') },
    { id: 'theme', label: t.themeToggle, icon: Sun, run: onToggleTheme },
    { id: 'dark', label: t.themePairLabel, icon: Moon, run: onToggleTheme },
    { id: 'lang', label: `${t.langToggle} ${t.langPairSuffix}`, icon: Globe, run: onToggleLang },
  ].filter((a) => a.label.toLowerCase().includes(query.trim().toLowerCase()));

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-24 px-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl titan-glass neon-glow overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-[var(--border-glass)] px-4 py-3">
          <Command className="h-5 w-5 text-[var(--accent-cyan)]" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.commandPlaceholder}
            className="w-full bg-transparent text-sm outline-none text-[var(--text-primary)] placeholder:text-[var(--text-secondary)]"
          />
          <kbd className="font-mono-tech rounded border border-[var(--border-glass)] px-2 py-0.5 text-xs text-[var(--text-secondary)]">
            ESC
          </kbd>
        </div>
        <div className="max-h-72 overflow-y-auto p-2">
          {actions.length === 0 ? (
            <div className="py-8 text-center text-sm text-[var(--text-secondary)]">{t.noData}</div>
          ) : (
            actions.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    item.run();
                    onClose();
                  }}
                  className="flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-start text-sm hover:bg-[#00A3FF]/15 transition-colors"
                >
                  <Icon className="h-4 w-4 text-[var(--accent-blue)]" />
                  <span>{item.label}</span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
