import { useEffect, useState } from 'react';
import {
  Coins,
  Command,
  GitBranch,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  ScrollText,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  Users,
  Webhook,
  X,
} from 'lucide-react';
import { AdminRecord, apiRequest } from './lib/api';
import { Lang, translations } from './i18n/translations';
import { formatDateLocalized } from './i18n/jalali';
import { CommandPalette, NavPage } from './components/CommandPalette';
import { LoginView } from './components/LoginView';
import { DashboardPage } from './pages/DashboardPage';
import { UsersPage } from './pages/UsersPage';
import { NodesPage } from './pages/NodesPage';
import { RoutingPage } from './pages/RoutingPage';
import { WalletPage } from './pages/WalletPage';
import { NetwatchPage } from './pages/NetwatchPage';
import { AdminsPage } from './pages/AdminsPage';
import { RolesPage } from './pages/RolesPage';
import { SecurityPage } from './pages/SecurityPage';
import { LogsPage } from './pages/LogsPage';
import { SettingsOpsPage } from './pages/SettingsOpsPage';
import { IntegrationsPage } from './pages/IntegrationsPage';

export function App() {
  const [lang, setLang] = useState<Lang>(() => (localStorage.getItem('titancore_lang') as Lang) || 'fa');
  const [theme, setTheme] = useState<'dark' | 'light'>(() => (localStorage.getItem('titancore_theme') as 'dark' | 'light') || 'dark');
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [page, setPage] = useState<NavPage>('dashboard');
  const [admin, setAdmin] = useState<AdminRecord | null>(null);
  const [perms, setPerms] = useState<string[]>([]);
  const [checking, setChecking] = useState(true);

  const t = translations[lang];

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
    localStorage.setItem('titancore_lang', lang);
  }, [lang]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('titancore_theme', theme);
  }, [theme]);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setPaletteOpen(false);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, []);

  useEffect(() => {
    const token = localStorage.getItem('titancore_token');
    if (!token) {
      setChecking(false);
      return;
    }
    apiRequest<{ admin: AdminRecord; permissions: string[] }>('/api/v1/auth/me')
      .then((res) => {
        setAdmin(res.admin);
        setPerms(res.permissions || []);
      })
      .catch(() => localStorage.removeItem('titancore_token'))
      .finally(() => setChecking(false));
  }, []);

  const toggleLang = () => setLang((l) => (l === 'fa' ? 'en' : 'fa'));
  const toggleTheme = () => setTheme((th) => (th === 'dark' ? 'light' : 'dark'));

  async function handleLogout() {
    try {
      await apiRequest('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    localStorage.removeItem('titancore_token');
    setAdmin(null);
    setPerms([]);
  }

  if (checking) {
    return <div className="min-h-screen cyber-dot-mesh flex items-center justify-center text-sm text-[var(--accent-cyan)]">TitanCore...</div>;
  }

  if (!admin) {
    return (
      <LoginView
        lang={lang}
        theme={theme}
        onToggleLang={toggleLang}
        onToggleTheme={toggleTheme}
        onSuccess={(tok, a, p) => {
          localStorage.setItem('titancore_token', tok);
          setAdmin(a);
          setPerms(p);
        }}
      />
    );
  }

  const allNavItems: Array<{ id: NavPage; label: string; icon: typeof LayoutDashboard; show: boolean }> = [
    { id: 'dashboard', label: t.navDashboard, icon: LayoutDashboard, show: true },
    { id: 'users', label: t.navUsers, icon: Users, show: admin.is_super || perms.includes('menu.users') },
    { id: 'nodes', label: t.navNodes, icon: Server, show: admin.is_super || perms.includes('menu.nodes') },
    { id: 'routing', label: t.navRouting, icon: GitBranch, show: admin.is_super || perms.includes('menu.routing') },
    { id: 'wallet', label: t.navWallet, icon: Coins, show: admin.is_super || perms.includes('menu.wallet') },
    { id: 'netwatch', label: t.navNetwatch, icon: Radio, show: admin.is_super || perms.includes('menu.nodes') },
    { id: 'admins', label: t.navAdmins, icon: Users, show: admin.is_super || perms.includes('menu.admins') },
    { id: 'roles', label: t.navRoles, icon: KeyRound, show: admin.is_super || perms.includes('roles.manage') },
    { id: 'security', label: t.navSecurity, icon: Shield, show: true },
    { id: 'audit', label: t.navAudit, icon: ScrollText, show: admin.is_super || perms.includes('audit.view') || perms.includes('menu.logs') },
    { id: 'integrations', label: t.navIntegrations, icon: Webhook, show: admin.is_super || perms.includes('menu.api_keys') },
    { id: 'settings_ops', label: t.navSettingsOps, icon: Settings, show: admin.is_super || perms.includes('menu.settings') },
  ];
  const navItems = allNavItems.filter((x) => x.show);

  return (
    <div className="min-h-screen cyber-dot-mesh flex">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden md:flex flex-col border-e border-[var(--border-glass)] titan-glass transition-all duration-200 ${
          collapsed ? 'w-20' : 'w-64'
        }`}
      >
        <div className="flex items-center justify-between p-4 border-b border-[var(--border-glass)]">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <ShieldCheck className="h-7 w-7 shrink-0 text-[var(--accent-cyan)]" />
            {!collapsed && <span className="font-bold tracking-wider text-sm">{t.brand}</span>}
          </div>
          <button onClick={() => setCollapsed((c) => !c)} className="text-[var(--text-secondary)] hover:text-[var(--accent-cyan)]">
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setPage(item.id)}
                className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-xs font-medium transition ${
                  active
                    ? 'bg-[#00A3FF]/20 text-[var(--accent-cyan)] border border-[#00A3FF]/40 neon-glow'
                    : 'text-[var(--text-secondary)] hover:bg-[#00A3FF]/10 hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!collapsed && <span>{item.label}</span>}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-[var(--border-glass)]">
          <button
            onClick={handleLogout}
            className="flex w-full items-center gap-3 rounded-xl px-3 py-2 text-xs text-rose-400 hover:bg-rose-500/10"
          >
            <LogOut className="h-4 w-4 shrink-0" />
            {!collapsed && <span>{t.logout}</span>}
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 bg-black/60 md:hidden" onClick={() => setMobileOpen(false)}>
          <aside className="h-full w-64 titan-hex-surface p-4 flex flex-col justify-between" onClick={(e) => e.stopPropagation()}>
            <div>
              <div className="flex items-center justify-between pb-4 border-b border-[var(--border-glass)]">
                <span className="font-bold text-sm">{t.brand}</span>
                <button onClick={() => setMobileOpen(false)}>
                  <X className="h-5 w-5" />
                </button>
              </div>
              <nav className="mt-4 space-y-1.5">
                {navItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        setPage(item.id);
                        setMobileOpen(false);
                      }}
                      className="flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-xs"
                    >
                      <Icon className="h-4 w-4 text-[var(--accent-cyan)]" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>
            <button onClick={handleLogout} className="flex items-center gap-2 text-xs text-rose-400">
              <LogOut className="h-4 w-4" />
              {t.logout}
            </button>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="titan-glass border-b border-[var(--border-glass)] px-4 md:px-6 py-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <button onClick={() => setMobileOpen(true)} className="md:hidden">
              <Menu className="h-5 w-5" />
            </button>
            <button
              onClick={() => setPaletteOpen(true)}
              className="flex items-center gap-2 rounded-xl border border-[var(--border-glass)] bg-[var(--bg-obsidian)]/40 px-3 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--accent-cyan)]"
            >
              <Command className="h-3.5 w-3.5 text-[var(--accent-cyan)]" />
              <span>{t.commandShortcut}</span>
              <kbd className="font-mono-tech ms-2 rounded border border-[var(--border-glass)] px-1.5 text-[10px]">Ctrl+K</kbd>
            </button>
          </div>

          <div className="flex items-center gap-2.5 text-xs">
            <span className="hidden sm:inline text-[var(--text-secondary)]">{formatDateLocalized(new Date(), lang)}</span>
            <button onClick={toggleLang} className="rounded-xl border border-[var(--border-glass)] px-2.5 py-1.5 flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5 text-[var(--accent-cyan)]" />
              {t.langToggle}
            </button>
            <button onClick={toggleTheme} className="rounded-xl border border-[var(--border-glass)] p-1.5">
              {theme === 'dark' ? <Sun className="h-4 w-4 text-[var(--accent-cyan)]" /> : <Moon className="h-4 w-4 text-[var(--accent-blue)]" />}
            </button>
            <span className="font-mono-tech rounded-xl bg-[#00A3FF]/15 px-2.5 py-1 text-[var(--accent-cyan)]">{admin.username}</span>
          </div>
        </header>

        <main className="flex-1 p-4 md:p-6 max-w-7xl w-full mx-auto">
          {page === 'dashboard' && <DashboardPage lang={lang} onNavigate={setPage} />}
          {page === 'users' && <UsersPage lang={lang} />}
          {page === 'nodes' && <NodesPage lang={lang} />}
          {page === 'routing' && <RoutingPage lang={lang} />}
          {page === 'wallet' && <WalletPage lang={lang} isSuper={admin.is_super} />}
          {page === 'netwatch' && <NetwatchPage lang={lang} />}
          {page === 'admins' && <AdminsPage lang={lang} isSuper={admin.is_super} />}
          {page === 'roles' && <RolesPage lang={lang} />}
          {page === 'security' && <SecurityPage lang={lang} admin={admin} isSuper={admin.is_super} />}
          {page === 'audit' && <LogsPage lang={lang} />}
          {page === 'integrations' && <IntegrationsPage lang={lang} />}
          {page === 'settings_ops' && <SettingsOpsPage lang={lang} />}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        lang={lang}
        onNavigate={setPage}
        onToggleTheme={toggleTheme}
        onToggleLang={toggleLang}
      />
    </div>
  );
}
export default App;
