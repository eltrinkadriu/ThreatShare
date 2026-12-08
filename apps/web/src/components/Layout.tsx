import { useState } from 'react';
import { NavLink, Outlet } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { useTheme } from '../lib/theme';
import { Icon, type IconName } from './icons';

const NAV: { section: string; items: { to: string; label: string; icon: IconName; end?: boolean }[] }[] = [
  {
    section: 'Intelligence',
    items: [
      { to: '/dashboard', label: 'Overview', icon: 'overview' },
      { to: '/threats', label: 'Threat feed', icon: 'feed', end: true },
      { to: '/review', label: 'Review queue', icon: 'review' },
    ],
  },
  {
    section: 'Trust network',
    items: [
      { to: '/verification', label: 'Verification', icon: 'shieldCheck' },
      { to: '/sharing', label: 'Sharing', icon: 'share' },
    ],
  },
  {
    section: 'Administration',
    items: [
      { to: '/organization', label: 'Organization', icon: 'building' },
      { to: '/status', label: 'System status', icon: 'activity' },
    ],
  },
];

const navClass = ({ isActive }: { isActive: boolean }) =>
  `group flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
    isActive ? 'bg-accent/10 text-accent dark:text-link' : 'text-muted hover:bg-surface-2 hover:text-fg'
  }`;

function initials(name: string) {
  const parts = name.replace(/@.*/, '').split(/[\s._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? '?') + (parts[1]?.[0] ?? '')).toUpperCase();
}

export function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-linear-to-br from-indigo-500 to-violet-600 text-white shadow-sm">
        <Icon name="shield" className="h-4.5 w-4.5" />
      </div>
      <div className="leading-tight">
        <div className="text-[15px] font-semibold tracking-tight text-fg">ThreatShare</div>
        <div className="text-[11px] text-subtle">Trusted CTI network</div>
      </div>
    </div>
  );
}

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { me, activeOrgId, setActiveOrgId, signOut } = useAuth();
  const { theme, toggle } = useTheme();
  const active = me?.memberships.filter((m) => m.status === 'active') ?? [];
  const name = me?.user.displayName ?? me?.user.email ?? '';

  return (
    <div className="flex h-full flex-col">
      <div className="px-5 pt-5 pb-4">
        <Brand />
      </div>

      {active.length > 0 && (
        <div className="px-3 pb-2">
          <label className="block rounded-lg border border-line bg-surface-2 px-3 py-2">
            <span className="block text-[10px] font-semibold tracking-wider text-subtle uppercase">Organization</span>
            <select
              aria-label="Active organization"
              value={activeOrgId ?? ''}
              onChange={(e) => setActiveOrgId(e.target.value)}
              className="mt-0.5 w-full cursor-pointer truncate bg-transparent text-sm font-medium text-fg focus:outline-none"
            >
              {active.map((m) => (
                <option key={m.organization.id} value={m.organization.id}>
                  {m.organization.name} ({m.role})
                </option>
              ))}
            </select>
          </label>
        </div>
      )}

      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-3">
        {NAV.map((group) => (
          <div key={group.section}>
            <div className="mb-1.5 px-3 text-[10px] font-semibold tracking-wider text-faint uppercase">{group.section}</div>
            <div className="space-y-0.5">
              {group.items.map((item) => (
                <NavLink key={item.to} to={item.to} end={item.end} className={navClass} onClick={onNavigate}>
                  <Icon name={item.icon} className="h-4 w-4 shrink-0" />
                  {item.label}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-line p-3">
        <div className="flex items-center gap-3 rounded-lg px-2 py-2">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-accent/15 text-xs font-semibold text-accent dark:text-link">
            {initials(name)}
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm font-medium text-fg">{me?.user.displayName ?? 'Signed in'}</div>
            <div className="truncate text-xs text-subtle">{me?.user.email}</div>
          </div>
        </div>
        <div className="mt-1 grid grid-cols-2 gap-1">
          <button
            onClick={toggle}
            className="flex items-center justify-center gap-2 rounded-lg px-2 py-1.5 text-xs font-medium text-muted hover:bg-surface-2 hover:text-fg"
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
          >
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} className="h-3.5 w-3.5" />
            {theme === 'dark' ? 'Light' : 'Dark'}
          </button>
          <button
            onClick={() => void signOut()}
            className="flex items-center justify-center gap-2 rounded-lg px-2 py-1.5 text-xs font-medium text-muted hover:bg-danger/10 hover:text-danger"
          >
            <Icon name="logout" className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}

export function Layout() {
  const [open, setOpen] = useState(false);


  return (
    <div className="min-h-screen">
      {/* Desktop sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 border-r border-line bg-sidebar lg:block">
        <Sidebar />
      </aside>

      {/* Mobile drawer */}
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/40 backdrop-blur-sm" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-72 border-r border-line bg-sidebar shadow-xl">
            <button
              onClick={() => setOpen(false)}
              className="absolute top-5 right-4 rounded-md p-1 text-muted hover:text-fg"
              aria-label="Close menu"
            >
              <Icon name="close" className="h-5 w-5" />
            </button>
            <Sidebar onNavigate={() => setOpen(false)} />
          </aside>
        </div>
      )}

      <div className="lg:pl-64">
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-line bg-canvas/80 px-4 py-3 backdrop-blur lg:hidden">
          <button onClick={() => setOpen(true)} className="rounded-md p-1 text-muted hover:text-fg" aria-label="Open menu">
            <Icon name="menu" className="h-5 w-5" />
          </button>
          <Brand />
        </header>
        <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-10">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
