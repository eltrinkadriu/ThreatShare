import { useEffect, useState } from 'react';
import { Link, Navigate } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { api, type AppNotification, type DashboardSummary } from '../lib/api';
import { Alert, Card, PageHeader, StatusBadge } from '../components/ui';
import { Icon, type IconName } from '../components/icons';

const ACCENTS = {
  indigo: 'bg-indigo-500/12 text-indigo-600 dark:text-indigo-300',
  amber: 'bg-amber-500/12 text-amber-600 dark:text-amber-300',
  emerald: 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-300',
  sky: 'bg-sky-500/12 text-sky-600 dark:text-sky-300',
  violet: 'bg-violet-500/12 text-violet-600 dark:text-violet-300',
} as const;

function Stat({
  label,
  value,
  hint,
  to,
  icon,
  accent,
}: {
  label: string;
  value: number | string;
  hint?: string;
  to?: string;
  icon: IconName;
  accent: keyof typeof ACCENTS;
}) {
  const body = (
    <div className="group h-full rounded-xl border border-line bg-surface p-5 shadow-sm transition hover:-translate-y-0.5 hover:border-line-strong hover:shadow-md">
      <div className="flex items-start justify-between">
        <div className={`flex h-9 w-9 items-center justify-center rounded-lg ${ACCENTS[accent]}`}>
          <Icon name={icon} className="h-4.5 w-4.5" />
        </div>
        {to && <Icon name="arrowRight" className="h-4 w-4 text-faint transition group-hover:translate-x-0.5 group-hover:text-muted" />}
      </div>
      <div className="mt-4 text-3xl font-semibold tracking-tight text-fg tabular-nums">{value}</div>
      <div className="mt-1 text-sm font-medium text-fg-2">{label}</div>
      {hint && <div className="mt-0.5 text-xs text-subtle">{hint}</div>}
    </div>
  );
  return to ? (
    <Link to={to} className="block h-full">
      {body}
    </Link>
  ) : (
    body
  );
}

function EmptyState({ icon, text }: { icon: IconName; text: string }) {
  return (
    <div className="flex flex-col items-center justify-center py-8 text-center">
      <div className="flex h-10 w-10 items-center justify-center rounded-full bg-surface-2 text-faint">
        <Icon name={icon} className="h-5 w-5" />
      </div>
      <p className="mt-3 text-sm text-subtle">{text}</p>
    </div>
  );
}

function timeAgo(iso: string) {
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 604800) return `${Math.floor(s / 86400)}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function DashboardPage() {
  const { activeOrgId, me } = useAuth();
  const [s, setS] = useState<DashboardSummary | null>(null);
  const [notes, setNotes] = useState<AppNotification[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!activeOrgId) return;
    setS(null);
    Promise.all([
      api<{ summary: DashboardSummary }>('GET', `/api/v1/dashboard?orgId=${activeOrgId}`),
      api<{ notifications: AppNotification[] }>('GET', `/api/v1/notifications?orgId=${activeOrgId}&limit=8`),
    ])
      .then(([d, n]) => {
        setS(d.summary);
        setNotes(n.notifications);
        setError(null);
      })
      .catch((e) => setError((e as Error).message));
  }, [activeOrgId]);

  if (!activeOrgId) return <Navigate to="/onboarding" replace />;
  const org = me?.memberships.find((m) => m.organization.id === activeOrgId);
  const reviewer = org && org.role !== 'viewer';
  const contributor = org && (org.role === 'owner' || org.role === 'admin' || org.role === 'analyst');
  const firstName = me?.user.displayName?.split(' ')[0];

  return (
    <div className="space-y-8">
      <PageHeader
        title={firstName ? `Welcome back, ${firstName}` : 'Overview'}
        description={
          <>
            <span className="font-medium text-fg-2">{org?.organization.name}</span> · live figures for everything you can see in this
            organization.
          </>
        }
        actions={
          contributor && (
            <Link
              to="/threats/new"
              className="inline-flex items-center gap-2 rounded-lg bg-accent px-3.5 py-2 text-sm font-medium text-accent-fg shadow-sm hover:bg-accent-hover"
            >
              <Icon name="plus" className="h-4 w-4" />
              Submit threat
            </Link>
          )
        }
      />

      {error && <Alert>{error}</Alert>}
      {!s ? (
        !error && (
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
            {Array.from({ length: 5 }, (_, i) => (
              <div key={i} className="h-40 animate-pulse rounded-xl border border-line bg-surface" />
            ))}
          </div>
        )
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
            <Stat
              icon="feed"
              accent="indigo"
              label="Visible reports"
              value={s.reportsVisible}
              hint={`${s.ownReports} own · ${s.sharedWithUs} shared with us`}
              to="/threats"
            />
            {reviewer && <Stat icon="review" accent="amber" label="Awaiting review" value={s.awaitingReview} hint="Submitted or under review" to="/review" />}
            <Stat
              icon="database"
              accent="violet"
              label="Registered in BCBCTI"
              value={s.registeredPublications}
              hint={`${s.publicationsInProgress} in progress · ${s.publicationsFailed} failed`}
              to="/verification"
            />
            <Stat
              icon="shieldCheck"
              accent="emerald"
              label="Verifications passed"
              value={s.verificationsPassed}
              hint={`${s.verificationsTotal} run · ${s.verificationsMismatch} mismatch`}
              to="/verification"
            />
            <Stat icon="inbox" accent="sky" label="Shared with us" value={s.sharedWithUs} hint="From partner organizations" to="/threats?tab=shared" />
          </div>

          <div className="grid gap-6 lg:grid-cols-5">
            <div className="lg:col-span-3">
              <Card
                title="Recent sharing activity"
                actions={
                  <Link to="/sharing" className="text-xs font-medium text-link hover:underline">
                    View all
                  </Link>
                }
              >
                {s.recentSharing.length === 0 ? (
                  <EmptyState icon="share" text="No sharing activity yet." />
                ) : (
                  <ul className="-my-2 divide-y divide-line">
                    {s.recentSharing.map((r) => (
                      <li key={`${r.shareId}-${r.event}`} className="flex items-center gap-4 py-3">
                        <div
                          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full ${
                            r.direction === 'incoming' ? ACCENTS.sky : ACCENTS.indigo
                          }`}
                        >
                          <Icon name={r.direction === 'incoming' ? 'inbox' : 'share'} className="h-4 w-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium text-fg">
                            {r.direction === 'incoming' ? (
                              <Link to={`/shared/${r.shareId}`} className="hover:text-link hover:underline">
                                {r.title}
                              </Link>
                            ) : (
                              r.title
                            )}
                          </div>
                          <div className="truncate text-xs text-subtle">
                            v{r.version} · {r.groupName}
                          </div>
                        </div>
                        <div className="flex shrink-0 flex-col items-end gap-1">
                          <StatusBadge
                            status={r.event === 'revoked' ? 'revoked' : 'approved'}
                            label={r.direction === 'incoming' ? 'received' : r.event}
                          />
                          <span className="text-[11px] text-subtle" title={new Date(r.at).toLocaleString()}>
                            {timeAgo(r.at)}
                          </span>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            </div>

            <div className="lg:col-span-2">
              <Card title="Notifications">
                {notes.length === 0 ? (
                  <EmptyState icon="bell" text="You're all caught up." />
                ) : (
                  <ol className="relative space-y-5 border-l border-line pl-5">
                    {notes.map((n) => (
                      <li key={n.id} className="relative">
                        <span className="absolute top-1.5 -left-[25px] h-2.5 w-2.5 rounded-full border-2 border-surface bg-accent" />
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="text-sm font-medium text-fg">{n.title}</span>
                          <span className="shrink-0 text-[11px] text-subtle" title={new Date(n.createdAt).toLocaleString()}>
                            {timeAgo(n.createdAt)}
                          </span>
                        </div>
                        {n.body && <div className="mt-0.5 text-xs text-muted">{n.body}</div>}
                      </li>
                    ))}
                  </ol>
                )}
              </Card>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
