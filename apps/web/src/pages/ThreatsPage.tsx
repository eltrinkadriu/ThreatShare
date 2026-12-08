import { useCallback, useEffect, useState } from 'react';
import { Link, Navigate, useSearchParams } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { api, PUBLICATION_LABEL, VERIFICATION_LABEL, type SharedFeedItem, type ThreatFeedItem } from '../lib/api';
import { Alert, Card, Input, Select, StatusBadge } from '../components/ui';

const STATUS_LABEL: Record<string, string> = {
  submitted: 'submitted',
  under_review: 'under review',
  changes_requested: 'changes requested',
  approved: 'approved',
  rejected: 'rejected',
  published: 'published',
  revoked: 'revoked',
  expired: 'expired',
};

export function ThreatTable({ threats, empty }: { threats: ThreatFeedItem[]; empty: string }) {
  if (threats.length === 0) return <p className="py-6 text-center text-sm text-subtle">{empty}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="text-left text-xs uppercase tracking-wide text-subtle">
          <tr>
            <th className="py-2 pr-4 font-medium">Threat</th>
            <th className="py-2 pr-4 font-medium">Type</th>
            <th className="py-2 pr-4 font-medium">Severity</th>
            <th className="py-2 pr-4 font-medium">Confidence</th>
            <th className="py-2 pr-4 font-medium">TLP</th>
            <th className="py-2 pr-4 font-medium">Status</th>
            <th className="py-2 font-medium">Updated</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {threats.map((t) => (
            <tr key={t.id} className="hover:bg-surface-2">
              <td className="py-2 pr-4">
                <Link to={`/threats/${t.id}`} className="text-link hover:underline">
                  {t.title}
                </Link>
                <span className="ml-2 text-xs text-subtle">v{t.currentVersion}</span>
              </td>
              <td className="py-2 pr-4 font-mono text-xs text-fg-2">{t.indicatorType}</td>
              <td className="py-2 pr-4 text-fg-2">{t.severity}</td>
              <td className="py-2 pr-4 text-fg-2">{t.confidence}</td>
              <td className="py-2 pr-4 text-xs text-fg-2">{t.tlpLabel}</td>
              <td className="py-2 pr-4">
                <StatusBadge status={t.status} label={STATUS_LABEL[t.status] ?? t.status} />
              </td>
              <td className="py-2 text-xs text-subtle">{new Date(t.updatedAt).toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SharedTable({ threats }: { threats: SharedFeedItem[] }) {
  if (threats.length === 0) {
    return <p className="py-6 text-center text-sm text-subtle">Nothing has been shared with this organization yet.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="text-left text-xs uppercase tracking-wide text-subtle">
          <tr>
            <th className="py-2 pr-4 font-medium">Threat</th>
            <th className="py-2 pr-4 font-medium">Type</th>
            <th className="py-2 pr-4 font-medium">Severity</th>
            <th className="py-2 pr-4 font-medium">Confidence</th>
            <th className="py-2 pr-4 font-medium">Publisher</th>
            <th className="py-2 pr-4 font-medium">Report status</th>
            <th className="py-2 pr-4 font-medium">Publication / verification</th>
            <th className="py-2 font-medium">Shared</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {threats.map((t) => (
            <tr key={t.shareId} className="hover:bg-surface-2">
              <td className="py-2 pr-4">
                <Link to={`/shared/${t.shareId}`} className="text-link hover:underline">
                  {t.title}
                </Link>
                <span className="ml-2 text-xs text-subtle">v{t.versionNumber}</span>
                <div className="text-xs text-subtle">
                  {t.tlpLabel} · {t.groupName}
                </div>
              </td>
              <td className="py-2 pr-4 font-mono text-xs text-fg-2">{t.indicatorType}</td>
              <td className="py-2 pr-4 text-fg-2">{t.severity}</td>
              <td className="py-2 pr-4 text-fg-2">{t.confidence}</td>
              <td className="py-2 pr-4 text-fg-2">{t.publisherName}</td>
              <td className="py-2 pr-4">
                <StatusBadge status={t.reportStatus} label={STATUS_LABEL[t.reportStatus] ?? t.reportStatus} />
              </td>
              <td className="space-x-1 py-2 pr-4">
                {t.publicationStatus ? (
                  <StatusBadge status={t.publicationStatus} label={PUBLICATION_LABEL[t.publicationStatus]} />
                ) : (
                  <StatusBadge status="not_registered" label="not registered" />
                )}
                {t.lastVerificationStatus && (
                  <StatusBadge status={t.lastVerificationStatus} label={VERIFICATION_LABEL[t.lastVerificationStatus]} />
                )}
              </td>
              <td className="py-2 text-xs text-subtle">{new Date(t.sharedAt).toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ThreatsPage({ reviewQueue = false }: { reviewQueue?: boolean }) {
  const { activeOrgId, me } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab = !reviewQueue && params.get('tab') === 'shared' ? 'shared' : 'own';
  const [shared, setShared] = useState<SharedFeedItem[]>([]);
  const [threats, setThreats] = useState<ThreatFeedItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState('');
  const [type, setType] = useState('');
  const [status, setStatus] = useState('');
  const [q, setQ] = useState('');

  const role = me?.memberships.find((m) => m.organization.id === activeOrgId)?.role;
  const contributor = role === 'owner' || role === 'admin' || role === 'analyst';

  const load = useCallback(async () => {
    if (!activeOrgId) return;
    if (tab === 'shared') {
      try {
        setShared((await api<{ threats: SharedFeedItem[] }>('GET', `/api/v1/shared?orgId=${activeOrgId}`)).threats);
        setError(null);
      } catch (e) {
        setError((e as Error).message);
      }
      return;
    }
    const p = new URLSearchParams({ orgId: activeOrgId });
    const st = reviewQueue ? 'submitted,under_review' : status;
    if (st) p.set('status', st);
    if (severity) p.set('severity', severity);
    if (type) p.set('indicatorType', type);
    if (q.trim()) p.set('q', q.trim());
    try {
      setThreats((await api<{ threats: ThreatFeedItem[] }>('GET', `/api/v1/threats?${p}`)).threats);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [activeOrgId, reviewQueue, status, severity, type, q, tab]);

  useEffect(() => {
    const t = setTimeout(() => void load(), 200);
    return () => clearTimeout(t);
  }, [load]);

  if (!activeOrgId) return <Navigate to="/onboarding" replace />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{reviewQueue ? 'Review queue' : 'Threat intelligence feed'}</h1>
          <p className="mt-1 text-sm text-muted">
            {reviewQueue
              ? 'Reports awaiting review. You cannot review a version you wrote.'
              : 'Indicator values are shown on the detail page only, to authorized users.'}
          </p>
        </div>
        {contributor && !reviewQueue && (
          <Link to="/threats/new" className="rounded-lg bg-accent px-3.5 py-2 text-sm font-medium text-accent-fg shadow-sm hover:bg-accent-hover">
            Submit threat
          </Link>
        )}
      </div>

      {!reviewQueue && (
        <div className="flex gap-1 border-b border-line">
          {([
            ['own', 'Our reports'],
            ['shared', 'Shared with us'],
          ] as const).map(([k, label]) => (
            <button
              key={k}
              onClick={() => setParams(k === 'shared' ? { tab: 'shared' } : {})}
              className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === k ? 'border-accent text-fg' : 'border-transparent text-muted hover:text-fg'}`}
            >
              {label}
            </button>
          ))}
        </div>
      )}

      {!reviewQueue && tab === 'own' && (
        <div className="grid gap-3 sm:grid-cols-4">
          <Input placeholder="Search title…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search title" />
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            {['critical', 'high', 'medium', 'low', 'unknown'].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </Select>
          <Select value={type} onChange={(e) => setType(e.target.value)} aria-label="Indicator type">
            <option value="">All indicator types</option>
            {['domain', 'ipv4', 'url', 'sha256'].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </Select>
          <Select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            <option value="">All statuses</option>
            {Object.entries(STATUS_LABEL).map(([k, l]) => (
              <option key={k} value={k}>
                {l}
              </option>
            ))}
          </Select>
        </div>
      )}

      {error && <Alert>{error}</Alert>}
      <Card>
        {tab === 'shared' ? (
          <SharedTable threats={shared} />
        ) : (
          <ThreatTable threats={threats} empty={reviewQueue ? 'Nothing is waiting for review.' : 'No reports match.'} />
        )}
      </Card>
    </div>
  );
}
