import { useCallback, useEffect, useState } from 'react';
import { Navigate, useSearchParams } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { api, PUBLICATION_LABEL, VERIFICATION_LABEL, type PublicationListItem } from '../lib/api';
import { VerificationPanel } from '../components/VerificationPanel';
import { Alert, Card, StatusBadge } from '../components/ui';

/** Verification Center: every publication the organization can see, own or shared. */
export function VerificationPage() {
  const { activeOrgId } = useAuth();
  const [params, setParams] = useSearchParams();
  const [items, setItems] = useState<PublicationListItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const selected = params.get('publication');

  const load = useCallback(async () => {
    if (!activeOrgId) return;
    try {
      setItems((await api<{ publications: PublicationListItem[] }>('GET', `/api/v1/publications?orgId=${activeOrgId}`)).publications);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [activeOrgId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeOrgId) return <Navigate to="/onboarding" replace />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Verification Center</h1>
        <p className="mt-1 text-sm text-muted">
          Publications your organization registered or received. Verification checks the copy against the TAR commitment
          on the chain; it does not judge whether the intelligence is correct.
        </p>
      </div>
      {error && <Alert>{error}</Alert>}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_32rem]">
        <Card>
          {items.length === 0 ? (
            <p className="py-6 text-center text-sm text-subtle">No publications yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs uppercase tracking-wide text-subtle">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Report</th>
                    <th className="py-2 pr-3 font-medium">Publication</th>
                    <th className="py-2 pr-3 font-medium">TAR</th>
                    <th className="py-2 font-medium">Last verification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {items.map((p) => (
                    <tr
                      key={p.publicationId}
                      onClick={() => setParams({ publication: p.publicationId })}
                      className={`cursor-pointer hover:bg-surface-2 ${selected === p.publicationId ? 'bg-surface-2' : ''}`}
                    >
                      <td className="py-2 pr-3">
                        <div className="text-link">{p.title}</div>
                        <div className="text-xs text-subtle">
                          v{p.versionNumber} · {p.origin === 'own' ? 'our report' : `from ${p.publisherName}`}
                        </div>
                      </td>
                      <td className="py-2 pr-3">
                        <StatusBadge status={p.publicationStatus} label={PUBLICATION_LABEL[p.publicationStatus]} />
                      </td>
                      <td className="max-w-48 truncate py-2 pr-3 font-mono text-xs text-muted" title={p.tarId ?? ''}>
                        {p.tarId ? `${p.tarId.slice(-12)} · v${p.tarVersion}` : '—'}
                      </td>
                      <td className="py-2">
                        {p.lastVerificationStatus ? (
                          <StatusBadge status={p.lastVerificationStatus} label={VERIFICATION_LABEL[p.lastVerificationStatus]} />
                        ) : (
                          <span className="text-xs text-subtle">never</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <div>
          {selected ? (
            <VerificationPanel key={`${activeOrgId}-${selected}`} orgId={activeOrgId} publicationId={selected} />
          ) : (
            <p className="text-sm text-subtle">Select a publication to see its TAR details and verify it.</p>
          )}
        </div>
      </div>
    </div>
  );
}
