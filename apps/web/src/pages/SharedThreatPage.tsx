import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { api, downloadFile, type SharedThreat } from '../lib/api';
import { VerificationPanel } from '../components/VerificationPanel';
import { Alert, Button, Card, StatusBadge } from '../components/ui';

const fmt = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : '—');

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-3 py-1.5 text-sm">
      <dt className="text-subtle">{label}</dt>
      <dd className="min-w-0 wrap-break-word text-fg">{children}</dd>
    </div>
  );
}

/** A report version shared with the active organization through a sharing group. */
export function SharedThreatPage() {
  const { shareId } = useParams();
  const { activeOrgId } = useAuth();
  const [d, setD] = useState<SharedThreat | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showStix, setShowStix] = useState(false);

  useEffect(() => {
    if (!activeOrgId) return;
    setD(null);
    api<SharedThreat>('GET', `/api/v1/shared/${shareId}?orgId=${activeOrgId}`)
      .then((x) => {
        setD(x);
        setError(null);
      })
      .catch((e) => setError((e as Error).message));
  }, [shareId, activeOrgId]);

  if (error) {
    return (
      <div className="space-y-3">
        <Alert>{error}</Alert>
        <p className="text-sm text-subtle">
          The report may not be shared with the organization selected at the top, or the share was revoked.
        </p>
      </div>
    );
  }
  if (!d || !activeOrgId) return <p className="text-sm text-muted">Loading…</p>;
  const c = d.version.content;
  const pub = d.publications.find((p) => p.publicationStatus === 'registered') ?? d.publications[0];

  return (
    <div className="space-y-6">
      <div>
        <Link to="/threats?tab=shared" className="text-xs text-subtle hover:text-fg-2">
          ← Shared with us
        </Link>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">{c.title}</h1>
          <StatusBadge status={d.report.status} label={d.report.status.replace('_', ' ')} />
          <span className="rounded-md bg-active px-2 py-0.5 text-xs text-fg-2">{d.tlpLabel}</span>
          <span className="text-xs text-subtle">version {d.version.versionNumber}</span>
        </div>
        <p className="mt-1 text-sm text-muted">
          Shared by <strong>{d.report.publisherName}</strong> in “{d.share.groupName}” on {fmt(d.share.sharedAt)}.
        </p>
      </div>

      {d.report.status === 'revoked' && (
        <Alert>
          The publisher revoked this report on {fmt(d.report.revokedAt)}: {d.report.revokedReason}. Stop using it.
        </Alert>
      )}

      <div className="grid gap-6 lg:grid-cols-[1fr_26rem]">
        <div className="space-y-6">
          <Card title="Report (exact shared version)">
            <dl>
              <Row label="Indicator">
                <span className="font-mono">{c.indicatorValue}</span> <span className="text-xs text-subtle">({c.indicatorType})</span>
              </Row>
              <Row label="Category">{c.indicatorCategory ?? '—'}</Row>
              <Row label="Severity">{c.severity}</Row>
              <Row label="Confidence">{c.confidence} / 100 (publisher’s analyst assessment)</Row>
              <Row label="First / last seen">
                {fmt(c.firstSeenAt)} / {fmt(c.lastSeenAt)}
              </Row>
              <Row label="Expires">{fmt(c.expiresAt)}</Row>
              <Row label="Description">
                <span className="whitespace-pre-wrap">{c.description || '—'}</span>
              </Row>
              <Row label="References">
                {c.references?.length ? c.references.map((u) => <div key={u} className="font-mono text-xs">{u}</div>) : '—'}
              </Row>
              {d.version.changeReason && <Row label="Change reason">{d.version.changeReason}</Row>}
            </dl>
            <p className="mt-3 text-xs text-subtle">Reference URLs are shown as text and never opened by ThreatShare.</p>
          </Card>

          <Card
            title="STIX 2.1"
            actions={
              <div className="flex gap-2">
                <Button variant="secondary" onClick={() => setShowStix((x) => !x)}>
                  {showStix ? 'Hide JSON' : 'Show JSON'}
                </Button>
                <Button
                  variant="secondary"
                  onClick={() =>
                    void downloadFile(`/api/v1/shared/${shareId}/stix?orgId=${activeOrgId}`, `threatshare-${d.report.id}-v${d.version.versionNumber}.stix.json`).catch(
                      (e) => setError((e as Error).message),
                    )
                  }
                >
                  Download
                </Button>
              </div>
            }
          >
            <Row label="Indicator id">
              <span className="font-mono text-xs">{d.version.stixObjectId}</span>
            </Row>
            {showStix && (
              <pre className="mt-3 max-h-112 overflow-auto rounded-md border border-line bg-field p-3 text-xs text-fg-2">
                {JSON.stringify(d.version.stixBundle, null, 2)}
              </pre>
            )}
          </Card>
        </div>

        <div>
          {pub ? (
            <VerificationPanel orgId={activeOrgId} publicationId={pub.id} />
          ) : (
            <Card title="Integrity">
              <p className="text-sm text-muted">
                The publisher has not registered this version in BCBCTI, so there is no TAR to verify against. It is shown
                as <StatusBadge status="not_registered" label="not registered" />.
              </p>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
