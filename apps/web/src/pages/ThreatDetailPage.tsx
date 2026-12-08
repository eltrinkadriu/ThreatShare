import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { api, downloadFile, PUBLICATION_LABEL, type GroupSummary, type ThreatDetail } from '../lib/api';
import { VerificationPanel } from '../components/VerificationPanel';
import { ThreatForm, valuesFromReport } from '../components/ThreatForm';
import { Alert, Button, Card, Field, Input, Select, StatusBadge } from '../components/ui';

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-3 py-1.5 text-sm">
      <dt className="text-subtle">{label}</dt>
      <dd className="min-w-0 wrap-break-word text-fg">{children}</dd>
    </div>
  );
}

const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

export function ThreatDetailPage() {
  const { threatId } = useParams();
  const [d, setD] = useState<ThreatDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [showStix, setShowStix] = useState(false);

  const load = useCallback(async () => {
    try {
      setD(await api<ThreatDetail>('GET', `/api/v1/threats/${threatId}`));
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [threatId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function downloadStix() {
    try {
      await downloadFile(`/api/v1/threats/${threatId}/stix`, `threatshare-${threatId}-v${d?.threat.currentVersion}.stix.json`);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  // Refresh while a publication is in flight so the status badge follows BCBCTI.
  const inFlight = d?.publications.some((p) => p.publicationStatus === 'queued' || p.publicationStatus === 'submitted');
  useEffect(() => {
    if (!inFlight) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [inFlight, load]);

  if (error && !d) return <Alert>{error}</Alert>;
  if (!d) return <p className="text-sm text-muted">Loading…</p>;
  const t = d.threat;

  return (
    <div className="space-y-6">
      <div>
        <Link to="/threats" className="text-xs text-subtle hover:text-fg-2">
          ← Feed
        </Link>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">{t.title}</h1>
          <StatusBadge status={t.status} label={t.status.replace('_', ' ')} />
          <span className="rounded-md bg-active px-2 py-0.5 text-xs text-fg-2">{t.tlpLabel}</span>
          <span className="text-xs text-subtle">version {t.currentVersion}</span>
        </div>
      </div>

      {error && <Alert>{error}</Alert>}
      {t.status === 'revoked' && (
        <Alert>
          Revoked on {fmt(t.revokedAt)}: {t.revokedReason}. All versions and publications are kept for history.
        </Alert>
      )}

      {editing ? (
        <Card title={t.status === 'published' ? `Correction → creates version ${t.currentVersion + 1} (needs review, then re-publish)` : `Edit → creates version ${t.currentVersion + 1}`} actions={<Button variant="secondary" onClick={() => setEditing(false)}>Cancel</Button>}>
          <ThreatForm
            orgId={t.publisherOrganizationId}
            initial={valuesFromReport(t)}
            submitLabel="Save new version"
            requireReason
            onSubmit={async (payload, reason) => {
              await api('POST', `/api/v1/threats/${t.id}/versions`, { ...payload, expectedVersion: t.currentVersion, changeReason: reason });
              setEditing(false);
              await load();
            }}
          />
        </Card>
      ) : (
        <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
          <div className="space-y-6">
            <Card title="Report">
              <dl>
                <Row label="Indicator">
                  <span className="font-mono">{t.indicatorValue}</span> <span className="text-xs text-subtle">({t.indicatorType})</span>
                </Row>
                <Row label="Category">{t.indicatorCategory}</Row>
                <Row label="Severity">{t.severity}</Row>
                <Row label="Confidence">{t.confidence} / 100 (analyst assessment)</Row>
                <Row label="First / last seen">
                  {fmt(t.firstSeenAt)} / {fmt(t.lastSeenAt)}
                </Row>
                <Row label="Expires">{fmt(t.expiresAt)}</Row>
                <Row label="Description">
                  <span className="whitespace-pre-wrap">{t.description || '—'}</span>
                </Row>
                {d.permissions.canSeeSourceNote && <Row label="Internal note">{t.sourceNote || '—'}</Row>}
                <Row label="References">
                  {t.referenceUrls.length
                    ? t.referenceUrls.map((u) => (
                        <div key={u} className="font-mono text-xs">
                          {u}
                        </div>
                      ))
                    : '—'}
                </Row>
              </dl>
              <p className="mt-3 text-xs text-subtle">
                Reference URLs are shown as text and are never opened or fetched by ThreatShare.
              </p>
            </Card>

            <Card
              title="STIX 2.1"
              actions={
                <div className="flex gap-2">
                  <Button variant="secondary" onClick={() => setShowStix((s) => !s)}>
                    {showStix ? 'Hide JSON' : 'Show JSON'}
                  </Button>
                  <Button variant="secondary" onClick={() => void downloadStix()}>
                    Download
                  </Button>
                </div>
              }
            >
              <dl>
                <Row label="Indicator id">
                  <span className="font-mono text-xs">{t.stixIndicatorId}</span>
                </Row>
                <Row label="Report id">
                  <span className="font-mono text-xs">{t.stixReportId}</span>
                </Row>
                <Row label="Local SHA-256">
                  <span className="font-mono text-xs">{d.currentVersion?.contentSha256}</span>
                </Row>
              </dl>
              <p className="mt-2 text-xs text-subtle">
                The local digest is for diagnostics only. It is not a blockchain verification.
              </p>
              {showStix && (
                <pre className="mt-3 max-h-112 overflow-auto rounded-md border border-line bg-field p-3 text-xs text-fg-2">
                  {JSON.stringify(d.currentVersion?.stixBundleJson, null, 2)}
                </pre>
              )}
            </Card>

            {d.publications[0] && (
              <VerificationPanel
                key={d.publications[0].id + d.publications[0].publicationStatus}
                orgId={t.publisherOrganizationId}
                publicationId={d.publications[0].id}
              />
            )}
            {d.publications.length > 1 && (
              <Card title="Earlier publication attempts">
                <ul className="space-y-1 text-sm">
                  {d.publications.slice(1).map((p) => (
                    <li key={p.id} className="flex justify-between gap-2">
                      <span>
                        v{p.versionNumber} <StatusBadge status={p.publicationStatus} label={PUBLICATION_LABEL[p.publicationStatus]} />{' '}
                        <span className="text-xs text-subtle">{p.errorMessage ?? p.tarId ?? ''}</span>
                      </span>
                      <span className="text-xs text-subtle">{fmt(p.createdAt)}</span>
                    </li>
                  ))}
                </ul>
              </Card>
            )}
          </div>

          <div className="space-y-6">
            <Actions d={d} onChanged={load} onEdit={() => setEditing(true)} />
            <Sharing d={d} onChanged={load} />

            <Card title="Version history">
              <ol className="space-y-3">
                {d.versions.map((v) => (
                  <li key={v.id} className="text-sm">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-fg">v{v.versionNumber}</span>
                      <span className="text-xs text-subtle">{fmt(v.createdAt)}</span>
                    </div>
                    <div className="text-xs text-muted">{v.changeReason ?? 'Initial submission'}</div>
                    <div className="truncate font-mono text-[10px] text-faint">{v.contentSha256}</div>
                  </li>
                ))}
              </ol>
            </Card>

            <Card title="Reviews">
              {d.reviews.length === 0 ? (
                <p className="text-sm text-subtle">No review decisions yet.</p>
              ) : (
                <ol className="space-y-3">
                  {d.reviews.map((r) => {
                    const v = d.versions.find((x) => x.id === r.threatVersionId);
                    return (
                      <li key={r.id} className="text-sm">
                        <div className="flex items-center justify-between">
                          <StatusBadge status={r.decision === 'needs_changes' ? 'pending' : r.decision} label={r.decision.replace('_', ' ')} />
                          <span className="text-xs text-subtle">
                            v{v?.versionNumber} · {fmt(r.createdAt)}
                          </span>
                        </div>
                        {r.reason && <div className="mt-1 text-xs text-fg-2">{r.reason}</div>}
                        {r.confidenceNote && <div className="mt-1 text-xs text-muted">Confidence: {r.confidenceNote}</div>}
                      </li>
                    );
                  })}
                </ol>
              )}
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}

function Actions({ d, onChanged, onEdit }: { d: ThreatDetail; onChanged: () => Promise<void>; onEdit: () => void }) {
  const t = d.threat;
  const { me } = useAuth();
  const [decision, setDecision] = useState<'approved' | 'rejected' | 'needs_changes'>('approved');
  const [reason, setReason] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState('');

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    setInfo(null);
    try {
      await fn();
      await onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const p = d.permissions;
  const youWrote =
    d.currentVersion?.createdBy === me?.user.id && (t.status === 'submitted' || t.status === 'under_review');

  return (
    <Card title="Actions">
      <div className="space-y-4">
        {p.canEdit && (
          <Button variant="secondary" onClick={onEdit} className="w-full">
            Edit (new version)
          </Button>
        )}
        {p.canStartReview && (
          <Button variant="secondary" disabled={busy} className="w-full" onClick={() => void run(() => api('POST', `/api/v1/threats/${t.id}/review/start`))}>
            Start review
          </Button>
        )}
        {youWrote && <p className="text-xs text-muted">You wrote this version, so another member has to review it.</p>}

        {p.canReview && (
          <div className="space-y-3 border-t border-line pt-4">
            <Field label={`Decision on version ${t.currentVersion}`}>
              <Select value={decision} onChange={(e) => setDecision(e.target.value as typeof decision)}>
                <option value="approved">Approve</option>
                <option value="needs_changes">Request changes</option>
                <option value="rejected">Reject</option>
              </Select>
            </Field>
            {decision !== 'approved' && (
              <Field label="Reason (required)">
                <Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />
              </Field>
            )}
            <Field label="Confidence note (optional)" hint="Why the stated confidence is reasonable">
              <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
            </Field>
            <Button
              className="w-full"
              variant={decision === 'rejected' ? 'danger' : 'primary'}
              disabled={busy || (decision !== 'approved' && reason.trim().length < 3)}
              onClick={() =>
                void run(() =>
                  api('POST', `/api/v1/threats/${t.id}/review`, {
                    version: t.currentVersion,
                    decision,
                    ...(reason.trim() ? { reason: reason.trim() } : {}),
                    ...(note.trim() ? { confidenceNote: note.trim() } : {}),
                  }),
                )
              }
            >
              Submit decision
            </Button>
          </div>
        )}

        <div className="border-t border-line pt-4">
          <Button
            className="w-full"
            disabled={busy || !p.canPublish}
            onClick={() =>
              void run(async () => {
                await api('POST', `/api/v1/threats/${t.id}/publish`);
                setInfo('Queued. ThreatShare submits it to BCBCTI over TAXII 2.1 and tracks registration below.');
              })
            }
          >
            {d.publications.some((p) => p.publicationStatus === 'failed') && !d.publications.some((p) => p.versionNumber === t.currentVersion && p.publicationStatus !== 'failed')
              ? 'Retry publication'
              : 'Publish to BCBCTI'}
          </Button>
          {d.publishBlockers.length > 0 && (
            <ul className="mt-2 list-disc pl-4 text-xs text-muted">
              {d.publishBlockers.map((b) => (
                <li key={b}>{b}</li>
              ))}
            </ul>
          )}
        </div>

        {p.canRevoke && (
          <div className="space-y-2 border-t border-line pt-4">
            <Field label="Revoke report" hint="Marks the report revoked for everyone it was shared with. History is kept.">
              <Input value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} placeholder="Reason (required)" maxLength={1000} />
            </Field>
            <Button
              variant="danger"
              className="w-full"
              disabled={busy || revokeReason.trim().length < 3}
              onClick={() => void run(() => api('POST', `/api/v1/threats/${t.id}/revoke`, { reason: revokeReason.trim() }))}
            >
              Revoke
            </Button>
          </div>
        )}

        {error && <Alert>{error}</Alert>}
        {info && <Alert tone="info">{info}</Alert>}
      </div>
    </Card>
  );
}

function Sharing({ d, onChanged }: { d: ThreatDetail; onChanged: () => Promise<void> }) {
  const t = d.threat;
  const [groups, setGroups] = useState<GroupSummary[]>([]);
  const [groupId, setGroupId] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<{ groups: GroupSummary[] }>('GET', `/api/v1/sharing-groups?orgId=${t.publisherOrganizationId}`)
      .then((r) => setGroups(r.groups.filter((g) => g.myStatus === 'active')))
      .catch(() => setGroups([]));
  }, [t.publisherOrganizationId]);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const live = d.shares.filter((s) => !s.revokedAt);
  const versionOf = (id: string) => d.versions.find((v) => v.id === id)?.versionNumber;

  return (
    <Card title="Sharing">
      <div className="space-y-4">
        {d.shares.length === 0 ? (
          <p className="text-sm text-subtle">Not shared with any group.</p>
        ) : (
          <ul className="space-y-3 text-sm">
            {d.shares.map((s) => (
              <li key={s.id}>
                <div className="flex items-center justify-between gap-2">
                  <span>
                    {s.groupName} <span className="text-xs text-subtle">v{versionOf(s.threatVersionId)}</span>
                  </span>
                  <StatusBadge status={s.revokedAt ? 'revoked' : 'approved'} label={s.revokedAt ? 'revoked' : 'shared'} />
                </div>
                <div className="text-xs text-subtle">
                  {fmt(s.sharedAt)}
                  {s.revokedAt && ` · revoked ${fmt(s.revokedAt)}: ${s.revokeReason}`}
                </div>
              </li>
            ))}
          </ul>
        )}

        {d.permissions.canShare && (
          <div className="space-y-2 border-t border-line pt-4">
            <Field label={`Share version ${t.currentVersion} with a group`} hint="Group members see this exact version, never your internal note.">
              <Select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                <option value="">Select a group…</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </Select>
            </Field>
            {groups.length === 0 && <p className="text-xs text-subtle">Your organization is not in any sharing group yet.</p>}
            <Button className="w-full" disabled={busy || !groupId} onClick={() => void run(() => api('POST', `/api/v1/threats/${t.id}/shares`, { groupId }))}>
              Share
            </Button>
          </div>
        )}
        {!d.permissions.canShare && d.shareBlockers.length > 0 && (
          <ul className="list-disc pl-4 text-xs text-muted">
            {d.shareBlockers.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        )}

        {d.permissions.canShare && live.length > 0 && (
          <div className="space-y-2 border-t border-line pt-4">
            <Field label="Revoke a share" hint="Blocks future access for that group. Copies already downloaded cannot be recalled.">
              <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (required)" maxLength={1000} />
            </Field>
            <div className="flex flex-wrap gap-2">
              {live.map((s) => (
                <Button
                  key={s.id}
                  variant="danger"
                  disabled={busy || reason.trim().length < 3}
                  onClick={() => void run(() => api('DELETE', `/api/v1/threats/${t.id}/shares/${s.id}`, { reason: reason.trim() }))}
                >
                  Revoke “{s.groupName}”
                </Button>
              ))}
            </div>
          </div>
        )}
        {error && <Alert>{error}</Alert>}
      </div>
    </Card>
  );
}
