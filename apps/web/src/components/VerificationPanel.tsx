import { useCallback, useEffect, useState } from 'react';
import {
  api,
  PUBLICATION_LABEL,
  VERIFICATION_LABEL,
  type OrgPublication,
  type Verification,
  type VerificationSource,
  type VerificationStatus,
} from '../lib/api';
import { Alert, Button, Card, StatusBadge } from './ui';

const fmt = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : '—');

function Mono({ children }: { children: React.ReactNode }) {
  return <span className="font-mono text-xs break-all">{children}</span>;
}

function KV({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[8.5rem_1fr] gap-3 py-1 text-sm">
      <dt className="text-subtle">{label}</dt>
      <dd className="min-w-0 text-fg">{children}</dd>
    </div>
  );
}

const SOURCE_LABEL: Record<VerificationSource, string> = {
  threatshare: 'ThreatShare stored version',
  bcbcti: 'Copy served by BCBCTI',
  provided: 'Provided copy (tamper demo)',
};

/** The result of one verification: status, exact TAR/version, timestamp and both checks. */
export function VerificationResultView({ v }: { v: Verification }) {
  const tone = v.status === 'verified' ? 'success' : v.status === 'mismatch' ? 'error' : 'info';
  const yes = (b?: boolean) => (b === undefined ? '—' : b ? 'match' : 'DIFFERENT');
  return (
    <div className="space-y-2">
      <Alert tone={tone}>
        <strong>{VERIFICATION_LABEL[v.status]}</strong> — {v.message}
      </Alert>
      <dl>
        <KV label="Checked">{SOURCE_LABEL[v.source]}</KV>
        <KV label="STIX object">{v.stixObjectId ? <Mono>{v.stixObjectId}</Mono> : '—'}</KV>
        <KV label="TAR">{v.tarId ? <Mono>{v.tarId}</Mono> : '—'}</KV>
        <KV label="TAR version">{v.tarVersion || '—'}</KV>
        <KV label="Verified at">{fmt(v.verifiedAt)}</KV>
        <KV label="1 · TAR payload">
          {yes(v.checks.tarChecksumMatch)}
          {v.checks.onChainChecksum && (
            <div className="text-subtle">
              on-chain <Mono>{v.checks.onChainChecksum}</Mono>
              <br />
              payload <Mono>{v.checks.tarPayloadChecksum}</Mono>
            </div>
          )}
        </KV>
        <KV label="2 · STIX object">
          {yes(v.checks.artifactHashMatch)}
          {v.checks.artifactHash && (
            <div className="text-subtle">
              registered <Mono>{v.checks.artifactHash}</Mono>
              <br />
              this copy <Mono>{v.checks.objectHash}</Mono>
            </div>
          )}
        </KV>
      </dl>
      <p className="text-xs text-subtle">
        Verification proves this copy matches the version that was registered. It does not prove the intelligence is true.
      </p>
    </div>
  );
}

/**
 * Publication state, TAR metadata and the verification actions for one publication, in the
 * explicit organization context `orgId` (publisher or recipient).
 */
export function VerificationPanel({ orgId, publicationId, showTamper = true }: { orgId: string; publicationId: string; showTamper?: boolean }) {
  const [d, setD] = useState<OrgPublication | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Verification | null>(null);
  const [tamperText, setTamperText] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setD(await api<OrgPublication>('GET', `/api/v1/publications/${publicationId}?orgId=${orgId}`));
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [orgId, publicationId]);

  useEffect(() => {
    void load();
  }, [load]);

  // Poll while BCBCTI registration is in progress (the API never blocks on it).
  const inFlight = d?.publication.publicationStatus === 'queued' || d?.publication.publicationStatus === 'submitted';
  useEffect(() => {
    if (!inFlight) return;
    const t = setInterval(() => void load(), 3000);
    return () => clearInterval(t);
  }, [inFlight, load]);

  async function verify(source: VerificationSource, object?: Record<string, unknown>) {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ verification: Verification }>('POST', `/api/v1/publications/${publicationId}/verify`, {
        orgId,
        source,
        ...(object ? { object } : {}),
      });
      setResult(r.verification);
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function startTamper(mutate: (o: Record<string, unknown>) => void) {
    if (!d?.stixObject) return;
    const copy = structuredClone(d.stixObject);
    mutate(copy);
    setTamperText(JSON.stringify(copy, null, 2));
  }

  function verifyTampered() {
    try {
      const parsed = JSON.parse(tamperText ?? '');
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('a JSON object is required');
      void verify('provided', parsed as Record<string, unknown>);
    } catch (e) {
      setError(`Invalid JSON: ${(e as Error).message}`);
    }
  }

  if (!d) return error ? <Alert>{error}</Alert> : <p className="text-sm text-muted">Loading publication…</p>;
  const p = d.publication;
  const registered = p.publicationStatus === 'registered';

  return (
    <div className="space-y-4">
      <Card
        title="BCBCTI publication"
        actions={<StatusBadge status={p.publicationStatus} label={PUBLICATION_LABEL[p.publicationStatus]} />}
      >
        <dl>
          <KV label="Report">
            {d.title} · v{p.versionNumber} · {d.publisherName}
            {d.origin === 'shared' && <span className="ml-2 text-xs text-subtle">(shared with your organization)</span>}
          </KV>
          <KV label="STIX object">
            <Mono>{p.stixObjectId}</Mono>
            <div className="text-xs text-subtle">version (modified) {p.stixObjectVersion}</div>
          </KV>
          <KV label="TAXII status id">{p.taxiiStatusId ? <Mono>{p.taxiiStatusId}</Mono> : '—'}</KV>
          <KV label="TAR id">{p.tarId ? <Mono>{p.tarId}</Mono> : '—'}</KV>
          <KV label="TAR version">{p.tarVersion ?? '—'}</KV>
          <KV label="Receipt">{p.receiptId ? <Mono>{p.receiptId}</Mono> : '—'}</KV>
          <KV label="Submitted">{fmt(p.submittedAt)}</KV>
          <KV label="Registered">{fmt(p.registeredAt)}</KV>
          {p.errorMessage && (
            <KV label="Last error">
              <span className="text-danger">
                {p.errorCode}: {p.errorMessage}
              </span>
            </KV>
          )}
        </dl>
        {inFlight && (
          <p className="mt-2 text-xs text-warn">
            BCBCTI accepted the object (HTTP 202) and is registering it. This page refreshes automatically.
          </p>
        )}
        {registered && (
          <p className="mt-2 text-xs text-subtle">
            A TAR id means registration metadata was received. Integrity is only shown as verified after the checks below.
          </p>
        )}
      </Card>

      <Card title="Integrity verification">
        <div className="flex flex-wrap gap-2">
          <Button disabled={busy} onClick={() => void verify('threatshare')}>
            Verify stored copy
          </Button>
          <Button variant="secondary" disabled={busy || !registered} onClick={() => void verify('bcbcti')}>
            Verify BCBCTI copy
          </Button>
        </div>
        <p className="mt-2 text-xs text-subtle">
          Checks (1) the TAR payload from the Registry API against the checksum committed on-chain and (2) SHA-256 of the
          canonical STIX object against the registered artifact hash.
        </p>
        {busy && <p className="mt-3 text-sm text-muted">Checking Registry API and chain…</p>}
        {error && <div className="mt-3"><Alert>{error}</Alert></div>}
        {result && (
          <div className="mt-4">
            <VerificationResultView v={result} />
          </div>
        )}
      </Card>

      {showTamper && registered && d.stixObject && (
        <Card title="Controlled tamper demonstration">
          <p className="text-sm text-muted">
            Modify a <strong>local copy</strong> of the registered object in your browser and verify it. Nothing is
            published or stored except the verification result.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => startTamper((o) => (o.confidence = Number(o.confidence ?? 0) === 100 ? 99 : Number(o.confidence ?? 0) + 1))}>
              Change confidence by 1
            </Button>
            <Button
              variant="secondary"
              onClick={() => startTamper((o) => (o.pattern = String(o.pattern ?? '').replace(/'([^']*)'\]$/, "'tampered-$1']")))}
            >
              Alter the indicator pattern
            </Button>
            <Button variant="secondary" onClick={() => startTamper(() => undefined)}>
              Edit unchanged copy
            </Button>
          </div>
          {tamperText !== null && (
            <div className="mt-3 space-y-2">
              <textarea
                aria-label="Local STIX copy"
                className="h-64 w-full rounded-lg border border-line-strong bg-field p-3 font-mono text-xs text-fg"
                value={tamperText}
                onChange={(e) => setTamperText(e.target.value)}
                spellCheck={false}
              />
              <Button variant="danger" disabled={busy} onClick={verifyTampered}>
                Verify this local copy
              </Button>
            </div>
          )}
        </Card>
      )}

      <Card title="History">
        <ol className="space-y-2 text-sm">
          {[
            ...d.events.map((e) => ({ at: e.createdAt, key: e.id, node: <><StatusBadge status={e.event === 'registered' ? 'registered' : e.event === 'failed' ? 'failed' : 'pending'} label={e.event} /> <span className="text-xs text-subtle">{String(e.detail.code ?? e.detail.taxii_status_id ?? e.detail.via ?? '')}</span></> })),
            ...d.verifications.map((v) => ({
              at: v.verifiedAt,
              key: v.id,
              node: (
                <>
                  <StatusBadge status={v.status} label={`verification: ${VERIFICATION_LABEL[v.status as VerificationStatus]}`} />{' '}
                  <span className="text-xs text-subtle">{SOURCE_LABEL[v.source]}</span>
                </>
              ),
            })),
          ]
            .sort((a, b) => b.at.localeCompare(a.at))
            .map((x) => (
              <li key={x.key} className="flex flex-wrap items-center justify-between gap-2">
                <span>{x.node}</span>
                <span className="text-xs text-subtle">{fmt(x.at)}</span>
              </li>
            ))}
        </ol>
        {d.events.length + d.verifications.length === 0 && <p className="text-sm text-subtle">No history yet.</p>}
      </Card>
    </div>
  );
}
