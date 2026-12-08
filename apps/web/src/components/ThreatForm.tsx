import { useState, type FormEvent } from 'react';
import { api, ApiError, TLP_OPTIONS, type ThreatReport, type Tlp } from '../lib/api';
import { Alert, Button, Field, Input, Select } from './ui';

const TYPES = [
  ['domain', 'Domain', 'login-example.test'],
  ['ipv4', 'IPv4 address', '192.0.2.10'],
  ['url', 'URL', 'https://login-example.test/webmail'],
  ['sha256', 'File hash (SHA-256)', '64 hexadecimal characters'],
] as const;

const CATEGORIES = ['malicious-activity', 'anomalous-activity', 'anonymization', 'compromised', 'attribution', 'benign', 'unknown'];
const SEVERITIES = ['low', 'medium', 'high', 'critical', 'unknown'];

export interface ThreatFormValues {
  title: string;
  description: string;
  indicatorType: 'domain' | 'ipv4' | 'url' | 'sha256';
  indicatorValue: string;
  indicatorCategory: string;
  confidence: number;
  severity: string;
  tlp: Tlp;
  sourceNote: string;
  references: string;
  firstSeenAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

const toLocal = (iso: string | null) => (iso ? iso.slice(0, 16) : '');

export function valuesFromReport(t: ThreatReport): ThreatFormValues {
  return {
    title: t.title,
    description: t.description ?? '',
    indicatorType: t.indicatorType,
    indicatorValue: t.indicatorValue,
    indicatorCategory: t.indicatorCategory,
    confidence: t.confidence,
    severity: t.severity,
    tlp: t.tlp,
    sourceNote: t.sourceNote ?? '',
    references: t.referenceUrls.join('\n'),
    firstSeenAt: toLocal(t.firstSeenAt),
    lastSeenAt: toLocal(t.lastSeenAt),
    expiresAt: toLocal(t.expiresAt),
  };
}

const EMPTY: ThreatFormValues = {
  title: '',
  description: '',
  indicatorType: 'domain',
  indicatorValue: '',
  indicatorCategory: 'malicious-activity',
  confidence: 70,
  severity: 'medium',
  tlp: 'green',
  sourceNote: '',
  references: '',
  firstSeenAt: '',
  lastSeenAt: '',
  expiresAt: '',
};

/** Converts form values to the API body (datetime-local values are interpreted as UTC). */
export function toPayload(v: ThreatFormValues) {
  const date = (s: string) => (s ? `${s.length === 16 ? `${s}:00` : s}Z` : undefined);
  return {
    title: v.title,
    description: v.description,
    indicatorType: v.indicatorType,
    indicatorValue: v.indicatorValue,
    indicatorCategory: v.indicatorCategory,
    confidence: Number(v.confidence),
    severity: v.severity,
    tlp: v.tlp,
    sourceNote: v.sourceNote,
    references: v.references
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean),
    firstSeenAt: date(v.firstSeenAt),
    lastSeenAt: date(v.lastSeenAt),
    expiresAt: date(v.expiresAt),
  };
}

interface Props {
  orgId: string;
  initial?: ThreatFormValues;
  submitLabel: string;
  /** Extra field for corrections. */
  requireReason?: boolean;
  onSubmit: (payload: ReturnType<typeof toPayload>, reason: string) => Promise<void>;
}

export function ThreatForm({ orgId, initial, submitLabel, requireReason, onSubmit }: Props) {
  const [v, setV] = useState<ThreatFormValues>(initial ?? EMPTY);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [preview, setPreview] = useState<{ normalizedValue: string; duplicateOf: string | null; stix: unknown } | null>(null);

  const set = <K extends keyof ThreatFormValues>(k: K, value: ThreatFormValues[K]) => {
    setV((old) => ({ ...old, [k]: value }));
    setPreview(null);
  };

  function handleError(err: unknown) {
    if (err instanceof ApiError && Array.isArray(err.details)) {
      setFieldErrors(Object.fromEntries(err.details.map((d) => [d.path, d.message])));
    }
    setError((err as Error).message);
  }

  async function runPreview() {
    setError(null);
    setFieldErrors({});
    try {
      setPreview(await api('POST', '/api/v1/threats/preview', { orgId, ...toPayload(v) }));
    } catch (err) {
      handleError(err);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      await onSubmit(toPayload(v), reason);
    } catch (err) {
      handleError(err);
    } finally {
      setBusy(false);
    }
  }

  const typeInfo = TYPES.find((t) => t[0] === v.indicatorType)!;

  return (
    <form onSubmit={submit} className="space-y-5" noValidate>
      <Alert tone="info">
        Use synthetic indicators only (reserved <code>.test</code> / <code>.example</code> domains, documentation IPs
        192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). The title, description and indicator become part of the STIX
        object; keep sensitive incident details in the internal note.
      </Alert>

      <Field label="Title" error={fieldErrors.title}>
        <Input value={v.title} onChange={(e) => set('title', e.target.value)} maxLength={200} required />
      </Field>

      <div className="grid gap-4 sm:grid-cols-[12rem_1fr]">
        <Field label="Indicator type">
          <Select value={v.indicatorType} onChange={(e) => set('indicatorType', e.target.value as ThreatFormValues['indicatorType'])}>
            {TYPES.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Indicator value" hint={`e.g. ${typeInfo[2]}`} error={fieldErrors.indicatorValue}>
          <Input value={v.indicatorValue} onChange={(e) => set('indicatorValue', e.target.value)} maxLength={2048} spellCheck={false} required />
        </Field>
      </div>

      <Field label="Description (shared in STIX)" error={fieldErrors.description}>
        <textarea
          className="min-h-24 w-full rounded-lg border border-line-strong bg-field px-3 py-1.5 text-sm text-fg focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none"
          value={v.description}
          onChange={(e) => set('description', e.target.value)}
          maxLength={5000}
        />
      </Field>

      <div className="grid gap-4 sm:grid-cols-4">
        <Field label="Category">
          <Select value={v.indicatorCategory} onChange={(e) => set('indicatorCategory', e.target.value)}>
            {CATEGORIES.map((c) => (
              <option key={c}>{c}</option>
            ))}
          </Select>
        </Field>
        <Field label="Severity">
          <Select value={v.severity} onChange={(e) => set('severity', e.target.value)}>
            {SEVERITIES.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </Select>
        </Field>
        <Field label={`Confidence: ${v.confidence}`} hint="Analyst assessment, 0–100" error={fieldErrors.confidence}>
          <input type="range" min={0} max={100} value={v.confidence} onChange={(e) => set('confidence', Number(e.target.value))} className="w-full" />
        </Field>
        <Field label="TLP marking" hint={TLP_OPTIONS.find((t) => t.value === v.tlp)?.hint}>
          <Select value={v.tlp} onChange={(e) => set('tlp', e.target.value as Tlp)}>
            {TLP_OPTIONS.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </Select>
        </Field>
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <Field label="First seen (UTC)" error={fieldErrors.firstSeenAt}>
          <Input type="datetime-local" value={v.firstSeenAt} onChange={(e) => set('firstSeenAt', e.target.value)} />
        </Field>
        <Field label="Last seen (UTC)" error={fieldErrors.lastSeenAt}>
          <Input type="datetime-local" value={v.lastSeenAt} onChange={(e) => set('lastSeenAt', e.target.value)} />
        </Field>
        <Field label="Expires (UTC)" error={fieldErrors.expiresAt}>
          <Input type="datetime-local" value={v.expiresAt} onChange={(e) => set('expiresAt', e.target.value)} />
        </Field>
      </div>

      <Field label="Internal source / observation note (never shared in STIX)" error={fieldErrors.sourceNote}>
        <Input value={v.sourceNote} onChange={(e) => set('sourceNote', e.target.value)} maxLength={2000} />
      </Field>

      <Field label="References (one URL per line; never fetched by ThreatShare)" error={fieldErrors.references ?? fieldErrors['references.0']}>
        <textarea
          className="min-h-16 w-full rounded-lg border border-line-strong bg-field px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none"
          value={v.references}
          onChange={(e) => set('references', e.target.value)}
        />
      </Field>

      {requireReason && (
        <Field label="Reason for this change (required)" error={fieldErrors.changeReason}>
          <Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} required />
        </Field>
      )}

      {error && <Alert>{error}</Alert>}

      {preview && (
        <div className="space-y-2">
          {preview.duplicateOf && <Alert>Your organization already has a live report for this indicator.</Alert>}
          <div className="text-xs text-muted">
            Normalized value: <span className="font-mono text-fg">{preview.normalizedValue}</span>
          </div>
          <pre className="max-h-96 overflow-auto rounded-md border border-line bg-field p-3 text-xs text-fg-2">
            {JSON.stringify(preview.stix, null, 2)}
          </pre>
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" onClick={() => void runPreview()} disabled={!v.title || !v.indicatorValue}>
          Preview STIX
        </Button>
        <Button type="submit" disabled={busy || !v.title || !v.indicatorValue || (requireReason && reason.trim().length < 3)}>
          {busy ? 'Saving…' : submitLabel}
        </Button>
      </div>
    </form>
  );
}

export async function submitNewThreat(orgId: string, payload: ReturnType<typeof toPayload>) {
  return api<{ threat: ThreatReport }>('POST', '/api/v1/threats', { orgId, ...payload });
}
