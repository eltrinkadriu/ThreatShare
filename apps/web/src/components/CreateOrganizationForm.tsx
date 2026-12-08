import { useState, type FormEvent } from 'react';
import { api, ApiError, type Organization } from '../lib/api';
import { Alert, Button, Field, Input, Select } from './ui';

const TYPES = [
  ['mssp', 'Managed security service provider'],
  ['software_company', 'Software company'],
  ['cert', 'CERT / CSIRT'],
  ['university', 'University'],
  ['other', 'Other'],
] as const;

const toSlug = (s: string) =>
  s
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);

export function CreateOrganizationForm({ onCreated }: { onCreated: (org: Organization) => void }) {
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [type, setType] = useState<string>('mssp');
  const [description, setDescription] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const effectiveSlug = slugTouched ? slug : toSlug(name);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      const res = await api<{ organization: Organization }>('POST', '/api/v1/organizations', {
        name: name.trim(),
        slug: effectiveSlug,
        organizationType: type,
        ...(description.trim() ? { description: description.trim() } : {}),
      });
      onCreated(res.organization);
    } catch (err) {
      if (err instanceof ApiError && err.details) {
        setFieldErrors(Object.fromEntries(err.details.map((d) => [d.path, d.message])));
      }
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <Field label="Organization name" error={fieldErrors.name}>
        <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} required />
      </Field>
      <Field label="URL name" hint="Lowercase letters, digits and hyphens" error={fieldErrors.slug}>
        <Input
          value={effectiveSlug}
          onChange={(e) => {
            setSlugTouched(true);
            setSlug(e.target.value.toLowerCase());
          }}
          maxLength={48}
          required
        />
      </Field>
      <Field label="Type">
        <Select value={type} onChange={(e) => setType(e.target.value)}>
          {TYPES.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Description (optional)" error={fieldErrors.description}>
        <Input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
      </Field>
      {error && <Alert>{error}</Alert>}
      <Button type="submit" disabled={busy || name.trim().length < 2 || effectiveSlug.length < 2}>
        {busy ? 'Creating…' : 'Create organization'}
      </Button>
    </form>
  );
}
