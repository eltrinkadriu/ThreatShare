import { describe, expect, it } from 'vitest';
import {
  buildThreatStix,
  identityIdForOrganization,
  isSyntheticIndicator,
  normalizeIndicator,
  parsePattern,
  TLP_MARKING_IDS,
  uuidv5,
  validateBundle,
} from '../src/index.js';

const publisher = { organizationId: '6b9d1f0e-3c51-4d6f-9a51-2f4b8a1c0d11', name: 'Org A (synthetic)', createdAt: '2026-12-01T10:00:00.000Z' };

const base = {
  publisher,
  title: 'Synthetic phishing domain',
  description: 'Credential phishing page imitating a webmail login (synthetic).',
  indicatorType: 'domain' as const,
  indicatorValue: 'login-example.test',
  indicatorCategory: 'malicious-activity' as const,
  confidence: 80,
  severity: 'high' as const,
  tlp: 'green' as const,
  now: new Date('2026-12-07T12:00:00.000Z'),
};

describe('indicator normalization', () => {
  it.each([
    ['domain', '  Login-Example.TEST. ', 'login-example.test'],
    ['domain', 'bücher.example', 'xn--bcher-kva.example'],
    ['ipv4', ' 192.0.2.10 ', '192.0.2.10'],
    ['url', 'HTTPS://Login-Example.test:443/a?b=1', 'https://login-example.test/a?b=1'],
    ['sha256', 'A'.repeat(64), 'a'.repeat(64)],
  ] as const)('%s %j → %j', (type, raw, expected) => {
    expect(normalizeIndicator(type, raw)).toEqual({ ok: true, value: expected });
  });

  it.each([
    ['domain', 'localhost'],
    ['domain', 'http://evil.test'],
    ['domain', '-bad-.test'],
    ['domain', '192.0.2.1'],
    ['ipv4', '192.0.2.256'],
    ['ipv4', '192.0.2'],
    ['ipv4', '192.000.2.1'],
    ['ipv4', '192.0.2.0/24'],
    ['url', 'ftp://files.example.test/x'],
    ['url', 'https://user:pass@login.example.test/'],
    ['url', 'not a url'],
    ['url', 'javascript:alert(1)'],
    ['sha256', 'abc'],
    ['sha256', 'g'.repeat(64)],
  ] as const)('rejects %s %j', (type, raw) => {
    expect(normalizeIndicator(type, raw).ok).toBe(false);
  });
});

describe('synthetic-data guard', () => {
  it('accepts reserved documentation values', () => {
    expect(isSyntheticIndicator('domain', 'login-example.test')).toBe(true);
    expect(isSyntheticIndicator('domain', 'cdn.example.com')).toBe(true);
    expect(isSyntheticIndicator('ipv4', '203.0.113.7')).toBe(true);
    expect(isSyntheticIndicator('url', 'https://198.51.100.4/x')).toBe(true);
  });
  it('rejects real-looking infrastructure', () => {
    expect(isSyntheticIndicator('domain', 'login-example.com')).toBe(false);
    expect(isSyntheticIndicator('domain', 'notexample.com')).toBe(false);
    expect(isSyntheticIndicator('ipv4', '8.8.8.8')).toBe(false);
    expect(isSyntheticIndicator('url', 'https://bank.com/login')).toBe(false);
  });
});

describe('STIX generation', () => {
  it('produces a valid STIX 2.1 bundle (identity, indicator, report)', () => {
    const s = buildThreatStix(base);
    const result = validateBundle(s.bundle);
    expect(result.errors).toEqual([]);
    expect(s.bundle.objects.map((o) => o.type)).toEqual(['identity', 'indicator', 'report']);
  });

  it('pattern matches the indicator type for every supported type', () => {
    for (const [type, value] of [
      ['domain', 'login-example.test'],
      ['ipv4', '192.0.2.10'],
      ['url', "https://login-example.test/it's"],
      ['sha256', 'b'.repeat(64)],
    ] as const) {
      const v = normalizeIndicator(type, value);
      if (!v.ok) throw new Error(v.error);
      const s = buildThreatStix({ ...base, indicatorType: type, indicatorValue: v.value });
      expect(parsePattern(s.indicator.pattern as string)).toEqual({ indicatorType: type, value: v.value });
      expect(validateBundle(s.bundle).valid).toBe(true);
    }
  });

  it('report references the indicator and publisher identity; markings use the STIX TLP ids', () => {
    const s = buildThreatStix({ ...base, tlp: 'amber' });
    expect(s.report.object_refs).toEqual([s.indicator.id, identityIdForOrganization(publisher.organizationId)]);
    expect(s.indicator.object_marking_refs).toEqual([TLP_MARKING_IDS.amber]);
    expect(s.indicator.created_by_ref).toBe(s.identity.id);
  });

  it('never emits null/undefined and keeps internal fields out', () => {
    const s = buildThreatStix({ ...base, description: '' });
    const json = JSON.stringify(s.bundle);
    expect(json).not.toContain('null');
    expect(s.indicator).not.toHaveProperty('description');
    expect(json).not.toContain('source');
  });

  it('a new version keeps id and created and strictly increases modified', () => {
    const v1 = buildThreatStix(base);
    const v2 = buildThreatStix({
      ...base,
      confidence: 60,
      now: new Date(v1.indicator.modified), // same clock tick
      previous: { indicatorId: v1.indicator.id, reportId: v1.report.id, created: v1.indicator.created, modified: v1.indicator.modified },
    });
    expect(v2.indicator.id).toBe(v1.indicator.id);
    expect(v2.indicator.created).toBe(v1.indicator.created);
    expect(Date.parse(v2.indicator.modified)).toBeGreaterThan(Date.parse(v1.indicator.modified));
    expect(validateBundle(v2.bundle).valid).toBe(true);
  });

  it('identity ids are stable UUIDv5 values per organization', () => {
    expect(identityIdForOrganization(publisher.organizationId)).toBe(identityIdForOrganization(publisher.organizationId));
    expect(uuidv5('x')).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it('rejects invalid confidence and expiry before valid-from', () => {
    expect(() => buildThreatStix({ ...base, confidence: 101 })).toThrow();
    expect(() =>
      buildThreatStix({ ...base, validFrom: new Date('2026-12-07T00:00:00Z'), validUntil: new Date('2026-12-06T00:00:00Z') }),
    ).toThrow();
  });
});

describe('bundle validation catches broken objects', () => {
  const good = () => structuredClone(buildThreatStix(base).bundle);

  it.each([
    ['wrong id type', (b: ReturnType<typeof good>) => (b.objects[1]!.id = 'report--6b9d1f0e-3c51-4d6f-9a51-2f4b8a1c0d11')],
    ['bad timestamp', (b: ReturnType<typeof good>) => (b.objects[1]!.modified = '2026-12-07 12:00')],
    ['pattern/value mismatch', (b: ReturnType<typeof good>) => (b.objects[1]!.pattern = "[ipv4-addr:value = 'not-an-ip']")],
    ['dangling reference', (b: ReturnType<typeof good>) => ((b.objects[2]!.object_refs as string[])[0] = 'indicator--6b9d1f0e-3c51-4d6f-9a51-2f4b8a1c0d11')],
    ['null value', (b: ReturnType<typeof good>) => (b.objects[1]!.name = null)],
    ['unknown marking', (b: ReturnType<typeof good>) => (b.objects[1]!.object_marking_refs = ['marking-definition--6b9d1f0e-3c51-4d6f-9a51-2f4b8a1c0d11'])],
  ])('%s', (_label, mutate) => {
    const b = good();
    mutate(b);
    expect(validateBundle(b).valid).toBe(false);
  });
});
