import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { randomUUID } from 'node:crypto';
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { parsePattern, validateBundle } from '@threatshare/stix';
import { jcsSha256Hex } from '@threatshare/verifier';
import { buildApp } from '../src/app.js';
import { createTokenVerifier } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { FakeStore } from './fake-repo.js';
import { FakeThreatStore } from './fake-threat-repo.js';
import { FakeSharingStore } from './fake-sharing.js';

const ISSUER = 'https://unit-test.supabase.co/auth/v1';
let key: CryptoKey;
let jwk: JWK;

const tokenFor = (sub: string) =>
  new SignJWT({ role: 'authenticated', email: `${sub.slice(0, 6)}@example.test` })
    .setProtectedHeader({ alg: 'ES256', kid: 'k' })
    .setSubject(sub)
    .setIssuer(ISSUER)
    .setAudience('authenticated')
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(key);

const alice = randomUUID(); // owner, Org A
const anna = randomUUID(); // analyst, Org A
const vera = randomUUID(); // viewer, Org A
const bob = randomUUID(); // owner, Org B

let app: FastifyInstance;
let orgs: FakeStore;
let threats: FakeThreatStore;
let sharing: FakeSharingStore;
let orgA: string;
let orgB: string;

const call = async (method: 'GET' | 'POST', url: string, user: string, payload?: unknown) =>
  app.inject({ method, url, payload: payload as object | undefined, headers: { authorization: `Bearer ${await tokenFor(user)}` } });

const fields = (over: Record<string, unknown> = {}) => ({
  title: 'Synthetic credential phishing domain',
  description: 'Webmail login clone observed in a synthetic exercise.',
  indicatorType: 'domain',
  indicatorValue: 'Login-Example.TEST',
  indicatorCategory: 'malicious-activity',
  confidence: 80,
  severity: 'high',
  tlp: 'green',
  sourceNote: 'Internal: seen in exercise mailbox 3',
  references: ['https://reference.example.test/advisory-1'],
  firstSeenAt: '2026-12-01T08:00:00Z',
  expiresAt: '2027-03-01T00:00:00Z',
  ...over,
});

async function submit(user: string, over: Record<string, unknown> = {}, org = orgA) {
  return call('POST', '/api/v1/threats', user, { orgId: org, ...fields(over) });
}

beforeAll(async () => {
  const kp = await generateKeyPair('ES256', { extractable: true });
  key = kp.privateKey;
  jwk = { ...(await exportJWK(kp.publicKey)), kid: 'k', alg: 'ES256' };
  app = await buildApp(loadConfig({ NODE_ENV: 'test' }), {
    verifier: createTokenVerifier({ issuer: ISSUER, jwks: createLocalJWKSet({ keys: [jwk] }) }),
    repoFactory: (u, r) => orgs.factory()(u, r),
    threatRepoFactory: (u, r) => threats.factory()(u, r),
    publicationRepoFactory: (u, r) => sharing.publicationFactory()(u, r),
    sharingRepoFactory: (u, r) => sharing.sharingFactory()(u, r),
  });
});
afterAll(async () => {
  await app.close();
});

beforeEach(() => {
  orgs = new FakeStore();
  threats = new FakeThreatStore(orgs);
  sharing = new FakeSharingStore(orgs, threats);
  orgA = orgs.addOrg('Org A', 'org-a').id;
  orgB = orgs.addOrg('Org B', 'org-b').id;
  orgs.addMember(orgA, alice, 'owner');
  orgs.addMember(orgA, anna, 'analyst');
  orgs.addMember(orgA, vera, 'viewer');
  orgs.addMember(orgB, bob, 'owner');
});

describe('submission and STIX generation', () => {
  it('analyst submits a synthetic domain; the stored STIX bundle is valid and hashed', async () => {
    const res = await submit(anna);
    expect(res.statusCode).toBe(201);
    const t = res.json().threat;
    expect(t).toMatchObject({ status: 'submitted', currentVersion: 1, indicatorValue: 'login-example.test' });

    const [v1] = threats.versions.get(t.id)!;
    expect(validateBundle(v1!.stixBundleJson).errors).toEqual([]);
    const indicator = v1!.stixBundleJson.objects.find((o) => o.type === 'indicator')!;
    expect(indicator.id).toBe(t.stixIndicatorId);
    expect(parsePattern(indicator.pattern as string)).toEqual({ indicatorType: 'domain', value: 'login-example.test' });
    expect(v1!.contentSha256).toBe(jcsSha256Hex(indicator));
    expect(JSON.stringify(v1!.stixBundleJson)).not.toContain('exercise mailbox'); // source note stays internal
  });

  it.each([
    ['ipv4', '192.0.2.300'],
    ['url', 'javascript:alert(1)'],
    ['sha256', 'not-a-hash'],
    ['domain', 'http://login.example.test/path'],
  ])('rejects an invalid %s', async (indicatorType, indicatorValue) => {
    const res = await submit(anna, { indicatorType, indicatorValue });
    expect(res.statusCode).toBe(400);
    expect(res.json().error.details[0].path).toBe('indicatorValue');
  });

  it('rejects real-looking (non-synthetic) indicators in this deployment', async () => {
    const res = await submit(anna, { indicatorValue: 'login-bank.com' });
    expect(res.statusCode).toBe(422);
    expect(res.json().error.code).toBe('synthetic_data_only');
    expect(threats.writes).toEqual([]);
  });

  it('rejects unknown fields and out-of-range values', async () => {
    expect((await submit(anna, { confidence: 101 })).statusCode).toBe(400);
    expect((await submit(anna, { status: 'approved' })).statusCode).toBe(400);
    expect((await submit(anna, { references: ['javascript:alert(1)'] })).statusCode).toBe(400);
    expect((await submit(anna, { firstSeenAt: '2026-12-05T00:00:00Z', expiresAt: '2026-12-04T00:00:00Z' })).statusCode).toBe(400);
  });

  it('detects exact duplicates within the organization (after normalization)', async () => {
    const first = await submit(anna);
    const dup = await submit(alice, { indicatorValue: 'login-example.test.' });
    expect(dup.statusCode).toBe(409);
    expect(dup.json().error.details.duplicateOf).toBe(first.json().threat.id);
  });

  it('duplicate scope is the organization: another org may report the same indicator', async () => {
    await submit(anna);
    expect((await submit(bob, {}, orgB)).statusCode).toBe(201);
  });

  it('viewer cannot submit or preview', async () => {
    expect((await submit(vera)).statusCode).toBe(403);
    expect((await call('POST', '/api/v1/threats/preview', vera, { orgId: orgA, ...fields() })).statusCode).toBe(403);
  });

  it('preview returns the STIX bundle without storing anything', async () => {
    const res = await call('POST', '/api/v1/threats/preview', anna, { orgId: orgA, ...fields() });
    expect(res.statusCode).toBe(200);
    expect(validateBundle(res.json().stix).valid).toBe(true);
    expect(threats.writes).toEqual([]);
  });
});

describe('feed and isolation', () => {
  it('feed lists the organization’s reports without indicator values or notes', async () => {
    await submit(anna);
    const res = await call('GET', `/api/v1/threats?orgId=${orgA}`, vera);
    expect(res.statusCode).toBe(200);
    const [item] = res.json().threats;
    expect(item.title).toBeTruthy();
    expect(item).not.toHaveProperty('indicatorValue');
    expect(item).not.toHaveProperty('sourceNote');
  });

  it('another organization cannot list, read, review or edit the report', async () => {
    const id = (await submit(anna)).json().threat.id;
    expect((await call('GET', `/api/v1/threats?orgId=${orgA}`, bob)).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/threats/${id}`, bob)).statusCode).toBe(404);
    expect((await call('POST', `/api/v1/threats/${id}/review`, bob, { version: 1, decision: 'approved' })).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/threats/${id}/stix`, bob)).statusCode).toBe(404);
    expect(
      (await call('POST', `/api/v1/threats/${id}/versions`, bob, { ...fields(), expectedVersion: 1, changeReason: 'hijack' })).statusCode,
    ).toBe(404);
    expect(threats.writes).toEqual(['submit']);
  });

  it('TLP:RED is hidden from viewers in feed and detail', async () => {
    const id = (await submit(anna, { tlp: 'red' })).json().threat.id;
    expect((await call('GET', `/api/v1/threats?orgId=${orgA}`, vera)).json().threats).toHaveLength(0);
    expect((await call('GET', `/api/v1/threats/${id}`, vera)).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/threats/${id}`, alice)).statusCode).toBe(200);
  });

  it('viewers see the indicator in detail but not the internal source note', async () => {
    const id = (await submit(anna)).json().threat.id;
    const asViewer = (await call('GET', `/api/v1/threats/${id}`, vera)).json();
    expect(asViewer.threat.indicatorValue).toBe('login-example.test');
    expect(asViewer.threat.sourceNote).toBeNull();
    expect(asViewer.permissions).toMatchObject({ canEdit: false, canReview: false });
    const asOwner = (await call('GET', `/api/v1/threats/${id}`, alice)).json();
    expect(asOwner.threat.sourceNote).toContain('exercise mailbox');
    expect(asOwner.permissions.canReview).toBe(true);
  });

  it('STIX download returns the stored bundle with the STIX media type', async () => {
    const id = (await submit(anna)).json().threat.id;
    const res = await call('GET', `/api/v1/threats/${id}/stix`, vera);
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toContain('application/stix+json');
    expect(validateBundle(JSON.parse(res.body)).valid).toBe(true);
  });
});

describe('review workflow', () => {
  it('an authorized reviewer approves; the author cannot review their own version', async () => {
    const id = (await submit(anna)).json().threat.id;
    const own = await call('POST', `/api/v1/threats/${id}/review`, anna, { version: 1, decision: 'approved' });
    expect(own.statusCode).toBe(403);
    expect((await call('POST', `/api/v1/threats/${id}/review/start`, anna)).statusCode).toBe(403);

    expect((await call('POST', `/api/v1/threats/${id}/review/start`, alice)).json().threat.status).toBe('under_review');
    const ok = await call('POST', `/api/v1/threats/${id}/review`, alice, { version: 1, decision: 'approved', confidenceNote: 'Matches exercise telemetry' });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().threat.status).toBe('approved');
    expect(threats.reviews.get(id)).toHaveLength(1);
  });

  it('viewer cannot review', async () => {
    const id = (await submit(anna)).json().threat.id;
    expect((await call('POST', `/api/v1/threats/${id}/review`, vera, { version: 1, decision: 'approved' })).statusCode).toBe(403);
  });

  it('rejecting requires a reason; rejected and unapproved reports cannot be published', async () => {
    const id = (await submit(anna)).json().threat.id;
    expect((await call('POST', `/api/v1/threats/${id}/publish`, alice)).statusCode).toBe(409); // still submitted
    expect((await call('POST', `/api/v1/threats/${id}/review`, alice, { version: 1, decision: 'rejected' })).statusCode).toBe(400);
    const rej = await call('POST', `/api/v1/threats/${id}/review`, alice, { version: 1, decision: 'rejected', reason: 'Insufficient evidence' });
    expect(rej.json().threat.status).toBe('rejected');
    const pub = await call('POST', `/api/v1/threats/${id}/publish`, alice);
    expect(pub.statusCode).toBe(409);
    expect(pub.json().error.code).toBe('not_publishable');
  });

  it('TLP:RED cannot be published even when approved', async () => {
    const id = (await submit(anna, { tlp: 'red' })).json().threat.id;
    await call('POST', `/api/v1/threats/${id}/review`, alice, { version: 1, decision: 'approved' });
    const pub = await call('POST', `/api/v1/threats/${id}/publish`, alice);
    expect(pub.statusCode).toBe(409);
    expect(pub.json().error.message).toContain('TLP:RED');
  });

  it('an approved report is queued for BCBCTI (202 = queued, not registered)', async () => {
    const id = (await submit(anna)).json().threat.id;
    await call('POST', `/api/v1/threats/${id}/review`, alice, { version: 1, decision: 'approved' });
    const res = await call('POST', `/api/v1/threats/${id}/publish`, alice);
    expect(res.statusCode).toBe(202);
    expect(res.json().publication).toMatchObject({ publicationStatus: 'queued', tarId: null, versionNumber: 1 });
  });

  it('request changes → new version (same STIX id, later modified) → review of the new version', async () => {
    const t = (await submit(anna)).json().threat;
    await call('POST', `/api/v1/threats/${t.id}/review`, alice, { version: 1, decision: 'needs_changes', reason: 'Lower the confidence' });

    expect((await call('POST', `/api/v1/threats/${t.id}/versions`, anna, { ...fields({ confidence: 60 }), expectedVersion: 1 })).statusCode).toBe(400); // reason missing
    expect(
      (await call('POST', `/api/v1/threats/${t.id}/versions`, anna, { ...fields(), expectedVersion: 7, changeReason: 'stale' })).statusCode,
    ).toBe(409);

    const v2 = await call('POST', `/api/v1/threats/${t.id}/versions`, anna, { ...fields({ confidence: 60 }), expectedVersion: 1, changeReason: 'Confidence lowered after review' });
    expect(v2.statusCode).toBe(201);
    expect(v2.json().threat).toMatchObject({ currentVersion: 2, status: 'submitted', confidence: 60, stixIndicatorId: t.stixIndicatorId });

    const [newest, oldest] = threats.versions.get(t.id)!;
    expect(oldest!.versionNumber).toBe(1); // history preserved
    const i1 = oldest!.stixBundleJson.objects.find((o) => o.type === 'indicator')!;
    const i2 = newest!.stixBundleJson.objects.find((o) => o.type === 'indicator')!;
    expect(i2.id).toBe(i1.id);
    expect(i2.created).toBe(i1.created);
    expect(Date.parse(i2.modified as string)).toBeGreaterThan(Date.parse(i1.modified as string));
    expect(newest!.contentSha256).not.toBe(oldest!.contentSha256);

    expect((await call('POST', `/api/v1/threats/${t.id}/review`, alice, { version: 1, decision: 'approved' })).statusCode).toBe(409); // stale
    expect((await call('POST', `/api/v1/threats/${t.id}/review`, alice, { version: 2, decision: 'approved' })).json().threat.status).toBe('approved');
  });
});
