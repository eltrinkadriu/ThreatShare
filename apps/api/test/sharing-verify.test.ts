import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { randomUUID } from 'node:crypto';
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { jcsSha256Hex, type VerificationInput, type VerificationResult } from '@threatshare/verifier';
import { buildApp } from '../src/app.js';
import { createTokenVerifier } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { FakeStore } from './fake-repo.js';
import { FakeThreatStore } from './fake-threat-repo.js';
import { FakeSharingStore } from './fake-sharing.js';

const ISSUER = 'https://unit-test.supabase.co/auth/v1';
const TAR = 'urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512';
let key: CryptoKey;

const tokenFor = (sub: string) =>
  new SignJWT({ role: 'authenticated' })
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
const ben = randomUUID(); // viewer, Org B
const carol = randomUUID(); // owner, Org C

let app: FastifyInstance;
let orgs: FakeStore;
let threats: FakeThreatStore;
let sharing: FakeSharingStore;
let orgA: string;
let orgB: string;
let orgC: string;

/** Fake on-chain state: tarId:version → SHA-256(JCS(object)) registered. */
const registered = new Map<string, string>();
let chainDown = false;
async function fakeVerify(i: VerificationInput): Promise<VerificationResult> {
  const base = { stixObjectId: i.stixObject.id as string, tarId: i.tarId, tarVersion: i.tarVersion, verifiedAt: new Date().toISOString() };
  if (chainDown) return { ...base, status: 'unavailable', message: 'Chain read failed', checks: {} };
  const want = registered.get(`${i.tarId}:${i.tarVersion}`);
  if (!want) return { ...base, status: 'not_registered', message: 'unknown TAR', checks: {} };
  const got = jcsSha256Hex(i.stixObject);
  return got === want
    ? { ...base, status: 'verified', message: 'matches', checks: { objectHash: got, artifactHash: want, tarChecksumMatch: true, artifactHashMatch: true } }
    : { ...base, status: 'mismatch', message: 'differs', checks: { objectHash: got, artifactHash: want, tarChecksumMatch: true, artifactHashMatch: false } };
}

const call = async (method: 'GET' | 'POST' | 'DELETE', url: string, user: string, payload?: unknown) =>
  app.inject({ method, url, payload: payload as object | undefined, headers: { authorization: `Bearer ${await tokenFor(user)}` } });

const fields = (over: Record<string, unknown> = {}) => ({
  orgId: orgA,
  title: 'Synthetic credential phishing domain',
  description: 'Synthetic exercise.',
  indicatorType: 'domain',
  indicatorValue: 'login-portal.example.test',
  confidence: 80,
  severity: 'high',
  tlp: 'green',
  sourceNote: 'INTERNAL ONLY: mailbox 3',
  ...over,
});

/** Org A: anna submits, alice approves. */
async function approvedReport(over: Record<string, unknown> = {}) {
  const t = (await call('POST', '/api/v1/threats', anna, fields(over))).json().threat;
  await call('POST', `/api/v1/threats/${t.id}/review`, alice, { version: 1, decision: 'approved' });
  return t.id as string;
}

/** Group owned by Org A with Org B as an active member. */
async function groupAB() {
  const g = (await call('POST', '/api/v1/sharing-groups', alice, { orgId: orgA, name: 'Kosovo pilot' })).json().group;
  expect((await call('POST', `/api/v1/sharing-groups/${g.id}/members`, alice, { orgId: orgA, organizationSlug: 'org-b' })).statusCode).toBe(201);
  expect((await call('POST', `/api/v1/sharing-groups/${g.id}/invitation/accept`, bob, { orgId: orgB })).statusCode).toBe(200);
  return g.id as string;
}

/** Publish and simulate the worker registering it on the fake chain. */
async function publishAndRegister(threatId: string) {
  const pub = (await call('POST', `/api/v1/threats/${threatId}/publish`, anna)).json().publication;
  sharing.register(pub.id, TAR, 1);
  registered.set(`${TAR}:1`, jcsSha256Hex(sharing.stixObjectFor(sharing.publications.find((p) => p.id === pub.id)!)));
  return pub.id as string;
}

beforeAll(async () => {
  const kp = await generateKeyPair('ES256', { extractable: true });
  key = kp.privateKey;
  const jwk: JWK = { ...(await exportJWK(kp.publicKey)), kid: 'k', alg: 'ES256' };
  app = await buildApp(loadConfig({ NODE_ENV: 'test' }), {
    verifier: createTokenVerifier({ issuer: ISSUER, jwks: createLocalJWKSet({ keys: [jwk] }) }),
    repoFactory: (u, r) => orgs.factory()(u, r),
    threatRepoFactory: (u, r) => threats.factory()(u, r),
    publicationRepoFactory: (u, r) => sharing.publicationFactory()(u, r),
    sharingRepoFactory: (u, r) => sharing.sharingFactory()(u, r),
    verify: fakeVerify,
    fetchBcbctiCopy: async (id) => {
      const p = sharing.publications.find((x) => x.stixObjectId === id && x.publicationStatus === 'registered');
      return p ? (sharing.stixObjectFor(p) as Record<string, unknown>) : undefined;
    },
    startWorker: false,
  });
});
afterAll(async () => {
  await app.close();
});

beforeEach(() => {
  registered.clear();
  chainDown = false;
  orgs = new FakeStore();
  threats = new FakeThreatStore(orgs);
  sharing = new FakeSharingStore(orgs, threats);
  orgA = orgs.addOrg('Org A', 'org-a').id;
  orgB = orgs.addOrg('Org B', 'org-b').id;
  orgC = orgs.addOrg('Org C', 'org-c').id;
  orgs.addMember(orgA, alice, 'owner');
  orgs.addMember(orgA, anna, 'analyst');
  orgs.addMember(orgA, vera, 'viewer');
  orgs.addMember(orgB, bob, 'owner');
  orgs.addMember(orgB, ben, 'viewer');
  orgs.addMember(orgC, carol, 'owner');
});

describe('publishing (Phase 3)', () => {
  it('queues once per version; a second request is a conflict, not a second registration', async () => {
    const id = await approvedReport();
    expect((await call('POST', `/api/v1/threats/${id}/publish`, anna)).statusCode).toBe(202);
    const again = await call('POST', `/api/v1/threats/${id}/publish`, alice);
    expect(again.statusCode).toBe(409);
    expect(again.json().error.code).toBe('already_published');
    expect(sharing.publications).toHaveLength(1);
  });

  it('a failed attempt can be retried as a new publication row', async () => {
    const id = await approvedReport();
    await call('POST', `/api/v1/threats/${id}/publish`, anna);
    sharing.publications[0]!.publicationStatus = 'failed';
    expect((await call('POST', `/api/v1/threats/${id}/publish`, anna)).statusCode).toBe(202);
    expect(sharing.publications.map((p) => p.publicationStatus)).toEqual(['failed', 'queued']);
  });

  it('viewers cannot publish; TLP:AMBER is blocked from the open collection by default', async () => {
    const id = await approvedReport();
    expect((await call('POST', `/api/v1/threats/${id}/publish`, vera)).statusCode).toBe(403);
    const amber = await approvedReport({ tlp: 'amber', indicatorValue: 'amber.example.test' });
    const res = await call('POST', `/api/v1/threats/${amber}/publish`, anna);
    expect(res.statusCode).toBe(409);
    expect(res.json().error.message).toContain('TLP:GREEN');
  });

  it('detail shows publications; a registered TAR id alone is never presented as verified', async () => {
    const id = await approvedReport();
    await publishAndRegister(id);
    const d = (await call('GET', `/api/v1/threats/${id}`, alice)).json();
    expect(d.threat.status).toBe('published');
    expect(d.publications[0]).toMatchObject({ publicationStatus: 'registered', tarId: TAR, tarVersion: 1 });
    expect(d.permissions.canPublish).toBe(false); // already registered
    expect(d.permissions.canEdit).toBe(true); // a correction is still possible
    expect(JSON.stringify(d)).not.toContain('"verified"');
  });

  it('revocation needs an owner/admin and a reason, and keeps the history', async () => {
    const id = await approvedReport();
    expect((await call('POST', `/api/v1/threats/${id}/revoke`, anna, { reason: 'False positive' })).statusCode).toBe(403);
    expect((await call('POST', `/api/v1/threats/${id}/revoke`, alice, {})).statusCode).toBe(400);
    const res = await call('POST', `/api/v1/threats/${id}/revoke`, alice, { reason: 'False positive confirmed' });
    expect(res.json().threat).toMatchObject({ status: 'revoked', revokedReason: 'False positive confirmed' });
    expect(threats.versions.get(id)).toHaveLength(1);
    expect((await call('POST', `/api/v1/threats/${id}/revoke`, alice, { reason: 'again' })).statusCode).toBe(409);
  });
});

describe('sharing groups and the recipient feed (Phase 5)', () => {
  it('only owners/admins manage groups', async () => {
    expect((await call('POST', '/api/v1/sharing-groups', anna, { orgId: orgA, name: 'X group' })).statusCode).toBe(403);
    expect((await call('POST', '/api/v1/sharing-groups', carol, { orgId: orgA, name: 'X group' })).statusCode).toBe(404);
    const g = await groupAB();
    expect((await call('POST', `/api/v1/sharing-groups/${g}/members`, anna, { orgId: orgA, organizationSlug: 'org-c' })).statusCode).toBe(403);
  });

  it('Org A shares to a group; Org B (member) sees it; Org C (not a member) cannot via feed or direct calls', async () => {
    const id = await approvedReport();
    const g = await groupAB();
    const share = await call('POST', `/api/v1/threats/${id}/shares`, anna, { groupId: g });
    expect(share.statusCode).toBe(201);
    const shareId = share.json().share.id as string;

    const feedB = (await call('GET', `/api/v1/shared?orgId=${orgB}`, ben)).json().threats;
    expect(feedB).toHaveLength(1);
    expect(feedB[0]).toMatchObject({ shareId, title: 'Synthetic credential phishing domain', publisherName: 'Org A', tlpLabel: 'TLP:GREEN' });
    expect(JSON.stringify(feedB)).not.toContain('login-portal.example.test'); // feed has no indicator values

    const detailB = (await call('GET', `/api/v1/shared/${shareId}?orgId=${orgB}`, ben)).json();
    expect(detailB.version.content.indicatorValue).toBe('login-portal.example.test');
    expect(JSON.stringify(detailB)).not.toContain('INTERNAL ONLY'); // internal source note never shared
    expect((await call('GET', `/api/v1/shared/${shareId}/stix?orgId=${orgB}`, ben)).statusCode).toBe(200);

    // Org C: nothing in its feed, 404 on direct access, and cannot claim Org B's context.
    expect((await call('GET', `/api/v1/shared?orgId=${orgC}`, carol)).json().threats).toHaveLength(0);
    expect((await call('GET', `/api/v1/shared/${shareId}?orgId=${orgC}`, carol)).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/shared/${shareId}?orgId=${orgB}`, carol)).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/shared/${shareId}/stix?orgId=${orgC}`, carol)).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/threats/${id}`, carol)).statusCode).toBe(404);
    expect((await call('GET', `/api/v1/threats/${id}`, bob)).statusCode).toBe(404); // recipients only use the shared view
  });

  it('a pending (not yet accepted) organization cannot read shared reports', async () => {
    const id = await approvedReport();
    const g = (await call('POST', '/api/v1/sharing-groups', alice, { orgId: orgA, name: 'Pilot' })).json().group.id;
    await call('POST', `/api/v1/sharing-groups/${g}/members`, alice, { orgId: orgA, organizationSlug: 'org-c' });
    const shareId = (await call('POST', `/api/v1/threats/${id}/shares`, anna, { groupId: g })).json().share.id;
    expect((await call('GET', `/api/v1/shared/${shareId}?orgId=${orgC}`, carol)).statusCode).toBe(404);
  });

  it('revoking a share blocks future access; removing an organization does too', async () => {
    const id = await approvedReport();
    const g = await groupAB();
    const shareId = (await call('POST', `/api/v1/threats/${id}/shares`, anna, { groupId: g })).json().share.id;
    expect((await call('DELETE', `/api/v1/threats/${id}/shares/${shareId}`, anna, {})).statusCode).toBe(400); // reason required
    expect((await call('DELETE', `/api/v1/threats/${id}/shares/${shareId}`, anna, { reason: 'Shared by mistake' })).statusCode).toBe(200);
    expect((await call('GET', `/api/v1/shared/${shareId}?orgId=${orgB}`, bob)).statusCode).toBe(404);

    const again = (await call('POST', `/api/v1/threats/${id}/shares`, anna, { groupId: g })).json().share.id;
    expect((await call('GET', `/api/v1/shared/${again}?orgId=${orgB}`, bob)).statusCode).toBe(200);
    expect((await call('DELETE', `/api/v1/sharing-groups/${g}/members/${orgB}?actingOrgId=${orgA}`, alice)).statusCode).toBe(200);
    expect((await call('GET', `/api/v1/shared/${again}?orgId=${orgB}`, bob)).statusCode).toBe(404);
  });

  it('TLP is enforced: TLP:RED and unapproved reports cannot be shared', async () => {
    const g = await groupAB();
    const red = await approvedReport({ tlp: 'red', indicatorValue: 'red.example.test' });
    const r = await call('POST', `/api/v1/threats/${red}/shares`, anna, { groupId: g });
    expect(r.statusCode).toBe(409);
    expect(r.json().error.message).toContain('TLP:RED');
    const pending = (await call('POST', '/api/v1/threats', anna, fields({ indicatorValue: 'pending.example.test' }))).json().threat.id;
    expect((await call('POST', `/api/v1/threats/${pending}/shares`, anna, { groupId: g })).statusCode).toBe(409);
    expect((await call('POST', `/api/v1/threats/${pending}/shares`, vera, { groupId: g })).statusCode).toBe(403);
  });

  it('cannot share into a group the publisher is not an active member of', async () => {
    const id = await approvedReport();
    const gC = (await call('POST', '/api/v1/sharing-groups', carol, { orgId: orgC, name: 'C only' })).json().group.id;
    expect((await call('POST', `/api/v1/threats/${id}/shares`, anna, { groupId: gC })).statusCode).toBe(404);
  });
});

describe('integrity verification (Phase 4)', () => {
  async function sharedPublication() {
    const id = await approvedReport();
    const pubId = await publishAndRegister(id);
    const g = await groupAB();
    await call('POST', `/api/v1/threats/${id}/shares`, anna, { groupId: g });
    return { id, pubId };
  }

  it('Org B verifies the shared publication; the result carries exact TAR/version/timestamp and is recorded', async () => {
    const { pubId } = await sharedPublication();
    const res = await call('POST', `/api/v1/publications/${pubId}/verify`, ben, { orgId: orgB });
    expect(res.statusCode).toBe(200);
    const v = res.json().verification;
    expect(v).toMatchObject({ status: 'verified', tarId: TAR, tarVersion: 1, source: 'threatshare' });
    expect(Date.parse(v.verifiedAt)).not.toBeNaN();
    expect(sharing.verifications[0]).toMatchObject({ organizationId: orgB, status: 'verified' });

    const bc = await call('POST', `/api/v1/publications/${pubId}/verify`, bob, { orgId: orgB, source: 'bcbcti' });
    expect(bc.json().verification.status).toBe('verified');
  });

  it('a tampered copy → mismatch; a different STIX object id → mismatch', async () => {
    const { pubId } = await sharedPublication();
    const stored = sharing.stixObjectFor(sharing.publications[0]!)!;
    const tampered = { ...stored, confidence: 5 };
    const t = await call('POST', `/api/v1/publications/${pubId}/verify`, bob, { orgId: orgB, source: 'provided', object: tampered });
    expect(t.json().verification.status).toBe('mismatch');
    const wrongId = { ...stored, id: 'indicator--00000000-0000-4000-8000-000000000000' };
    const w = await call('POST', `/api/v1/publications/${pubId}/verify`, bob, { orgId: orgB, source: 'provided', object: wrongId });
    expect(w.json().verification).toMatchObject({ status: 'mismatch' });
    expect(w.json().verification.message).toContain('not the registered object');
  });

  it('not registered and service failures never show verified', async () => {
    const id = await approvedReport();
    const pub = (await call('POST', `/api/v1/threats/${id}/publish`, anna)).json().publication;
    const q = await call('POST', `/api/v1/publications/${pub.id}/verify`, alice, { orgId: orgA });
    expect(q.json().verification.status).toBe('not_registered');

    sharing.register(pub.id, TAR, 1); // TAR id recorded, but nothing on the fake chain
    expect((await call('POST', `/api/v1/publications/${pub.id}/verify`, alice, { orgId: orgA })).json().verification.status).toBe('not_registered');

    registered.set(`${TAR}:1`, 'x');
    chainDown = true;
    expect((await call('POST', `/api/v1/publications/${pub.id}/verify`, alice, { orgId: orgA })).json().verification.status).toBe('unavailable');
  });

  it('Org C cannot list, read or verify the publication', async () => {
    const { pubId } = await sharedPublication();
    expect((await call('GET', `/api/v1/publications?orgId=${orgC}`, carol)).json().publications).toHaveLength(0);
    expect((await call('GET', `/api/v1/publications/${pubId}?orgId=${orgC}`, carol)).statusCode).toBe(404);
    expect((await call('POST', `/api/v1/publications/${pubId}/verify`, carol, { orgId: orgC })).statusCode).toBe(404);
    expect((await call('POST', `/api/v1/publications/${pubId}/verify`, carol, { orgId: orgB })).statusCode).toBe(404);
    expect(sharing.verifications).toHaveLength(0);
  });

  it('validates the verify body', async () => {
    const { pubId } = await sharedPublication();
    expect((await call('POST', `/api/v1/publications/${pubId}/verify`, bob, { orgId: orgB, source: 'provided' })).statusCode).toBe(400);
    expect((await call('POST', `/api/v1/publications/${pubId}/verify`, bob, { orgId: orgB, object: {} })).statusCode).toBe(400);
  });
});
