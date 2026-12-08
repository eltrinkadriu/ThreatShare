import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { randomUUID } from 'node:crypto';
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { buildApp } from '../src/app.js';
import { createTokenVerifier } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { FakeStore } from './fake-repo.js';

const ISSUER = 'https://unit-test.supabase.co/auth/v1';

let privateKey: CryptoKey;
let otherKey: CryptoKey;
let jwk: JWK;

async function token(
  sub: string,
  overrides: { role?: string; iss?: string; aud?: string; expSeconds?: number; key?: CryptoKey; anon?: boolean } = {},
) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ role: overrides.role ?? 'authenticated', email: `${sub.slice(0, 8)}@example.test`, is_anonymous: overrides.anon ?? false })
    .setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
    .setSubject(sub)
    .setIssuer(overrides.iss ?? ISSUER)
    .setAudience(overrides.aud ?? 'authenticated')
    .setIssuedAt(now - 10)
    .setExpirationTime(now + (overrides.expSeconds ?? 600))
    .sign(overrides.key ?? privateKey);
}

beforeAll(async () => {
  const kp = await generateKeyPair('ES256', { extractable: true });
  privateKey = kp.privateKey;
  jwk = { ...(await exportJWK(kp.publicKey)), kid: 'test-key', alg: 'ES256', use: 'sig' };
  otherKey = (await generateKeyPair('ES256')).privateKey;
});

describe('authentication and organization isolation (API layer)', () => {
  let app: FastifyInstance;
  let store: FakeStore;
  const alice = randomUUID(); // owner of Org A
  const bob = randomUUID(); // owner of Org B
  const vera = randomUUID(); // viewer in Org A
  const adam = randomUUID(); // admin in Org A
  const anna = randomUUID(); // analyst in Org A
  let orgA: string;
  let orgB: string;
  let annaMembership: string;
  let aliceMembership: string;

  const call = async (method: 'GET' | 'POST' | 'PATCH', url: string, user?: string, payload?: unknown) =>
    app.inject({
      method,
      url,
      payload: payload as object | undefined,
      headers: user ? { authorization: `Bearer ${await token(user)}` } : {},
    });

  beforeAll(async () => {
    app = await buildApp(loadConfig({ NODE_ENV: 'test' }), {
      verifier: createTokenVerifier({ issuer: ISSUER, jwks: createLocalJWKSet({ keys: [jwk] }) }),
      repoFactory: (u, r) => store.factory()(u, r),
    });
  });
  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    store = new FakeStore();
    for (const [id, email] of [
      [alice, 'alice@org-a.example.test'],
      [bob, 'bob@org-b.example.test'],
      [vera, 'vera@org-a.example.test'],
      [adam, 'adam@org-a.example.test'],
      [anna, 'anna@org-a.example.test'],
    ] as const) store.addUser(id, email);
    orgA = store.addOrg('Org A', 'org-a').id;
    orgB = store.addOrg('Org B', 'org-b').id;
    aliceMembership = store.addMember(orgA, alice, 'owner').id;
    store.addMember(orgB, bob, 'owner');
    store.addMember(orgA, vera, 'viewer');
    store.addMember(orgA, adam, 'admin');
    annaMembership = store.addMember(orgA, anna, 'analyst').id;
  });

  describe('token validation', () => {
    it('rejects requests without a token', async () => {
      const res = await call('GET', '/api/v1/me');
      expect(res.statusCode).toBe(401);
      expect(res.json().error.code).toBe('unauthenticated');
    });

    it.each([
      ['expired', () => ({ expSeconds: -60 })],
      ['signed with an unknown key', () => ({ key: otherKey })],
      ['for the wrong issuer', () => ({ iss: 'https://evil.example.test/auth/v1' })],
      ['for the wrong audience', () => ({ aud: 'service' })],
      ['a service_role token', () => ({ role: 'service_role' })],
      ['an anon key token', () => ({ role: 'anon' })],
      ['from an anonymous user', () => ({ anon: true })],
    ])('rejects a token that is %s', async (_label, overrides) => {
      const t = await token(alice, overrides());
      const res = await app.inject({ method: 'GET', url: '/api/v1/me', headers: { authorization: `Bearer ${t}` } });
      expect(res.statusCode).toBe(401);
      expect(res.json().error.code).toBe('invalid_token');
    });

    it('rejects a garbage bearer value', async () => {
      const res = await app.inject({ method: 'GET', url: '/api/v1/me', headers: { authorization: 'Bearer not.a.jwt.at.all' } });
      expect(res.statusCode).toBe(401);
    });

    it('accepts a valid token and returns the caller and memberships', async () => {
      const res = await call('GET', '/api/v1/me', alice);
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.user.id).toBe(alice);
      expect(body.memberships).toHaveLength(1);
      expect(body.memberships[0].organization.id).toBe(orgA);
    });
  });

  describe('cross-organization isolation', () => {
    it('Org A member cannot read Org B details (404, existence not revealed)', async () => {
      const res = await call('GET', `/api/v1/organizations/${orgB}`, alice);
      expect(res.statusCode).toBe(404);
    });

    it('Org A member cannot list Org B members', async () => {
      const res = await call('GET', `/api/v1/organizations/${orgB}/members`, alice);
      expect(res.statusCode).toBe(404);
    });

    it('Org B owner cannot invite into Org A', async () => {
      const res = await call('POST', `/api/v1/organizations/${orgA}/invitations`, bob, {
        email: 'vera@org-a.example.test',
        role: 'admin',
      });
      expect(res.statusCode).toBe(404);
      expect(store.calls).not.toContain('inviteMember');
    });

    it('Org B owner cannot change an Org A membership, even via its own org path', async () => {
      const direct = await call('PATCH', `/api/v1/organizations/${orgA}/members/${annaMembership}`, bob, { role: 'viewer' });
      expect(direct.statusCode).toBe(404);
      const smuggled = await call('PATCH', `/api/v1/organizations/${orgB}/members/${annaMembership}`, bob, { role: 'viewer' });
      expect(smuggled.statusCode).toBe(404);
      expect(store.calls).not.toContain('updateMembership');
    });

    it('organization list only contains the caller’s organizations', async () => {
      const res = await call('GET', '/api/v1/organizations', bob);
      expect(res.json().organizations.map((o: { id: string }) => o.id)).toEqual([orgB]);
    });

    it('an invited (not yet accepted) user cannot read the organization', async () => {
      const outsider = randomUUID();
      store.addMember(orgA, outsider, 'analyst', 'invited');
      expect((await call('GET', `/api/v1/organizations/${orgA}`, outsider)).statusCode).toBe(404);
      expect((await call('POST', `/api/v1/organizations/${orgA}/invitation/accept`, outsider)).statusCode).toBe(200);
      expect((await call('GET', `/api/v1/organizations/${orgA}`, outsider)).statusCode).toBe(200);
    });

    it('a suspended member loses access', async () => {
      store.memberships.find((m) => m.userId === anna)!.status = 'suspended';
      expect((await call('GET', `/api/v1/organizations/${orgA}`, anna)).statusCode).toBe(404);
    });

    it('malformed ids are treated as not found', async () => {
      expect((await call('GET', '/api/v1/organizations/not-a-uuid', alice)).statusCode).toBe(404);
    });
  });

  describe('roles', () => {
    it('viewer cannot invite', async () => {
      const res = await call('POST', `/api/v1/organizations/${orgA}/invitations`, vera, {
        email: 'bob@org-b.example.test',
        role: 'viewer',
      });
      expect(res.statusCode).toBe(403);
    });

    it('analyst cannot change roles', async () => {
      const res = await call('PATCH', `/api/v1/organizations/${orgA}/members/${aliceMembership}`, anna, { role: 'viewer' });
      expect(res.statusCode).toBe(403);
    });

    it('admin can invite an analyst but not an admin', async () => {
      const ok = await call('POST', `/api/v1/organizations/${orgA}/invitations`, adam, {
        email: 'bob@org-b.example.test',
        role: 'analyst',
      });
      expect(ok.statusCode).toBe(201);
      const denied = await call('POST', `/api/v1/organizations/${orgA}/invitations`, adam, {
        email: 'new@example.test',
        role: 'admin',
      });
      expect(denied.statusCode).toBe(403);
    });

    it('admin can manage analysts but cannot touch the owner or grant admin/owner', async () => {
      expect((await call('PATCH', `/api/v1/organizations/${orgA}/members/${annaMembership}`, adam, { role: 'viewer' })).statusCode).toBe(200);
      expect((await call('PATCH', `/api/v1/organizations/${orgA}/members/${aliceMembership}`, adam, { status: 'suspended' })).statusCode).toBe(403);
      expect((await call('PATCH', `/api/v1/organizations/${orgA}/members/${annaMembership}`, adam, { role: 'admin' })).statusCode).toBe(403);
      expect((await call('PATCH', `/api/v1/organizations/${orgA}/members/${annaMembership}`, adam, { role: 'owner' })).statusCode).toBe(403);
    });

    it('nobody can change their own membership', async () => {
      const res = await call('PATCH', `/api/v1/organizations/${orgA}/members/${aliceMembership}`, alice, { role: 'viewer' });
      expect(res.statusCode).toBe(403);
    });

    it('owner can promote an analyst to admin', async () => {
      const res = await call('PATCH', `/api/v1/organizations/${orgA}/members/${annaMembership}`, alice, { role: 'admin' });
      expect(res.statusCode).toBe(200);
      expect(res.json().membership.role).toBe('admin');
    });

    it('member emails are hidden from non-managers', async () => {
      const asViewer = await call('GET', `/api/v1/organizations/${orgA}/members`, vera);
      expect(asViewer.json().members.every((m: { email: string | null }) => m.email === null)).toBe(true);
      const asOwner = await call('GET', `/api/v1/organizations/${orgA}/members`, alice);
      expect(asOwner.json().members.some((m: { email: string | null }) => m.email)).toBe(true);
    });
  });

  describe('input validation', () => {
    it('creates an organization with the caller as owner', async () => {
      const res = await call('POST', '/api/v1/organizations', bob, { name: 'Org C', slug: 'Org-C', organizationType: 'mssp' });
      expect(res.statusCode).toBe(201);
      expect(res.json().organization).toMatchObject({ slug: 'org-c', role: 'owner' });
    });

    it('rejects a bad slug and unknown fields', async () => {
      expect((await call('POST', '/api/v1/organizations', bob, { name: 'X Org', slug: 'bad slug!' })).statusCode).toBe(400);
      expect((await call('POST', '/api/v1/organizations', bob, { name: 'X Org', slug: 'x-org', verificationStatus: 'verified' })).statusCode).toBe(400);
    });

    it('rejects an invalid invitation email', async () => {
      const res = await call('POST', `/api/v1/organizations/${orgA}/invitations`, alice, { email: 'nope', role: 'viewer' });
      expect(res.statusCode).toBe(400);
      expect(res.json().error.code).toBe('invalid_input');
    });

    it('cannot set a membership back to invited or to an unknown status', async () => {
      const res = await call('PATCH', `/api/v1/organizations/${orgA}/members/${annaMembership}`, alice, { status: 'invited' });
      expect(res.statusCode).toBe(400);
    });
  });
});

describe('without Supabase configuration', () => {
  it('protected routes answer 503 instead of failing open', async () => {
    const app = await buildApp(loadConfig({ NODE_ENV: 'test' }));
    const res = await app.inject({ method: 'GET', url: '/api/v1/me', headers: { authorization: 'Bearer x' } });
    expect(res.statusCode).toBe(503);
    await app.close();
  });
});
