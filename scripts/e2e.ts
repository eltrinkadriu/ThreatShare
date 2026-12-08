/**
 * End-to-end check of the ThreatShare Definition of Done (spec §0) against REAL services:
 * the ThreatShare API (started in-process, publication worker on), Supabase Auth + Postgres
 * (RLS), BCBCTI over TAXII 2.1, the Registry API and the chain. Nothing is mocked.
 *
 *   pnpm compellio:up && pnpm e2e
 *
 * Uses fixed synthetic test users (e2e-*@threatshare-e2e.example.test, password reset every run)
 * and fresh organizations per run. Evidence: docs/evidence/e2e-<timestamp>.json.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { buildApp } from '../apps/api/src/app.js';
import { loadConfig } from '../apps/api/src/config.js';
import { adminClient, apiClient, ensureUser, requireEnv, signIn, sleep } from './lib-demo.js';

if (existsSync('.env')) process.loadEnvFile('.env');
requireEnv('SUPABASE_URL', 'SUPABASE_ANON_KEY', 'SUPABASE_SERVICE_ROLE_KEY');
process.env.LOG_LEVEL ??= 'warn';

type Outcome = 'pass' | 'fail' | 'blocked' | 'info';
const steps: { step: string; outcome: Outcome; detail?: unknown }[] = [];
let failures = 0;
function record(step: string, outcome: Outcome, detail?: unknown) {
  steps.push({ step, outcome, detail });
  if (outcome === 'fail' || outcome === 'blocked') failures++;
  const tag = { pass: 'PASS   ', fail: 'FAIL   ', blocked: 'BLOCKED', info: 'INFO   ' }[outcome];
  console.log(`[${tag}] ${step}`);
  if (detail !== undefined && outcome !== 'pass') console.log(`          ${JSON.stringify(detail)}`);
}
function check(step: string, ok: boolean, detail?: unknown) {
  record(step, ok ? 'pass' : 'fail', detail);
  return ok;
}

const startedAt = new Date().toISOString();
const run = randomBytes(3).toString('hex');
const evidence: Record<string, unknown> = { startedAt, run };

function finish(): never {
  evidence.finishedAt = new Date().toISOString();
  evidence.steps = steps;
  evidence.result = failures === 0 ? 'all checks passed' : `${failures} check(s) failed or blocked`;
  mkdirSync('docs/evidence', { recursive: true });
  const file = `docs/evidence/e2e-${startedAt.replace(/[:.]/g, '-')}.json`;
  writeFileSync(file, JSON.stringify(evidence, null, 2));
  console.log(`\n${evidence.result}. Evidence written to ${file}`);
  process.exit(failures === 0 ? 0 : 1);
}

// ---------------------------------------------------------------------------
// Start the real API (with the publication worker) on a random local port.
// ---------------------------------------------------------------------------
const config = loadConfig(process.env);
const app = await buildApp(config, { startWorker: true });
await app.listen({ port: 0, host: '127.0.0.1' });
const base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
evidence.config = {
  bcbcti: config.BCBCTI_BASE_URL,
  registry: config.REGISTRY_API_BASE_URL,
  checksumMode: config.REGISTRY_CHECKSUM_MODE,
  chain: config.CHAIN_RPC_URL,
  chainId: config.CHAIN_ID,
  maxPublishTlp: config.BCBCTI_PUBLISH_MAX_TLP,
};

try {
  const deps = await (await fetch(`${base}/api/v1/health/dependencies`)).json();
  const ok = deps.dependencies.every((d: { ok: boolean }) => d.ok);
  record('Dependencies reachable (BCBCTI, Registry API, chain)', ok ? 'pass' : 'blocked', deps.dependencies);
  if (!ok) finish();
} catch (err) {
  record('Dependencies reachable', 'blocked', (err as Error).message);
  finish();
}

// ---------------------------------------------------------------------------
// Users, organizations, roles
// ---------------------------------------------------------------------------
const admin = adminClient();
const password = `e2e-${randomBytes(18).toString('base64url')}`;
const people = {
  alice: { email: 'e2e-alice@threatshare-e2e.example.test', name: 'Alice (Org A owner)' },
  anna: { email: 'e2e-anna@threatshare-e2e.example.test', name: 'Anna (Org A analyst)' },
  bob: { email: 'e2e-bob@threatshare-e2e.example.test', name: 'Bob (Org B owner)' },
  carol: { email: 'e2e-carol@threatshare-e2e.example.test', name: 'Carol (Org C owner)' },
} as const;
type Who = keyof typeof people;
const as = {} as Record<Who, ReturnType<typeof apiClient>>;
for (const [k, p] of Object.entries(people) as [Who, (typeof people)[Who]][]) {
  await ensureUser(admin, p.email, password, p.name);
  as[k] = apiClient(base, await signIn(p.email, password));
}
record('Signed in four synthetic users through Supabase Auth', 'pass');

const unauth = await fetch(`${base}/api/v1/me`);
check('Unauthenticated request is rejected (401)', unauth.status === 401, unauth.status);
const badToken = await apiClient(base, 'eyJhbGciOiJFUzI1NiJ9.e30.invalidsignature')('GET', '/api/v1/me');
check('Invalid JWT is rejected (401)', badToken.status === 401, badToken.status);

const mkOrg = async (who: Who, label: string) => {
  const r = await as[who]('POST', '/api/v1/organizations', { name: `E2E ${label} ${run}`, slug: `e2e-${label.toLowerCase()}-${run}` });
  if (r.status !== 201) throw new Error(`create org ${label}: ${r.status} ${JSON.stringify(r.body)}`);
  return r.body.organization as { id: string; slug: string };
};
const orgA = await mkOrg('alice', 'A');
const orgB = await mkOrg('bob', 'B');
const orgC = await mkOrg('carol', 'C');
const inv = await as.alice('POST', `/api/v1/organizations/${orgA.id}/invitations`, { email: people.anna.email, role: 'analyst' });
const acc = await as.anna('POST', `/api/v1/organizations/${orgA.id}/invitation/accept`);
check('Organizations A, B, C created; analyst invited to A and accepted', inv.status === 201 && acc.status === 200, { inv: inv.status, acc: acc.status });
evidence.organizations = { A: orgA, B: orgB, C: orgC };

// ---------------------------------------------------------------------------
// Submit → review → publish (BCBCTI) → registered
// ---------------------------------------------------------------------------
const domain = `login-${run}.e2e.example.test`;
const submit = await as.anna('POST', '/api/v1/threats', {
  orgId: orgA.id,
  title: `Synthetic credential-phishing domain ${run}`,
  description: 'SYNTHETIC TEST DATA — ThreatShare end-to-end check. Not real intelligence.',
  indicatorType: 'domain',
  indicatorValue: domain,
  confidence: 80,
  severity: 'high',
  tlp: 'green',
  sourceNote: `INTERNAL ONLY e2e ${run}`,
  firstSeenAt: new Date(Date.now() - 86_400_000).toISOString(),
});
check('Analyst submits a synthetic domain indicator (201)', submit.status === 201, submit.body);
const threatId: string = submit.body.threat.id;
const real = await as.anna('POST', '/api/v1/threats', { orgId: orgA.id, title: 'Real domain', indicatorType: 'domain', indicatorValue: 'login-bank.com', confidence: 50, severity: 'low', tlp: 'green' });
check('Non-synthetic indicator is refused in this deployment (422)', real.status === 422, real.status);

const selfReview = await as.anna('POST', `/api/v1/threats/${threatId}/review`, { version: 1, decision: 'approved' });
check('Author cannot approve their own version (four-eyes, 403)', selfReview.status === 403, selfReview.status);
const prePublish = await as.anna('POST', `/api/v1/threats/${threatId}/publish`);
check('Unapproved report cannot be published (409)', prePublish.status === 409, prePublish.body);
const approve = await as.alice('POST', `/api/v1/threats/${threatId}/review`, { version: 1, decision: 'approved', confidenceNote: 'Matches exercise telemetry' });
check('Owner approves version 1', approve.status === 200 && approve.body.threat.status === 'approved', approve.body);

const v1Stix = (await as.alice('GET', `/api/v1/threats/${threatId}`)).body.currentVersion.stixBundleJson;
evidence.stixBundleV1 = v1Stix;

async function publishAndWait(label: string) {
  const pub = await as.anna('POST', `/api/v1/threats/${threatId}/publish`);
  if (!check(`${label}: publish request returns 202 queued (not registered)`, pub.status === 202 && pub.body.publication.publicationStatus === 'queued' && !pub.body.publication.tarId, pub.body)) {
    return undefined;
  }
  const again = await as.anna('POST', `/api/v1/threats/${threatId}/publish`);
  check(`${label}: a second publish of the same version is refused (409), no duplicate registration`, again.status === 409, again.body?.error?.code);
  const id: string = pub.body.publication.id;
  const seen = new Set<string>();
  for (let i = 0; i < 60; i++) {
    const d = await as.anna('GET', `/api/v1/publications/${id}?orgId=${orgA.id}`);
    const st = d.body.publication.publicationStatus as string;
    seen.add(st);
    if (st === 'registered' || st === 'failed') {
      evidence[`publication_${label}`] = d.body.publication;
      evidence[`publication_${label}_events`] = d.body.events;
      check(`${label}: BCBCTI registration completed`, st === 'registered', d.body.publication);
      record(`${label}: observed states ${[...seen].join(' → ')}`, 'info', {
        taxiiStatusId: d.body.publication.taxiiStatusId,
        tarId: d.body.publication.tarId,
        tarVersion: d.body.publication.tarVersion,
        receiptId: d.body.publication.receiptId,
      });
      return d.body.publication as { id: string; tarId: string; tarVersion: number; stixObjectId: string };
    }
    await sleep(2000);
  }
  record(`${label}: registration did not finish within 120 s`, 'fail', [...seen]);
  return undefined;
}

const pub1 = await publishAndWait('v1');
if (!pub1) finish();
const published = await as.alice('GET', `/api/v1/threats/${threatId}`);
check('Report status is published only after registration', published.body.threat.status === 'published', published.body.threat.status);

// ---------------------------------------------------------------------------
// Sharing group A → B; C outside
// ---------------------------------------------------------------------------
const g = await as.alice('POST', '/api/v1/sharing-groups', { orgId: orgA.id, name: `E2E pilot ${run}` });
const groupId: string = g.body.group.id;
const invite = await as.alice('POST', `/api/v1/sharing-groups/${groupId}/members`, { orgId: orgA.id, organizationSlug: orgB.slug });
const pendingRead = await as.bob('GET', `/api/v1/shared?orgId=${orgB.id}`);
const accept = await as.bob('POST', `/api/v1/sharing-groups/${groupId}/invitation/accept`, { orgId: orgB.id });
check('Org A creates a group; Org B is invited and accepts', g.status === 201 && invite.status === 201 && accept.status === 200, { g: g.status, invite: invite.status, accept: accept.status });

const share = await as.anna('POST', `/api/v1/threats/${threatId}/shares`, { groupId });
check('Org A shares the exact published version with the group', share.status === 201, share.body);
const shareId: string = share.body.share.id;

const feedB = await as.bob('GET', `/api/v1/shared?orgId=${orgB.id}`);
const itemB = feedB.body.threats?.find((t: { shareId: string }) => t.shareId === shareId);
check('Org B (group member) sees the report in its feed', Boolean(itemB), feedB.body);
check('Feed rows do not carry the indicator value', !JSON.stringify(feedB.body).includes(domain));
const detailB = await as.bob('GET', `/api/v1/shared/${shareId}?orgId=${orgB.id}`);
check('Org B reads the shared version incl. indicator', detailB.status === 200 && detailB.body.version.content.indicatorValue === domain, detailB.status);
check('The internal source note is never shared', !JSON.stringify(detailB.body).includes('INTERNAL ONLY'));
const stixB = await as.bob('GET', `/api/v1/shared/${shareId}/stix?orgId=${orgB.id}`);
check('Org B can export the STIX bundle', stixB.status === 200 && stixB.body?.type === 'bundle', stixB.status);
record('Org B saw nothing before accepting the invitation', (pendingRead.body.threats ?? []).length === 0 ? 'pass' : 'fail');

const cFeed = await as.carol('GET', `/api/v1/shared?orgId=${orgC.id}`);
const cShare = await as.carol('GET', `/api/v1/shared/${shareId}?orgId=${orgC.id}`);
const cAsB = await as.carol('GET', `/api/v1/shared/${shareId}?orgId=${orgB.id}`);
const cThreat = await as.carol('GET', `/api/v1/threats/${threatId}`);
const cPub = await as.carol('GET', `/api/v1/publications/${pub1.id}?orgId=${orgC.id}`);
const cVerify = await as.carol('POST', `/api/v1/publications/${pub1.id}/verify`, { orgId: orgC.id });
check(
  'Org C (not a member) cannot see or retrieve the report through any API call',
  (cFeed.body.threats ?? []).length === 0 && [cShare, cAsB, cThreat, cPub, cVerify].every((r) => r.status === 404),
  { feed: cFeed.body.threats?.length, shared: cShare.status, sharedAsB: cAsB.status, threat: cThreat.status, publication: cPub.status, verify: cVerify.status },
);

// ---------------------------------------------------------------------------
// Verification by Org B (real Registry API + chain)
// ---------------------------------------------------------------------------
const vStored = await as.bob('POST', `/api/v1/publications/${pub1.id}/verify`, { orgId: orgB.id, source: 'threatshare' });
evidence.verificationStored = vStored.body.verification;
check('Org B: stored copy verifies against the on-chain TAR commitment', vStored.body.verification?.status === 'verified', vStored.body);
check(
  'Verification result names exact TAR, version and time',
  vStored.body.verification?.tarId === pub1.tarId && vStored.body.verification?.tarVersion === pub1.tarVersion && !Number.isNaN(Date.parse(vStored.body.verification?.verifiedAt)),
);
const vBcbcti = await as.bob('POST', `/api/v1/publications/${pub1.id}/verify`, { orgId: orgB.id, source: 'bcbcti' });
check('Org B: the copy served by BCBCTI also verifies', vBcbcti.body.verification?.status === 'verified', vBcbcti.body.verification);

const pubDetail = await as.bob('GET', `/api/v1/publications/${pub1.id}?orgId=${orgB.id}`);
const original = pubDetail.body.stixObject as Record<string, unknown>;
const tampered = { ...original, confidence: Number(original.confidence) === 100 ? 99 : Number(original.confidence) + 1 };
const vTamper = await as.bob('POST', `/api/v1/publications/${pub1.id}/verify`, { orgId: orgB.id, source: 'provided', object: tampered });
evidence.verificationTampered = vTamper.body.verification;
check('Tamper demo: a modified copy (confidence +1) → mismatch', vTamper.body.verification?.status === 'mismatch', vTamper.body.verification);
const vWrongId = await as.bob('POST', `/api/v1/publications/${pub1.id}/verify`, {
  orgId: orgB.id,
  source: 'provided',
  object: { ...original, id: 'indicator--00000000-0000-4000-8000-000000000000' },
});
check('Wrong STIX object id → mismatch', vWrongId.body.verification?.status === 'mismatch', vWrongId.body.verification);

// A Registry API outage must never show green: same API code, Registry pointed at a closed port.
const offline = await buildApp(loadConfig({ ...process.env, REGISTRY_API_BASE_URL: 'http://127.0.0.1:9' }), { startWorker: false });
const off = await offline.inject({
  method: 'POST',
  url: `/api/v1/publications/${pub1.id}/verify`,
  headers: { authorization: `Bearer ${await signIn(people.bob.email, password)}`, 'content-type': 'application/json' },
  payload: { orgId: orgB.id },
});
await offline.close();
check('Registry API unreachable → unavailable (not verified)', off.json().verification?.status === 'unavailable', off.json().verification);

// ---------------------------------------------------------------------------
// Correction (v2) → same STIX id → TAR update; v1 stays verifiable
// ---------------------------------------------------------------------------
const cur = (await as.anna('GET', `/api/v1/threats/${threatId}`)).body.threat;
const v2 = await as.anna('POST', `/api/v1/threats/${threatId}/versions`, {
  title: cur.title,
  description: cur.description ?? '',
  indicatorType: 'domain',
  indicatorValue: domain,
  confidence: 65,
  severity: 'high',
  tlp: 'green',
  sourceNote: cur.sourceNote ?? '',
  expectedVersion: 1,
  changeReason: 'Confidence lowered after partner feedback',
});
check('Correction of a published report creates version 2 and returns it to review', v2.status === 201 && v2.body.threat.currentVersion === 2 && v2.body.threat.status === 'submitted', v2.body);
await as.alice('POST', `/api/v1/threats/${threatId}/review`, { version: 2, decision: 'approved' });
const pub2 = await publishAndWait('v2');
if (pub2) {
  check('Version 2 updates the same TAR (same STIX id, next registry version)', pub2.tarId === pub1.tarId && pub2.tarVersion === pub1.tarVersion + 1, { v1: [pub1.tarId, pub1.tarVersion], v2: [pub2.tarId, pub2.tarVersion] });
  const v2ok = await as.alice('POST', `/api/v1/publications/${pub2.id}/verify`, { orgId: orgA.id });
  check('Version 2 verifies', v2ok.body.verification?.status === 'verified', v2ok.body.verification);
  const v1still = await as.alice('POST', `/api/v1/publications/${pub1.id}/verify`, { orgId: orgA.id });
  check('Version 1 still verifies against TAR version 1 (history preserved)', v1still.body.verification?.status === 'verified', v1still.body.verification);
  const cross = await as.alice('POST', `/api/v1/publications/${pub1.id}/verify`, {
    orgId: orgA.id,
    source: 'provided',
    object: (await as.alice('GET', `/api/v1/publications/${pub2.id}?orgId=${orgA.id}`)).body.stixObject,
  });
  check('The v2 object does not verify against TAR version 1', cross.body.verification?.status === 'mismatch', cross.body.verification);
}

// ---------------------------------------------------------------------------
// Revoking access
// ---------------------------------------------------------------------------
const revokeShare = await as.anna('DELETE', `/api/v1/threats/${threatId}/shares/${shareId}`, { reason: 'End-to-end revocation check' });
const afterRevoke = await as.bob('GET', `/api/v1/shared/${shareId}?orgId=${orgB.id}`);
check('Revoking the share blocks Org B’s future access', revokeShare.status === 200 && afterRevoke.status === 404, { revoke: revokeShare.status, after: afterRevoke.status });

const dash = await as.bob('GET', `/api/v1/dashboard?orgId=${orgB.id}`);
check('Org B dashboard counts its passed verifications from the database', Number(dash.body.summary?.verificationsPassed) >= 2, dash.body.summary);
const notes = await as.alice('GET', `/api/v1/notifications?orgId=${orgA.id}`);
check('Publisher received in-app notifications for registrations', notes.body.notifications?.some((n: { kind: string }) => n.kind === 'publication.registered'), notes.body.notifications?.map((n: { kind: string }) => n.kind));

await app.close();
finish();
