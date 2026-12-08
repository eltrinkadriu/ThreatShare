/**
 * Fill the demo with more synthetic data, on top of `pnpm seed:demo`: reports in every
 * organization in different states, a second sharing group that all three organizations
 * belong to, real BCBCTI registrations and recipient-side verifications.
 *
 *   pnpm seed:fill        (needs DEMO_PASSWORD in .env and the Compellio stack running)
 *
 * Idempotent: does nothing when Org B already has reports. Everything created goes through the
 * real API, so every rule and audit event applies. Only reserved domains and RFC 5737
 * documentation addresses are used.
 *
 * Extra logins (same DEMO_PASSWORD):
 *   demo-dan@threatshare-demo.example.test   Org B analyst
 *   demo-eva@threatshare-demo.example.test   Org C analyst
 */
import { existsSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { buildApp } from '../apps/api/src/app.js';
import { loadConfig } from '../apps/api/src/config.js';
import { adminClient, apiClient, ensureUser, requireEnv, signIn, sleep } from './lib-demo.js';

if (existsSync('.env')) process.loadEnvFile('.env');
requireEnv('SUPABASE_URL', 'SUPABASE_ANON_KEY', 'SUPABASE_SERVICE_ROLE_KEY', 'DEMO_PASSWORD');
const password = process.env.DEMO_PASSWORD!;
if (password.length < 12) {
  console.error('DEMO_PASSWORD must be at least 12 characters');
  process.exit(2);
}
process.env.LOG_LEVEL ??= 'warn';

const app = await buildApp(loadConfig(process.env), { startWorker: true });
await app.listen({ port: 0, host: '127.0.0.1' });
const base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;

const users = {
  alice: ['demo-alice@threatshare-demo.example.test', 'Alice Demo (Org A owner)'],
  anna: ['demo-anna@threatshare-demo.example.test', 'Anna Demo (Org A analyst)'],
  bob: ['demo-bob@threatshare-demo.example.test', 'Bob Demo (Org B owner)'],
  dan: ['demo-dan@threatshare-demo.example.test', 'Dan Demo (Org B analyst)'],
  carol: ['demo-carol@threatshare-demo.example.test', 'Carol Demo (Org C owner)'],
  eva: ['demo-eva@threatshare-demo.example.test', 'Eva Demo (Org C analyst)'],
} as const;
type Who = keyof typeof users;
const admin = adminClient();
const as = {} as Record<Who, ReturnType<typeof apiClient>>;
for (const [k, [email, name]] of Object.entries(users) as [Who, readonly [string, string]][]) {
  await ensureUser(admin, email, password, name);
  as[k] = apiClient(base, await signIn(email, password));
}

function must<T>(r: { status: number; body: T }, ok: number[], what: string): T {
  if (!ok.includes(r.status)) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body)}`);
  return r.body;
}

const orgOf = async (who: Who, slug: string) => {
  const mine = must(await as[who]('GET', '/api/v1/organizations'), [200], 'list orgs') as { organizations: { id: string; slug: string }[] };
  const o = mine.organizations.find((x) => x.slug === slug);
  if (!o) throw new Error(`${who} is not a member of ${slug}; run pnpm seed:demo first`);
  return o;
};
const orgA = await orgOf('alice', 'demo-org-a');
const orgB = await orgOf('bob', 'demo-org-b');
const orgC = await orgOf('carol', 'demo-org-c');

const existingB = must(await as.bob('GET', `/api/v1/threats?orgId=${orgB.id}`), [200], 'feed B') as { threats: unknown[] };
if (existingB.threats.length > 0) {
  console.log(`Org B already has ${existingB.threats.length} report(s); nothing to fill.`);
  await app.close();
  process.exit(0);
}

// Second analysts (so four-eyes review works inside Org B and Org C).
for (const [owner, analyst, org] of [['bob', 'dan', orgB], ['carol', 'eva', orgC]] as const) {
  const inv = await as[owner]('POST', `/api/v1/organizations/${org.id}/invitations`, { email: users[analyst][0], role: 'analyst' });
  if (inv.status === 201) must(await as[analyst]('POST', `/api/v1/organizations/${org.id}/invitation/accept`), [200], `accept ${analyst}`);
}
console.log('analysts ready');

// Group 2: "Regional financial CERT circle" with all three organizations.
const groupName = 'Regional financial CERT circle';
const groups = must(await as.bob('GET', `/api/v1/sharing-groups?orgId=${orgB.id}`), [200], 'groups') as { groups: { id: string; name: string }[] };
let circleId = groups.groups.find((g) => g.name === groupName)?.id;
if (!circleId) {
  circleId = (must(
    await as.bob('POST', '/api/v1/sharing-groups', { orgId: orgB.id, name: groupName, description: 'Synthetic circle of three organizations' }),
    [201],
    'create circle',
  ) as { group: { id: string } }).group.id;
  for (const [who, org] of [['alice', orgA], ['carol', orgC]] as const) {
    must(await as.bob('POST', `/api/v1/sharing-groups/${circleId}/members`, { orgId: orgB.id, organizationSlug: org.slug }), [201], `invite ${org.slug}`);
    must(await as[who]('POST', `/api/v1/sharing-groups/${circleId}/invitation/accept`, { orgId: org.id }), [200], `${org.slug} accepts`);
  }
}
const pilot = (must(await as.alice('GET', `/api/v1/sharing-groups?orgId=${orgA.id}`), [200], 'groups A') as { groups: { id: string; name: string }[] }).groups.find(
  (g) => g.name === 'Demo pilot group',
)?.id;
console.log('sharing groups ready');

// ---------- random but realistic synthetic data ----------
const rnd = <T,>(a: readonly T[]): T => a[Math.floor(Math.random() * a.length)]!;
const int = (lo: number, hi: number) => lo + Math.floor(Math.random() * (hi - lo + 1));
const hex = (n: number) => Array.from({ length: n }, () => '0123456789abcdef'[int(0, 15)]).join('');
const day = 86_400_000;
const brands = ['webmail', 'payroll', 'bank-portal', 'vpn', 'invoice', 'parcel', 'helpdesk', 'sso', 'cloud-drive', 'tax-office', 'e-banking', 'hr-portal'];
const lures = ['Credential-phishing', 'Invoice-fraud', 'Fake-update', 'MFA-bypass', 'Delivery-scam', 'Payroll-diversion'];
const behaviours = ['Beaconing every 30 s', 'DNS tunnelling', 'Staged payload download', 'HTTPS callbacks at night', 'Scanning of the VPN gateway'];
const families = ['loader', 'dropper', 'infostealer', 'remote-access tool', 'banking trojan simulant'];
const domainIoc = () => `${rnd(brands)}-${rnd(['login', 'secure', 'verify', 'portal', 'update'])}-${hex(4)}.demo.example.test`;
const ipIoc = () => `${rnd(['192.0.2', '198.51.100', '203.0.113'])}.${int(1, 254)}`;

type Kind = 'domain' | 'ipv4' | 'sha256';
function body(kind: Kind, tlp: 'white' | 'green' | 'amber') {
  const common = {
    confidence: int(45, 95),
    severity: rnd(['low', 'medium', 'high', 'critical'] as const),
    tlp,
    sourceNote: `Exercise source ${int(1, 9)} (internal note — never shared)`,
    firstSeenAt: new Date(Date.now() - int(1, 10) * day).toISOString(),
    expiresAt: new Date(Date.now() + int(30, 150) * day).toISOString(),
  };
  if (kind === 'domain') {
    const b = rnd(brands);
    return { ...common, title: `${rnd(lures)} domain imitating a ${b} page (synthetic)`, description: `SYNTHETIC DEMO DATA. Lookalike ${b} page seen in a tabletop exercise.`, indicatorType: 'domain', indicatorValue: domainIoc() };
  }
  if (kind === 'ipv4') {
    return { ...common, title: `Command-and-control address from exercise implant (synthetic)`, description: `SYNTHETIC DEMO DATA. ${rnd(behaviours)} to a documentation-range address.`, indicatorType: 'ipv4', indicatorValue: ipIoc() };
  }
  return { ...common, title: `Malicious ${rnd(families)} hash from exercise (synthetic)`, description: 'SYNTHETIC DEMO DATA. SHA-256 of a harmless test file used as a stand-in.', indicatorType: 'sha256', indicatorValue: hex(64) };
}

async function submit(who: Who, org: { id: string }, kind: Kind, tlp: 'white' | 'green' | 'amber') {
  return (must(await as[who]('POST', '/api/v1/threats', { orgId: org.id, ...body(kind, tlp) }), [201], `submit ${kind}`) as { threat: { id: string } }).threat.id;
}
const approve = async (reviewer: Who, id: string, note: string) =>
  must(await as[reviewer]('POST', `/api/v1/threats/${id}/review`, { version: 1, decision: 'approved', confidenceNote: note }), [200], 'approve');
const decide = async (reviewer: Who, id: string, decision: 'rejected' | 'needs_changes', reason: string) =>
  must(await as[reviewer]('POST', `/api/v1/threats/${id}/review`, { version: 1, decision, reason }), [200], decision);

interface Pub { threat: string; who: Who; org: { id: string }; pubId: string }
const pending: Pub[] = [];
async function publish(who: Who, org: { id: string }, threat: string) {
  const pub = (must(await as[who]('POST', `/api/v1/threats/${threat}/publish`), [202], 'publish') as { publication: { id: string } }).publication;
  pending.push({ threat, who, org, pubId: pub.id });
}

// ---------- Org A (anna submits, alice reviews) ----------
const a4 = await submit('anna', orgA, 'domain', 'green');
await approve('alice', a4, 'Matches two exercise sensors');
await publish('anna', orgA, a4);
const a5 = await submit('anna', orgA, 'ipv4', 'green');
await approve('alice', a5, 'Seen in the exercise firewall log');
await publish('anna', orgA, a5);
await submit('anna', orgA, 'domain', 'green'); // waiting for review
await decide('alice', await submit('anna', orgA, 'sha256', 'white'), 'needs_changes', 'Please add the first-seen time and a source note.');
await decide('alice', await submit('anna', orgA, 'ipv4', 'amber'), 'rejected', 'Duplicate of an existing report with weaker evidence.');

// ---------- Org B (dan submits, bob reviews) ----------
const b1 = await submit('dan', orgB, 'domain', 'green');
await approve('bob', b1, 'Confirmed by the bank SOC');
await publish('dan', orgB, b1);
const b2 = await submit('dan', orgB, 'sha256', 'white');
await approve('bob', b2, 'Hash verified in a sandbox');
await publish('dan', orgB, b2);
const b3 = await submit('dan', orgB, 'ipv4', 'amber'); // waiting for review
await as.bob('POST', `/api/v1/threats/${b3}/review/start`);

// ---------- Org C (eva submits, carol reviews) ----------
const c1 = await submit('eva', orgC, 'domain', 'green');
await approve('carol', c1, 'Reported by two partner organizations');
await publish('eva', orgC, c1);
await submit('eva', orgC, 'ipv4', 'green'); // waiting for review

// ---------- wait for real BCBCTI registration ----------
console.log(`waiting for ${pending.length} real BCBCTI registrations …`);
const results = await Promise.all(
  pending.map(async (p) => {
    let status = 'queued';
    for (let i = 0; i < 60 && (status === 'queued' || status === 'submitted'); i++) {
      await sleep(2000);
      const r = await as[p.who]('GET', `/api/v1/publications/${p.pubId}?orgId=${p.org.id}`);
      status = (r.body as { publication: { publicationStatus: string } }).publication.publicationStatus;
    }
    return { ...p, status };
  }),
);
for (const r of results) console.log(`  ${r.threat.slice(0, 8)}: ${r.status}`);

// ---------- sharing ----------
const reg = (t: string) => results.find((r) => r.threat === t && r.status === 'registered');
const share = async (who: Who, t: string, groupId: string | undefined) => {
  if (reg(t) && groupId) must(await as[who]('POST', `/api/v1/threats/${t}/shares`, { groupId }), [201], 'share');
};
await share('anna', a4, pilot);
await share('anna', a4, circleId);
await share('anna', a5, circleId);
await share('dan', b1, circleId);
await share('dan', b2, circleId);
await share('dan', b2, pilot);
await share('eva', c1, circleId);
console.log('reports shared');

// ---------- recipient-side verifications (real chain checks) ----------
const verify = async (who: Who, org: { id: string }, t: string, source: 'threatshare' | 'bcbcti') => {
  const p = reg(t);
  if (!p) return 'skipped';
  const r = await as[who]('POST', `/api/v1/publications/${p.pubId}/verify`, { orgId: org.id, source });
  return (r.body as { verification?: { status: string } }).verification?.status ?? `HTTP ${r.status}`;
};
console.log('verifications:', {
  'A4 by B (stored)': await verify('bob', orgB, a4, 'threatshare'),
  'A5 by C (stored)': await verify('carol', orgC, a5, 'threatshare'),
  'B1 by A (BCBCTI copy)': await verify('alice', orgA, b1, 'bcbcti'),
  'B2 by C (stored)': await verify('carol', orgC, b2, 'threatshare'),
  'C1 by B (stored)': await verify('bob', orgB, c1, 'threatshare'),
});

await app.close();
console.log('\nFilled. Sign in as any demo user; every organization now has reports and shared items.');
