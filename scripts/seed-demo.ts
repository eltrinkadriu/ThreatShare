/**
 * Seed the two-minute demo (spec §16): synthetic organizations, users, a sharing group and a
 * few synthetic threat reports, created through the real API (so every rule and audit event
 * applies) with real BCBCTI registration.
 *
 *   DEMO_PASSWORD=<at least 12 chars, keep it in .env> pnpm seed:demo
 *
 * Idempotent: users are created or have their password reset; organizations are reused by slug;
 * reports are only created when Org A has none yet.
 *
 * Logins (all synthetic, reserved .example.test domain):
 *   demo-alice@threatshare-demo.example.test  Org A owner (reviewer)
 *   demo-anna@threatshare-demo.example.test   Org A analyst (submitter)
 *   demo-bob@threatshare-demo.example.test    Org B owner (recipient)
 *   demo-carol@threatshare-demo.example.test  Org C owner (outside the group)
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
  carol: ['demo-carol@threatshare-demo.example.test', 'Carol Demo (Org C owner)'],
} as const;
type Who = keyof typeof users;
const admin = adminClient();
const as = {} as Record<Who, ReturnType<typeof apiClient>>;
for (const [k, [email, name]] of Object.entries(users) as [Who, readonly [string, string]][]) {
  await ensureUser(admin, email, password, name);
  as[k] = apiClient(base, await signIn(email, password));
}
console.log('users ready');

function must<T>(r: { status: number; body: T }, ok: number[], what: string): T {
  if (!ok.includes(r.status)) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body)}`);
  return r.body;
}

async function org(who: Who, slug: string, name: string, type: string) {
  const mine = must(await as[who]('GET', '/api/v1/organizations'), [200], 'list orgs') as { organizations: { id: string; slug: string }[] };
  const found = mine.organizations.find((o) => o.slug === slug);
  if (found) return found;
  return (must(await as[who]('POST', '/api/v1/organizations', { name, slug, organizationType: type }), [201], `create ${slug}`) as {
    organization: { id: string; slug: string };
  }).organization;
}
const orgA = await org('alice', 'demo-org-a', 'Demo Org A — synthetic security provider', 'mssp');
const orgB = await org('bob', 'demo-org-b', 'Demo Org B — synthetic software company', 'software_company');
const orgC = await org('carol', 'demo-org-c', 'Demo Org C — synthetic outsider', 'other');

const inv = await as.alice('POST', `/api/v1/organizations/${orgA.id}/invitations`, { email: users.anna[0], role: 'analyst' });
if (inv.status === 201) must(await as.anna('POST', `/api/v1/organizations/${orgA.id}/invitation/accept`), [200], 'accept analyst');
console.log('organizations ready', { A: orgA.slug, B: orgB.slug, C: orgC.slug });

// Sharing group A → B (C stays outside).
const groups = must(await as.alice('GET', `/api/v1/sharing-groups?orgId=${orgA.id}`), [200], 'groups') as { groups: { id: string; name: string }[] };
let groupId = groups.groups.find((g) => g.name === 'Demo pilot group')?.id;
if (!groupId) {
  groupId = (must(
    await as.alice('POST', '/api/v1/sharing-groups', { orgId: orgA.id, name: 'Demo pilot group', description: 'Synthetic two-organization pilot' }),
    [201],
    'create group',
  ) as { group: { id: string } }).group.id;
  must(await as.alice('POST', `/api/v1/sharing-groups/${groupId}/members`, { orgId: orgA.id, organizationSlug: orgB.slug }), [201], 'invite B');
  must(await as.bob('POST', `/api/v1/sharing-groups/${groupId}/invitation/accept`, { orgId: orgB.id }), [200], 'B accepts');
}
console.log('sharing group ready');

const existing = must(await as.alice('GET', `/api/v1/threats?orgId=${orgA.id}`), [200], 'feed') as { threats: unknown[] };
if (existing.threats.length > 0) {
  console.log(`Org A already has ${existing.threats.length} report(s); not adding more.`);
} else {
  const submit = async (body: Record<string, unknown>) =>
    (must(await as.anna('POST', '/api/v1/threats', { orgId: orgA.id, ...body }), [201], 'submit') as { threat: { id: string } }).threat.id;
  const day = 86_400_000;

  // Random but realistic synthetic data. Only reserved domains and RFC 5737 documentation
  // addresses are used, so the synthetic-data safety rule always holds.
  const rnd = <T,>(a: readonly T[]): T => a[Math.floor(Math.random() * a.length)]!;
  const int = (lo: number, hi: number) => lo + Math.floor(Math.random() * (hi - lo + 1));
  const hex = (n: number) => Array.from({ length: n }, () => '0123456789abcdef'[int(0, 15)]).join('');
  const brand = rnd(['webmail', 'payroll', 'bank-portal', 'vpn', 'invoice', 'parcel', 'helpdesk', 'sso', 'cloud-drive']);
  const lure = rnd(['credential-phishing', 'invoice-fraud', 'fake-update', 'MFA-bypass', 'delivery-scam']);
  const c2 = rnd(['beaconing every 30 s', 'beaconing every 60 s', 'DNS tunnelling', 'staged payload download', 'HTTPS callbacks at night']);
  const family = rnd(['loader', 'dropper', 'infostealer', 'wiper simulant', 'remote-access tool']);
  const domain = `${brand}-${rnd(['login', 'secure', 'verify', 'portal', 'update'])}-${hex(4)}.demo.example.test`;
  const ip = `${rnd(['192.0.2', '198.51.100', '203.0.113'])}.${int(1, 254)}`;
  const sha = hex(64);

  // 1. Published, registered and shared with Org B.
  const t1 = await submit({
    title: `${lure} domain imitating a ${brand} login (synthetic)`,
    description: `SYNTHETIC DEMO DATA. Lookalike ${brand} page observed in a tabletop exercise.`,
    indicatorType: 'domain',
    indicatorValue: domain,
    confidence: int(60, 95),
    severity: rnd(['medium', 'high', 'critical'] as const),
    tlp: rnd(['white', 'green'] as const),
    sourceNote: `Exercise mailbox ${int(1, 9)} (internal note — never shared)`,
    firstSeenAt: new Date(Date.now() - int(1, 6) * day).toISOString(),
    expiresAt: new Date(Date.now() + int(30, 120) * day).toISOString(),
  });
  must(await as.alice('POST', `/api/v1/threats/${t1}/review`, { version: 1, decision: 'approved', confidenceNote: 'Seen by two exercise sensors' }), [200], 'approve t1');
  const pub = (must(await as.anna('POST', `/api/v1/threats/${t1}/publish`), [202], 'publish t1') as { publication: { id: string } }).publication;
  let status = 'queued';
  for (let i = 0; i < 60 && (status === 'queued' || status === 'submitted'); i++) {
    await sleep(2000);
    status = ((await as.anna('GET', `/api/v1/publications/${pub.id}?orgId=${orgA.id}`)).body as { publication: { publicationStatus: string } }).publication
      .publicationStatus;
  }
  console.log(`report 1 publication: ${status}`);
  must(await as.anna('POST', `/api/v1/threats/${t1}/shares`, { groupId }), [201], 'share t1');

  // 2. Awaiting review (for the review step of the demo).
  await submit({
    title: 'Command-and-control address from exercise implant (synthetic)',
    description: `SYNTHETIC DEMO DATA. ${c2[0]!.toUpperCase()}${c2.slice(1)} to a documentation-range address.`,
    indicatorType: 'ipv4',
    indicatorValue: ip,
    confidence: int(40, 75),
    severity: rnd(['low', 'medium', 'high'] as const),
    tlp: 'amber',
  });

  // 3. Approved, not yet published (for the live publishing step).
  const t3 = await submit({
    title: `Malicious ${family} hash from exercise (synthetic)`,
    description: 'SYNTHETIC DEMO DATA. SHA-256 of a harmless test file used as a stand-in.',
    indicatorType: 'sha256',
    indicatorValue: sha,
    confidence: int(55, 90),
    severity: rnd(['medium', 'high', 'critical'] as const),
    tlp: 'white',
  });
  must(await as.alice('POST', `/api/v1/threats/${t3}/review`, { version: 1, decision: 'approved' }), [200], 'approve t3');
  console.log('synthetic reports created');
}

await app.close();
console.log('\nDemo ready. Sign in at http://localhost:5173 with the demo-*@threatshare-demo.example.test users and DEMO_PASSWORD.');
