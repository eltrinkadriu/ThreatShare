/**
 * Data for recording the demo video: clean synthetic organizations with their reports registered
 * on the chain that .env points to, so every "Verify" button works on camera.
 *
 *   pnpm seed:video        (needs DEMO_PASSWORD in .env and the Compellio stack running)
 *
 * Safe to run again between takes: existing reports are kept, and it only tops up what a take
 * uses (reports waiting for review, one approved report ready to publish).
 *
 * Why not seed:demo? Those reports were registered on the throwaway local Anvil chain, so they no
 * longer verify when the stack runs on Etherlink Shadownet.
 *
 * Logins (all synthetic, password = DEMO_PASSWORD):
 *   video-arta@threatshare-demo.example.test    Demo Bank One, analyst  (submits)
 *   video-driton@threatshare-demo.example.test  Demo Bank One, owner    (reviews, publishes)
 *   video-mimoza@threatshare-demo.example.test  Demo Bank Two, owner    (receives, verifies)
 *   video-besa@threatshare-demo.example.test    Demo Bank Two, analyst
 *   video-vesa@threatshare-demo.example.test    Demo Outsider, owner    (not in the group)
 */
import { existsSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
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

const config = loadConfig(process.env);
const app = await buildApp(config, { startWorker: true });
await app.listen({ port: 0, host: '127.0.0.1' });
const base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;

const users = {
  arta: ['video-arta@threatshare-demo.example.test', 'Arta Demo'],
  driton: ['video-driton@threatshare-demo.example.test', 'Driton Demo'],
  mimoza: ['video-mimoza@threatshare-demo.example.test', 'Mimoza Demo'],
  besa: ['video-besa@threatshare-demo.example.test', 'Besa Demo'],
  vesa: ['video-vesa@threatshare-demo.example.test', 'Vesa Demo'],
} as const;
type Who = keyof typeof users;
interface Org {
  id: string;
  slug: string;
}
const admin = adminClient();
const as = {} as Record<Who, ReturnType<typeof apiClient>>;
for (const [k, [email, name]] of Object.entries(users) as [Who, readonly [string, string]][]) {
  await ensureUser(admin, email, password, name);
  as[k] = apiClient(base, await signIn(email, password));
}

function must<T = any>(r: { status: number; body: T }, ok: number[], what: string): T {
  if (!ok.includes(r.status)) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.body)}`);
  return r.body;
}

async function org(who: Who, slug: string, name: string): Promise<Org> {
  const mine = must(await as[who]('GET', '/api/v1/organizations'), [200], 'list orgs');
  const found = mine.organizations.find((o: Org) => o.slug === slug);
  if (found) return found;
  return must(await as[who]('POST', '/api/v1/organizations', { name, slug, organizationType: 'other' }), [201], `create ${slug}`).organization;
}
const one = await org('driton', 'demo-bank-one', 'Demo Bank One');
const two = await org('mimoza', 'demo-bank-two', 'Demo Bank Two');
await org('vesa', 'demo-outsider', 'Demo Outsider');

for (const [owner, analyst, o] of [['driton', 'arta', one], ['mimoza', 'besa', two]] as const) {
  const inv = await as[owner]('POST', `/api/v1/organizations/${o.id}/invitations`, { email: users[analyst][0], role: 'analyst' });
  if (inv.status === 201) must(await as[analyst]('POST', `/api/v1/organizations/${o.id}/invitation/accept`), [200], `accept ${analyst}`);
}

const groupName = 'Banking sector pilot';
const groups = must(await as.driton('GET', `/api/v1/sharing-groups?orgId=${one.id}`), [200], 'groups');
let groupId: string | undefined = groups.groups.find((g: { name: string }) => g.name === groupName)?.id;
if (!groupId) {
  groupId = must(
    await as.driton('POST', '/api/v1/sharing-groups', { orgId: one.id, name: groupName, description: 'Synthetic two-bank pilot' }),
    [201],
    'create group',
  ).group.id as string;
  must(await as.driton('POST', `/api/v1/sharing-groups/${groupId}/members`, { orgId: one.id, organizationSlug: two.slug }), [201], 'invite Bank Two');
  must(await as.mimoza('POST', `/api/v1/sharing-groups/${groupId}/invitation/accept`, { orgId: two.id }), [200], 'Bank Two accepts');
}
console.log('organizations and sharing group ready');

// ---------- synthetic reports: reserved domains and RFC 5737 addresses only ----------
const day = 86_400_000;
const tag = () => randomBytes(2).toString('hex');
const host = () => 1 + (randomBytes(1)[0]! % 254);
const SYN = 'Synthetic demo data.';
const when = (seen: number, ttl: number) => ({
  firstSeenAt: new Date(Date.now() - seen * day).toISOString(),
  expiresAt: new Date(Date.now() + ttl * day).toISOString(),
});
const R = {
  ebanking: () => ({
    title: 'Phishing site imitating an e-banking login',
    description: `${SYN} Customers receive an SMS about a "blocked card" that links to a copy of the e-banking login page.`,
    indicatorType: 'domain', indicatorValue: `ebanking-verify-${tag()}.demo.example.test`,
    confidence: 85, severity: 'high', tlp: 'green', sourceNote: 'Reported by branch staff, ticket INT-2041', ...when(2, 60),
  }),
  c2: () => ({
    title: 'Command-and-control server of a banking trojan',
    description: `${SYN} Infected workstations call this address over HTTPS every 60 seconds.`,
    indicatorType: 'ipv4', indicatorValue: `203.0.113.${host()}`,
    confidence: 75, severity: 'critical', tlp: 'green', sourceNote: 'Firewall log, SOC shift B', ...when(1, 30),
  }),
  trojan: () => ({
    title: 'Banking trojan sent as a fake invoice',
    description: `${SYN} Attachment "fatura.zip" in e-mails to the finance department.`,
    indicatorType: 'sha256', indicatorValue: randomBytes(32).toString('hex'),
    confidence: 90, severity: 'critical', tlp: 'white', sourceNote: 'Mail gateway quarantine', ...when(3, 120),
  }),
  kit: () => ({
    title: 'Card-data phishing page (parcel delivery scam)',
    description: `${SYN} Asks for a small customs fee and collects the card number and SMS code.`,
    indicatorType: 'url', indicatorValue: `https://parcel-fee-${tag()}.demo.example.test/pay`,
    confidence: 80, severity: 'high', tlp: 'green', sourceNote: 'Customer complaint, call centre', ...when(1, 45),
  }),
  loan: () => ({
    title: 'Fake loan-offer site collecting personal IDs',
    description: `${SYN} Social-media ads lead to a form that asks for an ID scan and an account number.`,
    indicatorType: 'domain', indicatorValue: `fast-loan-${tag()}.demo.example.test`,
    confidence: 65, severity: 'medium', tlp: 'green', sourceNote: 'Marketing team', ...when(1, 60),
  }),
  scan: () => ({
    title: 'Password guessing against the VPN gateway',
    description: `${SYN} About 4,000 failed logins in one night from a single address.`,
    indicatorType: 'ipv4', indicatorValue: `198.51.100.${host()}`,
    confidence: 55, severity: 'medium', tlp: 'amber', sourceNote: 'VPN log', ...when(1, 14),
  }),
  payroll: () => ({
    title: 'Payroll-diversion e-mail domain',
    description: `${SYN} HR is asked to change an employee's salary account.`,
    indicatorType: 'domain', indicatorValue: `hr-payroll-${tag()}.demo.example.test`,
    confidence: 70, severity: 'high', tlp: 'green', sourceNote: 'HR mailbox', ...when(4, 60),
  }),
  ransom: () => ({
    title: 'Ransomware loader found on a test server',
    description: `${SYN} Stopped by endpoint protection before execution.`,
    indicatorType: 'sha256', indicatorValue: randomBytes(32).toString('hex'),
    confidence: 88, severity: 'critical', tlp: 'white', sourceNote: 'EDR alert', ...when(2, 120),
  }),
} satisfies Record<string, () => Record<string, unknown>>;

const submit = async (who: Who, o: Org, report: Record<string, unknown>): Promise<string> =>
  must(await as[who]('POST', '/api/v1/threats', { orgId: o.id, ...report }), [201], 'submit').threat.id;
const approve = async (who: Who, id: string, confidenceNote: string, version = 1) =>
  must(await as[who]('POST', `/api/v1/threats/${id}/review`, { version, decision: 'approved', confidenceNote }), [200], 'approve');
const decide = async (who: Who, id: string, decision: string, reason: string) =>
  must(await as[who]('POST', `/api/v1/threats/${id}/review`, { version: 1, decision, reason }), [200], decision);

/** Publish one report and wait for its real registration (one at a time: the Registry API is serial). */
async function publish(who: Who, o: Org, id: string): Promise<string> {
  const pubId: string = must(await as[who]('POST', `/api/v1/threats/${id}/publish`), [202], 'publish').publication.id;
  for (let i = 0; i < 90; i++) {
    await sleep(2000);
    const p = must(await as[who]('GET', `/api/v1/publications/${pubId}?orgId=${o.id}`), [200], 'publication').publication;
    if (p.publicationStatus === 'registered') {
      console.log(`  registered ${p.tarId} v${p.tarVersion}`);
      return pubId;
    }
    if (p.publicationStatus === 'failed') throw new Error(`publication failed: ${p.errorCode} ${p.errorMessage}`);
  }
  throw new Error('publication not registered after 3 minutes');
}
const share = async (who: Who, id: string) => must(await as[who]('POST', `/api/v1/threats/${id}/shares`, { groupId }), [201], 'share');
async function verify(who: Who, o: Org, pubId: string, source: string, expected: string, object?: unknown) {
  const v = must(await as[who]('POST', `/api/v1/publications/${pubId}/verify`, { orgId: o.id, source, ...(object ? { object } : {}) }), [200], 'verify');
  console.log(`  ${who} verifies (${source}): ${v.verification.status}`);
  if (v.verification.status !== expected) throw new Error(`expected ${expected}: ${v.verification.message}`);
}

type FeedRow = { id: string; status: string };
const feed = async (who: Who, o: Org): Promise<FeedRow[]> =>
  must(await as[who]('GET', `/api/v1/threats?orgId=${o.id}&limit=100`), [200], 'feed').threats.filter(
    (t: { publisherOrganizationId: string }) => t.publisherOrganizationId === o.id,
  );

if (!(await feed('arta', one)).some((t) => t.status === 'published')) {
  console.log(`registering reports on chain ${config.CHAIN_ID} …`);
  // Bank One: a report with a correction (TAR version 2), then two more.
  const first = R.ebanking();
  const t1 = await submit('arta', one, first);
  await approve('driton', t1, 'Two customers confirmed the SMS');
  await publish('arta', one, t1);
  must(
    await as.arta('POST', `/api/v1/threats/${t1}/versions`, { ...first, confidence: 95, expectedVersion: 1, changeReason: 'Confirmed by a third customer report' }),
    [200, 201],
    'correction',
  );
  await approve('driton', t1, 'Third independent report', 2);
  const p1 = await publish('arta', one, t1);
  await share('arta', t1);

  const t2 = await submit('arta', one, R.c2());
  await approve('driton', t2, 'Seen in our firewall log');
  const p2 = await publish('arta', one, t2);
  await share('arta', t2);

  const t3 = await submit('arta', one, R.trojan());
  await approve('driton', t3, 'Confirmed in the sandbox');
  const p3 = await publish('arta', one, t3);
  await share('arta', t3);

  await decide('driton', await submit('arta', one, R.loan()), 'needs_changes', 'Please add when it was first seen.');

  // Bank Two publishes too, so sharing goes both ways.
  const t4 = await submit('besa', two, R.payroll());
  await approve('mimoza', t4, 'Confirmed by HR');
  const p4 = await publish('besa', two, t4);
  await share('besa', t4);

  console.log('recipient checks:');
  await verify('mimoza', two, p1, 'threatshare', 'verified');
  await verify('mimoza', two, p2, 'bcbcti', 'verified');
  await verify('besa', two, p3, 'threatshare', 'verified');
  await verify('driton', one, p4, 'threatshare', 'verified');
  const copy = must(await as.mimoza('GET', `/api/v1/publications/${p2}?orgId=${two.id}`), [200], 'publication').stixObject;
  await verify('mimoza', two, p2, 'provided', 'mismatch', { ...copy, confidence: 10 });
}

// ---------- top up what each take of the video uses ----------
const mine = await feed('arta', one);
if (!mine.some((t) => t.status === 'approved')) {
  await approve('driton', await submit('arta', one, R.ransom()), 'Confirmed by endpoint protection');
  console.log('added: approved report, ready to publish');
}
const waiting = mine.filter((t) => t.status === 'submitted' || t.status === 'under_review').length;
for (const make of [R.kit, R.scan].slice(0, Math.max(0, 2 - waiting))) {
  await submit('arta', one, make());
  console.log('added: report waiting for review');
}

await app.close();
console.log(`\nReady to record. Open ${config.CORS_ORIGIN} and sign in as video-arta, video-driton, video-mimoza or video-vesa`);
console.log('(@threatshare-demo.example.test) with the DEMO_PASSWORD from .env.');
process.exit(0);
