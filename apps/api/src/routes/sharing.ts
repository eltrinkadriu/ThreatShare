import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { TLP_LABELS } from '@threatshare/stix';
import { requireUser } from '../auth.js';
import { isManager } from '../authz.js';
import { AppError, forbidden, notFound } from '../errors.js';
import type { RepoFactory } from '../repo.js';
import type { SharingRepoFactory } from '../sharing-repo.js';

const uuid = z.string().uuid();
const orgQuery = z.object({ orgId: uuid });
const limitQuery = z.object({ orgId: uuid, limit: z.coerce.number().int().min(1).max(200).default(50) });
const groupParams = z.object({ groupId: uuid });
const memberParams = z.object({ groupId: uuid, orgId: uuid });
const shareParams = z.object({ shareId: uuid });
const createGroupBody = z
  .object({
    orgId: uuid,
    name: z.string().trim().min(2).max(120),
    description: z.string().trim().max(2000).optional(),
    sharingPolicy: z.enum(['invite_only', 'approved_members']).default('invite_only'),
  })
  .strict();
const inviteBody = z
  .object({
    orgId: uuid,
    organizationSlug: z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])$/, 'an organization slug'),
  })
  .strict();
const orgBody = z.object({ orgId: uuid }).strict();

function parse<T>(schema: z.ZodType<T>, value: unknown, where: 'body' | 'params' | 'query'): T {
  const r = schema.safeParse(value ?? {});
  if (!r.success) {
    if (where === 'params') throw notFound();
    throw new AppError(400, 'invalid_input', 'Request validation failed', r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })));
  }
  return r.data;
}

export async function sharingRoutes(app: FastifyInstance, opts: { repoFactory: RepoFactory; sharingRepoFactory: SharingRepoFactory }) {
  const repos = (req: FastifyRequest) => {
    const user = requireUser(req);
    return { user, orgs: opts.repoFactory(user, req.id), sharing: opts.sharingRepoFactory(user, req.id) };
  };

  /** Active membership in the explicit organization context, or 404. */
  async function member(r: ReturnType<typeof repos>, orgId: string) {
    const m = await r.orgs.getMyMembership(orgId);
    if (!m || m.status !== 'active') throw notFound('Organization');
    return m;
  }
  async function manager(r: ReturnType<typeof repos>, orgId: string) {
    const m = await member(r, orgId);
    if (!isManager(m.role)) throw forbidden('Only owners and admins can manage sharing groups');
    return m;
  }

  // ---- sharing groups -------------------------------------------------------
  app.get('/api/v1/sharing-groups', async (req) => {
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    await member(r, orgId);
    return { groups: await r.sharing.listGroups(orgId) };
  });

  app.post('/api/v1/sharing-groups', async (req, reply) => {
    const b = parse(createGroupBody, req.body, 'body');
    const r = repos(req);
    await manager(r, b.orgId);
    const group = await r.sharing.createGroup(b.orgId, b.name, b.description, b.sharingPolicy);
    return reply.status(201).send({ group });
  });

  app.get('/api/v1/sharing-groups/:groupId', async (req) => {
    const { groupId } = parse(groupParams, req.params, 'params');
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    await member(r, orgId);
    const g = await r.sharing.getGroup(orgId, groupId);
    if (!g) throw notFound('Sharing group');
    return g;
  });

  app.post('/api/v1/sharing-groups/:groupId/members', { config: { rateLimit: { max: 20, timeWindow: '1 minute' } } }, async (req, reply) => {
    const { groupId } = parse(groupParams, req.params, 'params');
    const b = parse(inviteBody, req.body, 'body');
    const r = repos(req);
    await manager(r, b.orgId);
    return reply.status(201).send({ membership: await r.sharing.inviteOrganization(b.orgId, groupId, b.organizationSlug) });
  });

  app.post('/api/v1/sharing-groups/:groupId/invitation/accept', async (req) => {
    const { groupId } = parse(groupParams, req.params, 'params');
    const { orgId } = parse(orgBody, req.body, 'body');
    const r = repos(req);
    await manager(r, orgId);
    return { membership: await r.sharing.respondToGroupInvitation(orgId, groupId, true) };
  });

  app.post('/api/v1/sharing-groups/:groupId/invitation/decline', async (req) => {
    const { groupId } = parse(groupParams, req.params, 'params');
    const { orgId } = parse(orgBody, req.body, 'body');
    const r = repos(req);
    await manager(r, orgId);
    return { membership: await r.sharing.respondToGroupInvitation(orgId, groupId, false) };
  });

  // Remove an organization (owner organization) or leave (the member organization itself).
  // ?orgId= is the caller's acting organization; :orgId in the path is the member removed.
  app.delete('/api/v1/sharing-groups/:groupId/members/:orgId', async (req) => {
    const { groupId, orgId: memberOrgId } = parse(memberParams, req.params, 'params');
    const { orgId } = parse(z.object({ actingOrgId: uuid }).transform((q) => ({ orgId: q.actingOrgId })), req.query, 'query');
    const r = repos(req);
    await manager(r, orgId);
    return { membership: await r.sharing.removeMember(orgId, groupId, memberOrgId) };
  });

  // ---- feed of reports shared WITH the organization -------------------------
  app.get('/api/v1/shared', async (req) => {
    const { orgId, limit } = parse(limitQuery, req.query, 'query');
    const r = repos(req);
    await member(r, orgId);
    const items = await r.sharing.listShared(orgId, limit);
    // Feed rows never carry the indicator value.
    return { threats: items.map((t) => ({ ...t, tlpLabel: TLP_LABELS[t.tlp as keyof typeof TLP_LABELS] ?? t.tlp })) };
  });

  app.get('/api/v1/shared/:shareId', async (req) => {
    const { shareId } = parse(shareParams, req.params, 'params');
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    await member(r, orgId);
    const t = await r.sharing.getShared(orgId, shareId);
    if (!t) throw notFound('Shared report');
    // Defence in depth: the SQL function already strips the internal note.
    const { sourceNote: _drop, ...content } = t.version.content as Record<string, unknown> & { sourceNote?: unknown };
    const tlp = content.tlp as keyof typeof TLP_LABELS;
    return { ...t, version: { ...t.version, content }, tlpLabel: TLP_LABELS[tlp] ?? String(tlp) };
  });

  app.get('/api/v1/shared/:shareId/stix', async (req, reply) => {
    const { shareId } = parse(shareParams, req.params, 'params');
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    await member(r, orgId);
    const t = await r.sharing.getShared(orgId, shareId);
    if (!t) throw notFound('Shared report');
    return reply
      .header('content-type', 'application/stix+json;version=2.1')
      .header('content-disposition', `attachment; filename="threatshare-${t.report.id}-v${t.version.versionNumber}.stix.json"`)
      .send(JSON.stringify(t.version.stixBundle, null, 2));
  });

  // ---- notifications and dashboard ------------------------------------------
  app.get('/api/v1/notifications', async (req) => {
    const { orgId, limit } = parse(limitQuery, req.query, 'query');
    const r = repos(req);
    await member(r, orgId);
    return { notifications: await r.sharing.listNotifications(orgId, limit) };
  });

  app.get('/api/v1/dashboard', async (req) => {
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    const m = await member(r, orgId);
    return { role: m.role, summary: await r.sharing.dashboard(orgId) };
  });
}
