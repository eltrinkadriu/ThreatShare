import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { ORG_ROLES } from '@threatshare/shared';
import { requireUser } from '../auth.js';
import { assertActive, assertCanInvite, assertCanUpdateMember, isManager } from '../authz.js';
import { AppError, notFound } from '../errors.js';
import { ORGANIZATION_TYPES, type OrgRepository, type RepoFactory } from '../repo.js';

const uuid = z.string().uuid();
const orgParams = z.object({ orgId: uuid });
const memberParams = z.object({ orgId: uuid, memberId: uuid });

const createOrgBody = z
  .object({
    name: z.string().trim().min(2).max(120),
    slug: z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])$/, 'lowercase letters, digits and hyphens, 2–48 characters'),
    description: z.string().trim().max(2000).optional(),
    organizationType: z.enum(ORGANIZATION_TYPES).default('other'),
  })
  .strict();

const inviteBody = z
  .object({
    email: z.string().trim().toLowerCase().email().max(254),
    role: z.enum(['admin', 'analyst', 'viewer']),
  })
  .strict();

const updateMemberBody = z
  .object({
    role: z.enum(ORG_ROLES).optional(),
    status: z.enum(['active', 'suspended']).optional(),
  })
  .strict()
  .refine((b) => b.role !== undefined || b.status !== undefined, 'role or status is required');

function parse<T>(schema: z.ZodType<T>, value: unknown, where: 'body' | 'params'): T {
  const r = schema.safeParse(value);
  if (!r.success) {
    if (where === 'params') throw notFound();
    throw new AppError(
      400,
      'invalid_input',
      'Request validation failed',
      r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    );
  }
  return r.data;
}

export async function organizationRoutes(app: FastifyInstance, opts: { repoFactory: RepoFactory }) {
  const repo = (req: FastifyRequest): OrgRepository => opts.repoFactory(requireUser(req), req.id);

  /** Active membership in :orgId, or 404 so non-members cannot probe which organizations exist. */
  async function activeMembership(r: OrgRepository, orgId: string) {
    const m = await r.getMyMembership(orgId);
    if (!m || m.status !== 'active') throw notFound('Organization');
    return m;
  }

  app.get('/api/v1/me', async (req) => {
    const user = requireUser(req);
    const r = repo(req);
    const [profile, memberships] = await Promise.all([r.getProfile(), r.listMyMemberships()]);
    return {
      user: { id: user.id, email: user.email, displayName: profile?.displayName ?? null },
      memberships: memberships.map((m) => ({
        membershipId: m.id,
        role: m.role,
        status: m.status,
        organization: m.organization,
      })),
    };
  });

  app.get('/api/v1/organizations', async (req) => {
    const memberships = await repo(req).listMyMemberships();
    return {
      organizations: memberships
        .filter((m) => m.status === 'active')
        .map((m) => ({ ...m.organization, role: m.role })),
    };
  });

  app.post('/api/v1/organizations', async (req, reply) => {
    const body = parse(createOrgBody, req.body, 'body');
    const org = await repo(req).createOrganization(body);
    req.log.info({ orgId: org.id }, 'organization created');
    return reply.status(201).send({ organization: { ...org, role: 'owner' } });
  });

  app.get('/api/v1/organizations/:orgId', async (req) => {
    const { orgId } = parse(orgParams, req.params, 'params');
    const r = repo(req);
    const membership = await activeMembership(r, orgId);
    const org = await r.getOrganization(orgId);
    if (!org) throw notFound('Organization');
    return { organization: { ...org, role: membership.role } };
  });

  app.get('/api/v1/organizations/:orgId/members', async (req) => {
    const { orgId } = parse(orgParams, req.params, 'params');
    const r = repo(req);
    const me = await activeMembership(r, orgId);
    const members = await r.listMembers(orgId);
    // Defence in depth: the SQL function already hides emails from non-managers.
    return { members: isManager(me.role) ? members : members.map((m) => ({ ...m, email: null })) };
  });

  app.post(
    '/api/v1/organizations/:orgId/invitations',
    { config: { rateLimit: { max: 20, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const { orgId } = parse(orgParams, req.params, 'params');
      const body = parse(inviteBody, req.body, 'body');
      const r = repo(req);
      const me = await activeMembership(r, orgId);
      assertCanInvite(me, body.role);
      const membership = await r.inviteMember(orgId, body.email, body.role);
      return reply.status(201).send({ membership });
    },
  );

  app.post('/api/v1/organizations/:orgId/invitation/accept', async (req) => {
    const { orgId } = parse(orgParams, req.params, 'params');
    return repo(req).respondToInvitation(orgId, true);
  });

  app.post('/api/v1/organizations/:orgId/invitation/decline', async (req) => {
    const { orgId } = parse(orgParams, req.params, 'params');
    return repo(req).respondToInvitation(orgId, false);
  });

  app.patch('/api/v1/organizations/:orgId/members/:memberId', async (req) => {
    const { orgId, memberId } = parse(memberParams, req.params, 'params');
    const body = parse(updateMemberBody, req.body, 'body');
    const r = repo(req);
    const me = await activeMembership(r, orgId);
    assertActive(me);
    const target = await r.getMembership(memberId);
    // A membership id from another organization is treated as unknown.
    if (!target || target.organizationId !== orgId) throw notFound('Member');
    assertCanUpdateMember(me, target, body);
    const membership = await r.updateMembership(memberId, body);
    return { membership };
  });
}
