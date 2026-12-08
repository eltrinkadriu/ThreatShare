import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { INDICATOR_TYPES, type OrgRole } from '@threatshare/shared';
import { SEVERITIES, TLP_LABELS } from '@threatshare/stix';
import { requireUser } from '../auth.js';
import { AppError, forbidden, notFound } from '../errors.js';
import type { RepoFactory } from '../repo.js';
import type { PublicationRepoFactory } from '../publication-repo.js';
import type { SharingRepoFactory } from '../sharing-repo.js';
import type { ThreatRepoFactory, ThreatReport } from '../threat-repo.js';
import {
  isContributor,
  prepareThreat,
  publishBlockers,
  shareBlockers,
  threatFieldsSchema,
  threatPermissions,
  type PublishableTlp,
} from '../threats.js';

const uuid = z.string().uuid();
const idParams = z.object({ threatId: uuid });

const STATUSES = ['submitted', 'under_review', 'changes_requested', 'approved', 'rejected', 'published', 'revoked', 'expired'] as const;

const listQuery = z.object({
  orgId: uuid,
  status: z
    .string()
    .optional()
    .transform((s) => (s ? s.split(',').map((x) => x.trim()) : undefined))
    .pipe(z.array(z.enum(STATUSES)).max(STATUSES.length).optional()),
  severity: z.enum(SEVERITIES).optional(),
  indicatorType: z.enum(INDICATOR_TYPES).optional(),
  q: z.string().trim().max(100).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

const submitBody = threatFieldsSchema.extend({ orgId: uuid });
const versionBody = threatFieldsSchema.extend({
  expectedVersion: z.number().int().positive(),
  changeReason: z.string().trim().min(3).max(1000),
});
const reviewBody = z
  .object({
    version: z.number().int().positive(),
    decision: z.enum(['approved', 'rejected', 'needs_changes']),
    reason: z.string().trim().max(2000).optional(),
    confidenceNote: z.string().trim().max(1000).optional(),
  })
  .strict()
  .refine((b) => b.decision === 'approved' || (b.reason && b.reason.length >= 3), {
    message: 'a reason is required to reject or request changes',
    path: ['reason'],
  });
const stixQuery = z.object({ version: z.coerce.number().int().positive().optional() });
const reasonBody = z.object({ reason: z.string().trim().min(3).max(1000) }).strict();
const shareBody = z.object({ groupId: uuid }).strict();
const shareParams = z.object({ threatId: uuid, shareId: uuid });

function parse<T>(schema: z.ZodType<T>, value: unknown, where: 'body' | 'params' | 'query'): T {
  const r = schema.safeParse(value ?? {});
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

/** Feed rows never include the indicator value or internal notes. */
function feedItem(r: ThreatReport) {
  return {
    id: r.id,
    title: r.title,
    indicatorType: r.indicatorType,
    severity: r.severity,
    confidence: r.confidence,
    tlp: r.tlp,
    tlpLabel: TLP_LABELS[r.tlp],
    status: r.status,
    currentVersion: r.currentVersion,
    publisherOrganizationId: r.publisherOrganizationId,
    updatedAt: r.updatedAt,
  };
}

export interface ThreatRouteOptions {
  repoFactory: RepoFactory;
  threatRepoFactory: ThreatRepoFactory;
  publicationRepoFactory: PublicationRepoFactory;
  sharingRepoFactory: SharingRepoFactory;
  syntheticOnly: boolean;
  maxPublishTlp: PublishableTlp;
  collectionId: string;
  /** Called after a publication is queued so the worker picks it up without waiting a full interval. */
  onPublicationQueued?: () => void;
}

export async function threatRoutes(app: FastifyInstance, opts: ThreatRouteOptions) {
  const repos = (req: FastifyRequest) => {
    const user = requireUser(req);
    return {
      user,
      orgs: opts.repoFactory(user, req.id),
      threats: opts.threatRepoFactory(user, req.id),
      publications: opts.publicationRepoFactory(user, req.id),
      sharing: opts.sharingRepoFactory(user, req.id),
    };
  };

  /** Caller's active role in an organization, or 404 (existence not revealed). */
  async function activeRole(orgs: ReturnType<typeof repos>['orgs'], orgId: string): Promise<OrgRole> {
    const m = await orgs.getMyMembership(orgId);
    if (!m || m.status !== 'active') throw notFound('Organization');
    return m.role;
  }

  async function publisherInfo(orgs: ReturnType<typeof repos>['orgs'], orgId: string) {
    const org = await orgs.getOrganization(orgId);
    if (!org) throw notFound('Organization');
    return { organizationId: org.id, name: org.name, createdAt: org.createdAt };
  }

  /** Load a report the caller can see (RLS), plus their role in the publisher organization. */
  async function loadThreat(r: ReturnType<typeof repos>, threatId: string) {
    const report = await r.threats.get(threatId);
    if (!report) throw notFound('Threat report');
    const m = await r.orgs.getMyMembership(report.publisherOrganizationId);
    const role = m && m.status === 'active' ? m.role : null;
    return { report, role };
  }

  app.get('/api/v1/threats', async (req) => {
    const q = parse(listQuery, req.query, 'query');
    const r = repos(req);
    await activeRole(r.orgs, q.orgId);
    const rows = await r.threats.list({
      orgId: q.orgId,
      statuses: q.status,
      severity: q.severity,
      indicatorType: q.indicatorType,
      q: q.q,
      limit: q.limit,
    });
    return { threats: rows.map(feedItem) };
  });

  app.post('/api/v1/threats/preview', async (req) => {
    const body = parse(submitBody, req.body, 'body');
    const r = repos(req);
    const role = await activeRole(r.orgs, body.orgId);
    if (!isContributor(role)) throw forbidden('Viewers cannot submit threat reports');
    const p = prepareThreat(body, await publisherInfo(r.orgs, body.orgId), { syntheticOnly: opts.syntheticOnly });
    const duplicateOf = await r.threats.findLiveDuplicate(body.orgId, body.indicatorType, p.normalizedValue);
    return { normalizedValue: p.normalizedValue, duplicateOf, stix: p.bundle };
  });

  app.post('/api/v1/threats', { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } }, async (req, reply) => {
    const body = parse(submitBody, req.body, 'body');
    const r = repos(req);
    const role = await activeRole(r.orgs, body.orgId);
    if (!isContributor(role)) throw forbidden('Viewers cannot submit threat reports');
    const p = prepareThreat(body, await publisherInfo(r.orgs, body.orgId), { syntheticOnly: opts.syntheticOnly });
    const dup = await r.threats.findLiveDuplicate(body.orgId, body.indicatorType, p.normalizedValue);
    if (dup) {
      throw new AppError(409, 'duplicate', 'Your organization already has a live report for this indicator', { duplicateOf: dup });
    }
    const report = await r.threats.submit(p.write);
    req.log.info({ threatId: report.id }, 'threat submitted');
    return reply.status(201).send({ threat: report });
  });

  app.get('/api/v1/threats/:threatId', async (req) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    const [versions, reviews, publications, shares] = await Promise.all([
      r.threats.versions(threatId),
      r.threats.reviews(threatId),
      r.publications.listForReport(threatId),
      r.sharing.sharesForReport(threatId),
    ]);
    const current = versions.find((v) => v.versionNumber === report.currentVersion) ?? null;
    const publicationInFlight = publications.some((p) => p.publicationStatus === 'queued' || p.publicationStatus === 'submitted');
    const currentPublished = publications.some(
      (p) => p.versionNumber === report.currentVersion && p.publicationStatus !== 'failed',
    );
    const permissions = threatPermissions(report, role, r.user.id, current?.createdBy ?? null, {
      maxPublishTlp: opts.maxPublishTlp,
      publicationInFlight,
      currentVersionPublished: currentPublished,
    });
    return {
      threat: { ...report, sourceNote: permissions.canSeeSourceNote ? report.sourceNote : null, tlpLabel: TLP_LABELS[report.tlp] },
      role,
      permissions,
      publishBlockers: publishBlockers(report, opts.maxPublishTlp),
      shareBlockers: shareBlockers(report),
      publications,
      shares,
      currentVersion: current,
      versions: versions.map((v) => ({
        id: v.id,
        versionNumber: v.versionNumber,
        stixObjectId: v.stixObjectId,
        contentSha256: v.contentSha256,
        createdBy: v.createdBy,
        createdAt: v.createdAt,
        changeReason: v.changeReason,
      })),
      reviews,
    };
  });

  app.get('/api/v1/threats/:threatId/versions', async (req) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const r = repos(req);
    const { role } = await loadThreat(r, threatId);
    const versions = await r.threats.versions(threatId);
    const hideNotes = !(role && isContributor(role));
    return {
      versions: versions.map((v) =>
        hideNotes ? { ...v, contentJson: { ...v.contentJson, sourceNote: undefined } } : v,
      ),
    };
  });

  app.get('/api/v1/threats/:threatId/stix', async (req, reply) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const { version } = parse(stixQuery, req.query, 'query');
    const r = repos(req);
    const { report } = await loadThreat(r, threatId);
    const want = version ?? report.currentVersion;
    const v = (await r.threats.versions(threatId)).find((x) => x.versionNumber === want);
    if (!v) throw notFound('Version');
    return reply
      .header('content-type', 'application/stix+json;version=2.1')
      .header('content-disposition', `attachment; filename="threatshare-${report.id}-v${want}.stix.json"`)
      .send(JSON.stringify(v.stixBundleJson, null, 2));
  });

  app.post('/api/v1/threats/:threatId/versions', async (req, reply) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const body = parse(versionBody, req.body, 'body');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    if (!role || !isContributor(role)) throw forbidden('Viewers cannot edit threat reports');
    if (body.expectedVersion !== report.currentVersion) {
      throw new AppError(409, 'version_conflict', 'The report was changed by someone else; reload and try again');
    }
    const p = prepareThreat(body, await publisherInfo(r.orgs, report.publisherOrganizationId), {
      syntheticOnly: opts.syntheticOnly,
      previous: report,
    });
    const dup = await r.threats.findLiveDuplicate(report.publisherOrganizationId, body.indicatorType, p.normalizedValue, report.id);
    if (dup) throw new AppError(409, 'duplicate', 'Your organization already has a live report for this indicator', { duplicateOf: dup });
    const updated = await r.threats.createVersion(threatId, body.expectedVersion, p.write, body.changeReason);
    return reply.status(201).send({ threat: updated });
  });

  app.post('/api/v1/threats/:threatId/review/start', async (req) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    if (!role || !isContributor(role)) throw forbidden('Only analysts, admins and owners can review');
    const current = (await r.threats.versions(threatId)).find((v) => v.versionNumber === report.currentVersion);
    if (current?.createdBy === r.user.id) throw forbidden('A different member must review this version (four-eyes rule)');
    return { threat: await r.threats.startReview(threatId) };
  });

  app.post('/api/v1/threats/:threatId/review', async (req) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const body = parse(reviewBody, req.body, 'body');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    if (!role || !isContributor(role)) throw forbidden('Only analysts, admins and owners can review');
    if (body.version !== report.currentVersion) {
      throw new AppError(409, 'version_conflict', 'A newer version exists; review the current version');
    }
    const current = (await r.threats.versions(threatId)).find((v) => v.versionNumber === report.currentVersion);
    if (current?.createdBy === r.user.id) throw forbidden('A different member must review this version (four-eyes rule)');
    const updated = await r.threats.review(threatId, body.version, body.decision, body.reason, body.confidenceNote);
    return { threat: updated };
  });

  app.post('/api/v1/threats/:threatId/publish', { config: { rateLimit: { max: 20, timeWindow: '1 minute' } } }, async (req, reply) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    if (!role || !isContributor(role)) throw forbidden('Only analysts, admins and owners can publish');
    const blockers = publishBlockers(report, opts.maxPublishTlp);
    if (blockers.length) throw new AppError(409, 'not_publishable', blockers.join('; '), blockers);
    const existing = (await r.publications.listForReport(threatId)).find(
      (p) => p.versionNumber === report.currentVersion && p.publicationStatus !== 'failed',
    );
    if (existing) {
      throw new AppError(409, 'already_published', `Version ${report.currentVersion} is already ${existing.publicationStatus}`, {
        publicationId: existing.id,
      });
    }
    // Asynchronous: the worker submits over TAXII 2.1 and polls. 202 = queued, not registered.
    const publication = await r.publications.request(threatId, report.currentVersion, opts.collectionId);
    req.log.info({ threatId, publicationId: publication.id }, 'publication queued');
    opts.onPublicationQueued?.();
    return reply.status(202).send({ publication });
  });

  app.post('/api/v1/threats/:threatId/revoke', async (req) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const { reason } = parse(reasonBody, req.body, 'body');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    if (role !== 'owner' && role !== 'admin') throw forbidden('Only owners and admins can revoke a report');
    if (report.status === 'revoked' || report.status === 'rejected') {
      throw new AppError(409, 'invalid_state', `This report is already ${report.status}`);
    }
    return { threat: await r.threats.revoke(threatId, reason) };
  });

  app.post('/api/v1/threats/:threatId/shares', async (req, reply) => {
    const { threatId } = parse(idParams, req.params, 'params');
    const { groupId } = parse(shareBody, req.body, 'body');
    const r = repos(req);
    const { report, role } = await loadThreat(r, threatId);
    if (!role || !isContributor(role)) throw forbidden('Only analysts, admins and owners can share reports');
    const blockers = shareBlockers(report);
    if (blockers.length) throw new AppError(409, 'not_shareable', blockers.join('; '), blockers);
    const groups = await r.sharing.listGroups(report.publisherOrganizationId);
    if (!groups.some((g) => g.id === groupId && g.myStatus === 'active')) {
      throw notFound('Sharing group');
    }
    const share = await r.sharing.shareThreat(threatId, groupId);
    return reply.status(201).send({ share });
  });

  app.delete('/api/v1/threats/:threatId/shares/:shareId', async (req) => {
    const { threatId, shareId } = parse(shareParams, req.params, 'params');
    const { reason } = parse(reasonBody, req.body, 'body');
    const r = repos(req);
    const { role } = await loadThreat(r, threatId);
    if (!role || !isContributor(role)) throw forbidden('Only analysts, admins and owners can revoke shares');
    const share = (await r.sharing.sharesForReport(threatId)).find((x) => x.id === shareId);
    if (!share) throw notFound('Share');
    if (share.revokedAt) throw new AppError(409, 'invalid_state', 'This share is already revoked');
    return { share: await r.sharing.revokeShare(shareId, reason) };
  });
}
