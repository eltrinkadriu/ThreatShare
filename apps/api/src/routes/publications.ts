import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { ChecksumMode, VerificationInput, VerificationResult } from '@threatshare/verifier';
import { requireUser } from '../auth.js';
import { AppError, notFound } from '../errors.js';
import type { PublicationRepoFactory, VerificationSource } from '../publication-repo.js';
import type { RepoFactory } from '../repo.js';

export type VerifyFn = (input: VerificationInput) => Promise<VerificationResult>;
/** Fetch the copy BCBCTI serves for an object version (undefined = BCBCTI has none). */
export type BcbctiCopyFetcher = (stixId: string, version: string) => Promise<Record<string, unknown> | undefined>;

const uuid = z.string().uuid();
const idParams = z.object({ publicationId: uuid });
const orgQuery = z.object({ orgId: uuid });
const listQuery = z.object({ orgId: uuid, limit: z.coerce.number().int().min(1).max(500).default(100) });
const MAX_PROVIDED_BYTES = 64 * 1024;
const verifyBody = z
  .object({
    orgId: uuid,
    source: z.enum(['threatshare', 'bcbcti', 'provided']).default('threatshare'),
    object: z.record(z.string(), z.unknown()).optional(),
  })
  .strict()
  .refine((b) => b.source !== 'provided' || b.object !== undefined, { message: 'object is required for source "provided"', path: ['object'] })
  .refine((b) => b.source === 'provided' || b.object === undefined, { message: 'object is only accepted for source "provided"', path: ['object'] })
  .refine((b) => b.object === undefined || JSON.stringify(b.object).length <= MAX_PROVIDED_BYTES, {
    message: `object must be at most ${MAX_PROVIDED_BYTES} bytes`,
    path: ['object'],
  });

function parse<T>(schema: z.ZodType<T>, value: unknown, where: 'body' | 'params' | 'query'): T {
  const r = schema.safeParse(value ?? {});
  if (!r.success) {
    if (where === 'params') throw notFound();
    throw new AppError(400, 'invalid_input', 'Request validation failed', r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })));
  }
  return r.data;
}

export async function publicationRoutes(
  app: FastifyInstance,
  opts: {
    repoFactory: RepoFactory;
    publicationRepoFactory: PublicationRepoFactory;
    verify: VerifyFn;
    fetchBcbctiCopy: BcbctiCopyFetcher;
    checksumMode: ChecksumMode;
  },
) {
  const repos = (req: FastifyRequest) => {
    const user = requireUser(req);
    return { user, orgs: opts.repoFactory(user, req.id), pubs: opts.publicationRepoFactory(user, req.id) };
  };

  async function requireOrg(r: ReturnType<typeof repos>, orgId: string) {
    const m = await r.orgs.getMyMembership(orgId);
    if (!m || m.status !== 'active') throw notFound('Organization');
    return m;
  }

  app.get('/api/v1/publications', async (req) => {
    const q = parse(listQuery, req.query, 'query');
    const r = repos(req);
    await requireOrg(r, q.orgId);
    return { publications: await r.pubs.listForOrg(q.orgId, q.limit) };
  });

  app.get('/api/v1/publications/:publicationId', async (req) => {
    const { publicationId } = parse(idParams, req.params, 'params');
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    await requireOrg(r, orgId);
    const p = await r.pubs.getForOrg(orgId, publicationId);
    if (!p) throw notFound('Publication');
    return p;
  });

  app.get('/api/v1/publications/:publicationId/history', async (req) => {
    const { publicationId } = parse(idParams, req.params, 'params');
    const { orgId } = parse(orgQuery, req.query, 'query');
    const r = repos(req);
    await requireOrg(r, orgId);
    const p = await r.pubs.getForOrg(orgId, publicationId);
    if (!p) throw notFound('Publication');
    return { publication: p.publication, events: p.events, verifications: p.verifications };
  });

  app.post(
    '/api/v1/publications/:publicationId/verify',
    { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } },
    async (req) => {
      const { publicationId } = parse(idParams, req.params, 'params');
      const body = parse(verifyBody, req.body, 'body');
      const r = repos(req);
      await requireOrg(r, body.orgId);
      const p = await r.pubs.getForOrg(body.orgId, publicationId);
      if (!p) throw notFound('Publication');
      const pub = p.publication;

      const result = await runVerification(pub, p.stixObject, body.source, body.object);
      const record = await r.pubs.recordVerification(body.orgId, publicationId, body.source as VerificationSource, result);
      req.log.info({ publicationId, status: result.status, source: body.source }, 'verification recorded');
      return { verification: { ...result, id: record.id, source: body.source } };
    },
  );

  async function runVerification(
    pub: { publicationStatus: string; tarId: string | null; tarVersion: number | null; stixObjectId: string; stixObjectVersion: string },
    stored: Record<string, unknown> | null,
    source: VerificationSource,
    provided?: Record<string, unknown>,
  ): Promise<VerificationResult> {
    const result = (status: VerificationResult['status'], message: string): VerificationResult => ({
      status,
      message,
      stixObjectId: pub.stixObjectId,
      tarId: pub.tarId ?? '',
      tarVersion: pub.tarVersion ?? 0,
      verifiedAt: new Date().toISOString(),
      checks: {},
    });

    // A TAR id is required. Never "verified" without the on-chain check.
    if (pub.publicationStatus !== 'registered' || !pub.tarId || !pub.tarVersion) {
      return result('not_registered', `This publication has no registered TAR (status: ${pub.publicationStatus}).`);
    }

    let object: Record<string, unknown> | null | undefined;
    if (source === 'threatshare') {
      object = stored;
      if (!object) return result('verification_error', 'The stored version does not contain the published STIX object.');
    } else if (source === 'bcbcti') {
      try {
        object = await opts.fetchBcbctiCopy(pub.stixObjectId, pub.stixObjectVersion);
      } catch (err) {
        return result('unavailable', `BCBCTI is unavailable: ${(err as Error).message}`);
      }
      if (!object) return result('not_registered', 'BCBCTI does not serve a copy of this object version.');
    } else {
      object = provided!;
    }

    if (object.id !== pub.stixObjectId) {
      return {
        ...result('mismatch', `The object id ${String(object.id)} is not the registered object ${pub.stixObjectId}.`),
        stixObjectId: typeof object.id === 'string' ? object.id : undefined,
      };
    }
    try {
      return await opts.verify({ stixObject: object, tarId: pub.tarId, tarVersion: pub.tarVersion, checksumMode: opts.checksumMode });
    } catch (err) {
      return result('verification_error', `Verification failed unexpectedly: ${(err as Error).message}`);
    }
  }
}
