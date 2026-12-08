import Fastify, { type FastifyError, type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { randomUUID } from 'node:crypto';
import { BcbctiClient } from '@threatshare/bcbcti-client';
import { RegistryClient, TarChainReader, verifyRegisteredObject } from '@threatshare/verifier';
import type { AppConfig } from './config.js';
import { bearerToken, supabaseVerifier, type TokenVerifier } from './auth.js';
import { AppError } from './errors.js';
import { supabaseRepoFactory, type RepoFactory } from './repo.js';
import { PublicationWorker } from './publication-worker.js';
import {
  SupabasePublicationStore,
  supabasePublicationRepoFactory,
  type PublicationRepoFactory,
} from './publication-repo.js';
import { healthRoutes } from './routes/health.js';
import { publicationRoutes, type BcbctiCopyFetcher, type VerifyFn } from './routes/publications.js';
import { sharingRoutes } from './routes/sharing.js';
import { supabaseSharingRepoFactory, type SharingRepoFactory } from './sharing-repo.js';
import { organizationRoutes } from './routes/organizations.js';
import { threatRoutes } from './routes/threats.js';
import { supabaseThreatRepoFactory, type ThreatRepoFactory } from './threat-repo.js';

export interface AppDeps {
  /** Override token verification (tests). Defaults to Supabase JWKS verification. */
  verifier?: TokenVerifier;
  /** Override data access (tests). Defaults to Supabase with the caller's JWT. */
  repoFactory?: RepoFactory;
  threatRepoFactory?: ThreatRepoFactory;
  publicationRepoFactory?: PublicationRepoFactory;
  sharingRepoFactory?: SharingRepoFactory;
  /** Integrity verification (tests inject a fake; production uses Registry API + chain). */
  verify?: VerifyFn;
  fetchBcbctiCopy?: BcbctiCopyFetcher;
  /** Start the background publication worker (default: config.PUBLICATION_WORKER outside tests). */
  startWorker?: boolean;
}

export async function buildApp(config: AppConfig, deps: AppDeps = {}): Promise<FastifyInstance> {
  const app = Fastify({
    logger:
      config.NODE_ENV === 'test'
        ? false
        : {
            level: config.LOG_LEVEL,
            redact: ['req.headers.authorization', 'req.headers.cookie'],
          },
    bodyLimit: 256 * 1024,
    genReqId: () => randomUUID(),
    requestIdHeader: false,
  });

  app.addHook('onSend', async (req, reply) => {
    reply.header('x-request-id', req.id);
  });

  await app.register(helmet, { contentSecurityPolicy: false });
  await app.register(cors, {
    origin: config.CORS_ORIGIN,
    credentials: false,
    methods: ['GET', 'POST', 'PATCH', 'DELETE'],
    allowedHeaders: ['Authorization', 'Content-Type'],
  });
  await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute' });

  // Sanitized errors: never leak stack traces or internal messages for 5xx.
  app.setErrorHandler((err: FastifyError | AppError, req, reply) => {
    if (err instanceof AppError) {
      if (err.statusCode >= 500) req.log.error({ err }, 'request failed');
      return reply.status(err.statusCode).send({
        error: { code: err.code, message: err.message, details: err.details, requestId: req.id },
      });
    }
    const status = err.statusCode && err.statusCode >= 400 ? err.statusCode : 500;
    if (status >= 500) req.log.error({ err }, 'request failed');
    return reply.status(status).send({
      error: {
        code: status >= 500 ? 'internal_error' : status === 429 ? 'rate_limited' : (err.code ?? 'bad_request'),
        message: status >= 500 ? 'Internal server error' : err.message,
        requestId: req.id,
      },
    });
  });

  app.setNotFoundHandler((req, reply) => {
    reply.status(404).send({ error: { code: 'not_found', message: 'Route not found', requestId: req.id } });
  });

  await app.register(healthRoutes, { config });

  const supabaseReady = Boolean(config.SUPABASE_URL && config.SUPABASE_ANON_KEY);
  const verifier =
    deps.verifier ?? (supabaseReady ? supabaseVerifier(config.SUPABASE_URL!, config.SUPABASE_JWT_SECRET) : undefined);
  const repoFactory =
    deps.repoFactory ?? (supabaseReady ? supabaseRepoFactory(config.SUPABASE_URL!, config.SUPABASE_ANON_KEY!) : undefined);
  const threatRepoFactory =
    deps.threatRepoFactory ??
    (supabaseReady
      ? supabaseThreatRepoFactory(config.SUPABASE_URL!, config.SUPABASE_ANON_KEY!, config.SUPABASE_SERVICE_ROLE_KEY)
      : undefined);
  const publicationRepoFactory =
    deps.publicationRepoFactory ??
    (supabaseReady
      ? supabasePublicationRepoFactory(config.SUPABASE_URL!, config.SUPABASE_ANON_KEY!, config.SUPABASE_SERVICE_ROLE_KEY)
      : undefined);
  const sharingRepoFactory =
    deps.sharingRepoFactory ?? (supabaseReady ? supabaseSharingRepoFactory(config.SUPABASE_URL!, config.SUPABASE_ANON_KEY!) : undefined);

  // The ONLY BCBCTI client of the API (private network). The browser never reaches it.
  const bcbcti = new BcbctiClient({
    baseUrl: config.BCBCTI_BASE_URL,
    collectionId: config.BCBCTI_COLLECTION_ID,
    timeoutMs: config.BCBCTI_TIMEOUT_MS,
  });
  const registry = new RegistryClient(config.REGISTRY_API_BASE_URL);
  const chain = new TarChainReader(config.CHAIN_RPC_URL, config.CHAIN_ID);
  const verify: VerifyFn = deps.verify ?? ((input) => verifyRegisteredObject(input, { registry, chain }));
  const fetchBcbctiCopy: BcbctiCopyFetcher =
    deps.fetchBcbctiCopy ?? ((stixId, version) => bcbcti.findObject(stixId, { version }));

  let worker: PublicationWorker | undefined;
  const startWorker = deps.startWorker ?? (config.PUBLICATION_WORKER && config.NODE_ENV !== 'test');
  if (startWorker && supabaseReady && config.SUPABASE_SERVICE_ROLE_KEY) {
    worker = new PublicationWorker(
      {
        bcbcti,
        store: new SupabasePublicationStore(config.SUPABASE_URL!, config.SUPABASE_SERVICE_ROLE_KEY),
        settings: {
          pollIntervalMs: config.BCBCTI_POLL_INTERVAL_MS,
          maxPollAttempts: config.BCBCTI_MAX_POLL_ATTEMPTS,
          maxSubmitAttempts: config.PUBLICATION_MAX_SUBMIT_ATTEMPTS,
        },
        log: app.log,
      },
      Math.min(config.BCBCTI_POLL_INTERVAL_MS, 3_000),
    );
    app.addHook('onReady', async () => {
      worker!.start();
      app.log.info('publication worker started');
    });
    app.addHook('onClose', async () => worker!.stop());
  } else if (startWorker) {
    app.log.warn('publication worker disabled: SUPABASE_SERVICE_ROLE_KEY is not set');
  }

  const notConfigured = (): never => {
    throw new AppError(503, 'auth_not_configured', 'Authentication is not configured on this server');
  };

  // Everything registered in this scope requires a valid Supabase access token.
  await app.register(async (scope) => {
    scope.addHook('onRequest', async (req) => {
      if (!verifier || !repoFactory) {
        throw new AppError(503, 'auth_not_configured', 'Authentication is not configured on this server');
      }
      const token = bearerToken(req);
      if (!token) throw new AppError(401, 'unauthenticated', 'Authentication required');
      req.authUser = await verifier(token);
    });
    await scope.register(organizationRoutes, { repoFactory: repoFactory ?? notConfigured });
    await scope.register(threatRoutes, {
      repoFactory: repoFactory ?? notConfigured,
      threatRepoFactory: threatRepoFactory ?? notConfigured,
      publicationRepoFactory: publicationRepoFactory ?? notConfigured,
      sharingRepoFactory: sharingRepoFactory ?? notConfigured,
      syntheticOnly: config.SYNTHETIC_DATA_ONLY,
      maxPublishTlp: config.BCBCTI_PUBLISH_MAX_TLP,
      collectionId: config.BCBCTI_COLLECTION_ID,
      onPublicationQueued: () => void worker?.tick(),
    });
    await scope.register(publicationRoutes, {
      repoFactory: repoFactory ?? notConfigured,
      publicationRepoFactory: publicationRepoFactory ?? notConfigured,
      verify,
      fetchBcbctiCopy,
      checksumMode: config.REGISTRY_CHECKSUM_MODE,
    });
    await scope.register(sharingRoutes, {
      repoFactory: repoFactory ?? notConfigured,
      sharingRepoFactory: sharingRepoFactory ?? notConfigured,
    });
  });

  return app;
}
