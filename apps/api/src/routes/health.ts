import type { FastifyInstance } from 'fastify';
import type { HealthDependency } from '@threatshare/shared';
import { BcbctiClient } from '@threatshare/bcbcti-client';
import { TarChainReader } from '@threatshare/verifier';
import type { AppConfig } from '../config.js';

async function timed(name: string, fn: () => Promise<string | undefined>): Promise<HealthDependency> {
  const start = performance.now();
  try {
    const detail = await fn();
    return { name, ok: true, latencyMs: Math.round(performance.now() - start), detail };
  } catch (err) {
    return { name, ok: false, latencyMs: Math.round(performance.now() - start), detail: (err as Error).message };
  }
}

export async function healthRoutes(app: FastifyInstance, opts: { config: AppConfig }) {
  const { config } = opts;

  app.get('/api/v1/health', async () => ({ status: 'ok', service: 'threatshare-api', time: new Date().toISOString() }));

  // Dependency reachability. Disabled in production: internal topology is not public information.
  if (config.NODE_ENV !== 'production') {
    app.get('/api/v1/health/dependencies', async () => {
      const bcbcti = new BcbctiClient({
        baseUrl: config.BCBCTI_BASE_URL,
        collectionId: config.BCBCTI_COLLECTION_ID,
        timeoutMs: 3_000,
        maxGetRetries: 0,
      });
      const chain = new TarChainReader(config.CHAIN_RPC_URL, config.CHAIN_ID, 3_000);

      const deps = await Promise.all([
        timed('bcbcti', async () => (await bcbcti.discovery()).title),
        timed('registry_api', async () => {
          const controller = new AbortController();
          const t = setTimeout(() => controller.abort(), 3_000);
          try {
            // Any HTTP answer (incl. 404 for an unknown TAR) proves the service is up.
            const res = await fetch(`${config.REGISTRY_API_BASE_URL}/api/v1/TAR/health-probe`, {
              signal: controller.signal,
            });
            return `HTTP ${res.status}`;
          } finally {
            clearTimeout(t);
          }
        }),
        timed('chain_rpc', async () => {
          const id = await chain.chainId();
          if (id !== config.CHAIN_ID) throw new Error(`chain id ${id}, expected ${config.CHAIN_ID}`);
          return `chain ${id}`;
        }),
      ]);
      return { status: deps.every((d) => d.ok) ? 'ok' : 'degraded', dependencies: deps };
    });
  }
}
