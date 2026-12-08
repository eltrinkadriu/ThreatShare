import { z } from 'zod';

const url = z.string().url();
const emptyToUndefined = (v: unknown) => (v === '' ? undefined : v);

/**
 * Environment validation at startup. Supabase values become required in Phase 1
 * (set REQUIRE_SUPABASE=true or NODE_ENV=production to enforce now).
 */
const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
    API_HOST: z.string().default('127.0.0.1'),
    CORS_ORIGIN: url.default('http://localhost:5173'),
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),

    SUPABASE_URL: z.preprocess(emptyToUndefined, url.optional()),
    SUPABASE_ANON_KEY: z.preprocess(emptyToUndefined, z.string().optional()),
    SUPABASE_SERVICE_ROLE_KEY: z.preprocess(emptyToUndefined, z.string().optional()),
    SUPABASE_JWT_SECRET: z.preprocess(emptyToUndefined, z.string().optional()),
    // Reject non-reserved indicators (only .test/.example/... domains and RFC 5737 IPs) so the
    // PoC can never publish real infrastructure to an open collection or public chain.
    SYNTHETIC_DATA_ONLY: z
      .enum(['true', 'false'])
      .default('true')
      .transform((v) => v === 'true'),
    REQUIRE_SUPABASE: z
      .enum(['true', 'false'])
      .default('false')
      .transform((v) => v === 'true'),

    BCBCTI_BASE_URL: url.default('http://127.0.0.1:8080/api'),
    BCBCTI_COLLECTION_ID: z.string().min(1).default('default'),
    BCBCTI_TIMEOUT_MS: z.coerce.number().int().positive().default(15_000),
    BCBCTI_POLL_INTERVAL_MS: z.coerce.number().int().positive().default(3_000),
    BCBCTI_MAX_POLL_ATTEMPTS: z.coerce.number().int().positive().default(40),
    // Most permissive TLP allowed into the BCBCTI collection. The sample collection has no access
    // control, so anything published there is readable by every client that can reach it.
    BCBCTI_PUBLISH_MAX_TLP: z.enum(['white', 'green', 'amber']).default('green'),
    // Background worker that submits queued publications and polls their TAXII status.
    PUBLICATION_WORKER: z
      .enum(['true', 'false'])
      .default('true')
      .transform((v) => v === 'true'),
    PUBLICATION_MAX_SUBMIT_ATTEMPTS: z.coerce.number().int().positive().default(5),

    REGISTRY_API_BASE_URL: url.default('http://127.0.0.1:6060'),
    REGISTRY_CHECKSUM_MODE: z.enum(['raw', 'jcs']).default('raw'),
    CHAIN_RPC_URL: url.default('http://127.0.0.1:8545'),
    CHAIN_ID: z.coerce.number().int().positive().default(31337),
  })
  .superRefine((cfg, ctx) => {
    // Reads run with the caller's JWT (RLS applies). The service-role key is used only to call
    // the ts_* write functions, which take API-generated STIX and re-check the caller's role;
    // without it, threat write routes answer 503. It never reaches the browser.
    if (cfg.REQUIRE_SUPABASE || cfg.NODE_ENV === 'production') {
      for (const key of ['SUPABASE_URL', 'SUPABASE_ANON_KEY'] as const) {
        if (!cfg[key]) ctx.addIssue({ code: 'custom', path: [key], message: 'required' });
      }
    }
  });

export type AppConfig = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  - ${i.path.join('.')}: ${i.message}`).join('\n');
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }
  return parsed.data;
}
