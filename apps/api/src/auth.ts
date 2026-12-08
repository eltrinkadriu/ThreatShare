import { createRemoteJWKSet, decodeProtectedHeader, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import type { FastifyRequest } from 'fastify';
import { AppError } from './errors.js';

export interface AuthUser {
  id: string;
  email: string | null;
  /** The caller's own access token, forwarded to Supabase so RLS applies as that user. */
  token: string;
}

export type TokenVerifier = (token: string) => Promise<AuthUser>;

declare module 'fastify' {
  interface FastifyRequest {
    authUser?: AuthUser;
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const invalidToken = () => new AppError(401, 'invalid_token', 'Invalid or expired access token');

export interface VerifierOptions {
  /** Expected `iss`, e.g. https://<ref>.supabase.co/auth/v1 */
  issuer: string;
  /** Asymmetric signing keys (Supabase JWKS). Preferred. */
  jwks?: JWTVerifyGetKey;
  /** Legacy HS256 shared secret, only if the project still signs with it. */
  hs256Secret?: string;
}

/**
 * Validates signature, expiry, issuer and audience of a Supabase access token, and only
 * accepts real signed-in users: `role` must be `authenticated` (an anon or service_role key
 * presented as a bearer token is rejected), `sub` must be a UUID, anonymous users are rejected.
 */
export function createTokenVerifier(opts: VerifierOptions): TokenVerifier {
  const secret = opts.hs256Secret ? new TextEncoder().encode(opts.hs256Secret) : undefined;
  const common = { issuer: opts.issuer, audience: 'authenticated', clockTolerance: 5 } as const;

  return async (token) => {
    let payload: JWTPayload;
    try {
      const { alg } = decodeProtectedHeader(token);
      if (alg === 'HS256') {
        if (!secret) throw invalidToken();
        ({ payload } = await jwtVerify(token, secret, { ...common, algorithms: ['HS256'] }));
      } else {
        if (!opts.jwks) throw invalidToken();
        ({ payload } = await jwtVerify(token, opts.jwks, { ...common, algorithms: ['ES256', 'RS256'] }));
      }
    } catch {
      throw invalidToken();
    }
    if (payload.role !== 'authenticated' || payload.is_anonymous === true) throw invalidToken();
    if (typeof payload.sub !== 'string' || !UUID.test(payload.sub)) throw invalidToken();
    return { id: payload.sub, email: typeof payload.email === 'string' ? payload.email : null, token };
  };
}

export function supabaseVerifier(supabaseUrl: string, hs256Secret?: string): TokenVerifier {
  const base = supabaseUrl.replace(/\/+$/, '');
  return createTokenVerifier({
    issuer: `${base}/auth/v1`,
    jwks: createRemoteJWKSet(new URL(`${base}/auth/v1/.well-known/jwks.json`), {
      cooldownDuration: 30_000,
      cacheMaxAge: 10 * 60_000,
      timeoutDuration: 5_000,
    }),
    hs256Secret,
  });
}

export function bearerToken(req: FastifyRequest): string | undefined {
  const h = req.headers.authorization;
  if (!h) return undefined;
  const m = /^Bearer\s+([A-Za-z0-9._~+/=-]{10,4096})$/.exec(h);
  return m?.[1];
}

export function requireUser(req: FastifyRequest): AuthUser {
  if (!req.authUser) throw new AppError(401, 'unauthenticated', 'Authentication required');
  return req.authUser;
}
