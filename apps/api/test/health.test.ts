import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';

describe('API health', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    app = await buildApp(loadConfig({ NODE_ENV: 'test' }));
  });
  afterAll(async () => {
    await app.close();
  });

  it('GET /api/v1/health responds ok with a request id', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ status: 'ok', service: 'threatshare-api' });
    expect(res.headers['x-request-id']).toBeTruthy();
  });

  it('unknown routes return a sanitized 404 envelope', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/nope' });
    expect(res.statusCode).toBe(404);
    expect(res.json().error.code).toBe('not_found');
  });

  it('sets security headers', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/health' });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });
});

describe('config validation', () => {
  it('rejects an invalid BCBCTI URL', () => {
    expect(() => loadConfig({ BCBCTI_BASE_URL: 'not a url' })).toThrow(/BCBCTI_BASE_URL/);
  });

  it('requires Supabase settings in production', () => {
    expect(() => loadConfig({ NODE_ENV: 'production' })).toThrow(/SUPABASE_URL/);
  });

  it('dependency health route is not registered in production', async () => {
    const prod = await buildApp(
      loadConfig({
        NODE_ENV: 'production',
        SUPABASE_URL: 'https://example.supabase.co',
        SUPABASE_ANON_KEY: 'x',
        SUPABASE_SERVICE_ROLE_KEY: 'y',
        LOG_LEVEL: 'silent',
      }),
    );
    const res = await prod.inject({ method: 'GET', url: '/api/v1/health/dependencies' });
    expect(res.statusCode).toBe(404);
    await prod.close();
  });
});
