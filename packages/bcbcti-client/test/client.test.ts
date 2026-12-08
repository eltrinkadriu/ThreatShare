/**
 * Unit tests for the transport layer using a stub fetch. These check request shape and
 * response handling only; the real end-to-end proof is scripts/bcbcti-smoke.ts against
 * the running BCBCTI stack.
 */
import { describe, expect, it, vi } from 'vitest';
import { BcbctiClient, BcbctiError, TAXII_MEDIA_TYPE } from '../src/index.js';

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': TAXII_MEDIA_TYPE, ...headers } });
}

const statusBody = (over: Record<string, unknown> = {}) => ({
  id: 'd1c9f1f5-0000-4000-8000-000000000001',
  status: 'pending',
  total_count: 1,
  success_count: 0,
  failure_count: 0,
  pending_count: 1,
  pendings: [{ id: 'indicator--x', version: '2026-12-07T12:00:00.000Z' }],
  ...over,
});

function client(fetchImpl: typeof fetch, extra: Partial<ConstructorParameters<typeof BcbctiClient>[0]> = {}) {
  return new BcbctiClient({ baseUrl: 'http://bcbcti.local/api', collectionId: 'default', fetchImpl, ...extra });
}

describe('BcbctiClient.addObjects', () => {
  it('POSTs an envelope with TAXII 2.1 media types and treats 202 as submitted (pending)', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(202, statusBody()));
    const status = await client(fetchImpl as unknown as typeof fetch).addObjects([{ id: 'indicator--x' }]);

    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://bcbcti.local/api/collections/default/objects');
    expect(init.method).toBe('POST');
    expect((init.headers as Record<string, string>)['Content-Type']).toBe(TAXII_MEDIA_TYPE);
    expect((init.headers as Record<string, string>).Accept).toBe(TAXII_MEDIA_TYPE);
    expect(JSON.parse(init.body as string)).toEqual({ objects: [{ id: 'indicator--x' }] });
    expect(status.status).toBe('pending');
    expect(status.success_count).toBe(0);
  });

  it('rejects a non-202 success code instead of assuming registration', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(200, statusBody()));
    await expect(client(fetchImpl as unknown as typeof fetch).addObjects([])).rejects.toMatchObject({
      code: 'unexpected_status',
    });
  });

  it('never retries a POST (outcome may be unknown)', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(503, { title: 'unavailable' }));
    await expect(client(fetchImpl as unknown as typeof fetch).addObjects([])).rejects.toBeInstanceOf(BcbctiError);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});

describe('BcbctiClient.pollStatus', () => {
  it('polls until complete and reports failures from failure_count', async () => {
    const responses = [
      statusBody(),
      statusBody({
        status: 'complete',
        pending_count: 0,
        pendings: [],
        failure_count: 1,
        failures: [{ id: 'indicator--x', version: 'v', message: 'duplicate object' }],
      }),
    ];
    const fetchImpl = vi.fn(async () => jsonResponse(200, responses.shift()));
    const res = await client(fetchImpl as unknown as typeof fetch).pollStatus('sid', { intervalMs: 1, maxAttempts: 5 });
    expect(res.timedOut).toBe(false);
    expect(res.attempts).toBe(2);
    expect(res.status.failure_count).toBe(1);
    expect(res.status.failures?.[0]?.message).toBe('duplicate object');
  });

  it('reports timedOut when still pending after max attempts', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(200, statusBody()));
    const res = await client(fetchImpl as unknown as typeof fetch).pollStatus('sid', { intervalMs: 1, maxAttempts: 3 });
    expect(res.timedOut).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(3);
  });

  it('rejects a malformed status resource', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(200, { id: 'x', status: 'failed' }));
    await expect(client(fetchImpl as unknown as typeof fetch).getStatus('x')).rejects.toMatchObject({
      code: 'invalid_response',
    });
  });
});

describe('BcbctiClient.findManifestRecords', () => {
  it('pages with added_after and matches the exact STIX id + version', async () => {
    const pages = [
      jsonResponse(
        200,
        { more: true, objects: [{ id: 'indicator--a', date_added: 't1', version: 'v1' }] },
        { 'X-TAXII-Date-Added-Last': 't1' },
      ),
      jsonResponse(
        200,
        {
          more: false,
          objects: [
            {
              id: 'indicator--b',
              date_added: 't2',
              version: 'v1',
              x_bcbcti_registry_tar_id: 'urn:tar:eip155.31337:abc',
              x_bcbcti_registry_receipt_id: 'r',
              x_bcbcti_registry_version_id: 1,
            },
          ],
        },
        { 'X-TAXII-Date-Added-Last': 't2' },
      ),
    ];
    const fetchImpl = vi.fn(async () => pages.shift()!);
    const recs = await client(fetchImpl as unknown as typeof fetch).findManifestRecords('indicator--b', { version: 'v1' });
    expect(recs).toHaveLength(1);
    expect(recs[0]?.x_bcbcti_registry_tar_id).toBe('urn:tar:eip155.31337:abc');
    const secondUrl = (fetchImpl.mock.calls[1] as unknown as [string])[0];
    expect(secondUrl).toContain('added_after=t1');
  });
});

describe('timeouts and retries', () => {
  it('maps an aborted request to a timeout error', async () => {
    const fetchImpl = vi.fn(
      (_url: string, init: RequestInit) =>
        new Promise<Response>((_, reject) => {
          init.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        }),
    );
    await expect(
      client(fetchImpl as unknown as typeof fetch, { timeoutMs: 20, maxGetRetries: 0 }).getStatus('x'),
    ).rejects.toMatchObject({ code: 'timeout' });
  });

  it('retries idempotent GETs on 5xx with bounded attempts', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(502, {}));
    await expect(
      client(fetchImpl as unknown as typeof fetch, { maxGetRetries: 2 }).getStatus('x'),
    ).rejects.toMatchObject({ code: 'http_error', httpStatus: 502 });
    expect(fetchImpl).toHaveBeenCalledTimes(3);
  });
});
