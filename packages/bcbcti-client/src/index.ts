/**
 * BcbctiClient — the ONLY module allowed to talk TAXII 2.1 to Compellio BCBCTI.
 *
 * Contract verified against compellio/bcbcti v1.0.0-rc.3 source:
 *  - POST {base}/collections/{id}/objects   -> 202 + TAXII status resource
 *  - GET  {base}/status/{statusId}          -> status: "complete" | "pending"
 *        (failures are reported via failure_count / failures[], not a "failed" status)
 *  - GET  {base}/collections/{id}/manifest  -> paginated by ?added_after & ?limit,
 *        records carry x_bcbcti_registry_tar_id / _receipt_id / _version_id
 *  - GET  {base}/collections/{id}/objects   -> paginated envelope of registered objects
 *  - No GET-by-object-id and no ?match[] filtering (server returns an error for match[]).
 *
 * BCBCTI has no authentication; it must only be reachable on a private network.
 */

export const TAXII_MEDIA_TYPE = 'application/taxii+json;version=2.1';

export interface BcbctiClientOptions {
  /** API root, e.g. http://127.0.0.1:8080/api */
  baseUrl: string;
  collectionId: string;
  timeoutMs?: number;
  /** Retries for idempotent GETs on network errors / 5xx. POSTs are never retried here. */
  maxGetRetries?: number;
  fetchImpl?: typeof fetch;
}

export interface TaxiiStatusDetails {
  id: string;
  version: string;
  message?: string;
  x_bcbcti_registry_receipt_id?: string;
}

export interface TaxiiStatus {
  id: string;
  status: 'complete' | 'pending';
  request_timestamp?: string;
  total_count: number;
  success_count: number;
  successes?: TaxiiStatusDetails[];
  failure_count: number;
  failures?: TaxiiStatusDetails[];
  pending_count: number;
  pendings?: TaxiiStatusDetails[];
}

export interface ManifestRecord {
  id: string;
  date_added: string;
  version: string;
  media_type?: string;
  x_bcbcti_registry_tar_id?: string;
  x_bcbcti_registry_receipt_id?: string;
  x_bcbcti_registry_version_id?: number;
}

export interface ManifestPage {
  more: boolean;
  objects: ManifestRecord[];
  /** X-TAXII-Date-Added-Last header, used as the next added_after cursor */
  dateAddedLast?: string;
}

export interface EnvelopePage {
  more: boolean;
  objects: Record<string, unknown>[];
  dateAddedLast?: string;
}

export type BcbctiErrorCode =
  | 'timeout'
  | 'network_error'
  | 'http_error'
  | 'invalid_response'
  | 'unexpected_status';

export class BcbctiError extends Error {
  constructor(
    public readonly code: BcbctiErrorCode,
    message: string,
    public readonly httpStatus?: number,
  ) {
    super(message);
    this.name = 'BcbctiError';
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class BcbctiClient {
  private readonly baseUrl: string;
  private readonly collectionId: string;
  private readonly timeoutMs: number;
  private readonly maxGetRetries: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: BcbctiClientOptions) {
    const url = new URL(opts.baseUrl); // throws on invalid config
    this.baseUrl = url.toString().replace(/\/+$/, '');
    this.collectionId = opts.collectionId;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.maxGetRetries = opts.maxGetRetries ?? 2;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  private collectionPath(suffix: string): string {
    return `${this.baseUrl}/collections/${encodeURIComponent(this.collectionId)}${suffix}`;
  }

  private async request(
    method: 'GET' | 'POST',
    url: string,
    body?: unknown,
  ): Promise<{ status: number; json: unknown; headers: Headers }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method,
        headers: {
          Accept: TAXII_MEDIA_TYPE,
          ...(body !== undefined ? { 'Content-Type': TAXII_MEDIA_TYPE } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
    } catch (err) {
      if (controller.signal.aborted) {
        throw new BcbctiError('timeout', `BCBCTI ${method} timed out after ${this.timeoutMs}ms`);
      }
      throw new BcbctiError('network_error', `BCBCTI ${method} failed: ${(err as Error).message}`);
    } finally {
      clearTimeout(timer);
    }

    const text = await res.text();
    let json: unknown = undefined;
    if (text.length > 0) {
      try {
        json = JSON.parse(text);
      } catch {
        if (res.ok) throw new BcbctiError('invalid_response', 'BCBCTI returned non-JSON body', res.status);
      }
    }
    if (!res.ok) {
      const detail =
        json && typeof json === 'object' && 'title' in json ? String((json as { title: unknown }).title) : '';
      throw new BcbctiError('http_error', `BCBCTI ${method} returned HTTP ${res.status} ${detail}`.trim(), res.status);
    }
    return { status: res.status, json, headers: res.headers };
  }

  private async get(url: string) {
    let attempt = 0;
    for (;;) {
      try {
        return await this.request('GET', url);
      } catch (err) {
        const retriable =
          err instanceof BcbctiError &&
          (err.code === 'timeout' || err.code === 'network_error' || (err.httpStatus ?? 0) >= 500);
        if (!retriable || attempt >= this.maxGetRetries) throw err;
        await sleep(250 * 2 ** attempt);
        attempt++;
      }
    }
  }

  async discovery(): Promise<{ title?: string; api_roots?: string[] }> {
    const root = new URL(this.baseUrl);
    const { json } = await this.get(`${root.origin}/taxii2/`);
    return json as { title?: string; api_roots?: string[] };
  }

  /**
   * Submit STIX objects. HTTP 202 means ACCEPTED, not registered.
   * Never retried automatically: if the outcome is unknown, callers must inspect
   * the status/manifest using the STIX id before resubmitting (spec §5.3).
   */
  async addObjects(objects: Record<string, unknown>[]): Promise<TaxiiStatus> {
    const { status, json } = await this.request('POST', this.collectionPath('/objects'), { objects });
    if (status !== 202) {
      throw new BcbctiError('unexpected_status', `Expected HTTP 202 from add objects, got ${status}`, status);
    }
    return parseStatus(json);
  }

  async getStatus(statusId: string): Promise<TaxiiStatus> {
    const { json } = await this.get(`${this.baseUrl}/status/${encodeURIComponent(statusId)}`);
    return parseStatus(json);
  }

  /**
   * Poll a status until it is `complete` (which may include failures) or attempts run out.
   * Returns the last observed status; `timedOut` signals pending after maxAttempts.
   */
  async pollStatus(
    statusId: string,
    opts: { intervalMs: number; maxAttempts: number; onPoll?: (s: TaxiiStatus, attempt: number) => void },
  ): Promise<{ status: TaxiiStatus; timedOut: boolean; attempts: number }> {
    let last: TaxiiStatus | undefined;
    for (let attempt = 1; attempt <= opts.maxAttempts; attempt++) {
      last = await this.getStatus(statusId);
      opts.onPoll?.(last, attempt);
      if (last.status === 'complete') return { status: last, timedOut: false, attempts: attempt };
      if (attempt < opts.maxAttempts) await sleep(opts.intervalMs);
    }
    return { status: last!, timedOut: true, attempts: opts.maxAttempts };
  }

  async getManifestPage(params: { addedAfter?: string; limit?: number } = {}): Promise<ManifestPage> {
    const { json, headers } = await this.get(this.collectionPath('/manifest') + query(params));
    const body = (json ?? {}) as { more?: boolean; objects?: ManifestRecord[] };
    return {
      more: Boolean(body.more),
      objects: Array.isArray(body.objects) ? body.objects : [],
      dateAddedLast: headers.get('X-TAXII-Date-Added-Last') ?? undefined,
    };
  }

  async getObjectsPage(params: { addedAfter?: string; limit?: number } = {}): Promise<EnvelopePage> {
    const { json, headers } = await this.get(this.collectionPath('/objects') + query(params));
    const body = (json ?? {}) as { more?: boolean; objects?: Record<string, unknown>[] };
    return {
      more: Boolean(body.more),
      objects: Array.isArray(body.objects) ? body.objects : [],
      dateAddedLast: headers.get('X-TAXII-Date-Added-Last') ?? undefined,
    };
  }

  /**
   * Find manifest records for a STIX object id by paging through the manifest
   * (BCBCTI does not support match[] filters). Optionally narrow by object version.
   */
  async findManifestRecords(
    stixId: string,
    opts: { version?: string; addedAfter?: string; pageLimit?: number; maxPages?: number } = {},
  ): Promise<ManifestRecord[]> {
    const found: ManifestRecord[] = [];
    let cursor = opts.addedAfter;
    const maxPages = opts.maxPages ?? 50;
    for (let page = 0; page < maxPages; page++) {
      const res = await this.getManifestPage({ addedAfter: cursor, limit: opts.pageLimit ?? 100 });
      for (const rec of res.objects) {
        if (rec.id === stixId && (!opts.version || rec.version === opts.version)) found.push(rec);
      }
      if (!res.more || res.objects.length === 0) break;
      const next = res.dateAddedLast ?? res.objects[res.objects.length - 1]?.date_added;
      if (!next || next === cursor) break;
      cursor = next;
    }
    return found;
  }

  /** Retrieve the stored copy of a registered STIX object (by id + version) via the objects endpoint. */
  async findObject(
    stixId: string,
    opts: { version?: string; addedAfter?: string; pageLimit?: number; maxPages?: number } = {},
  ): Promise<Record<string, unknown> | undefined> {
    let cursor = opts.addedAfter;
    const maxPages = opts.maxPages ?? 50;
    let match: Record<string, unknown> | undefined;
    for (let page = 0; page < maxPages; page++) {
      const res = await this.getObjectsPage({ addedAfter: cursor, limit: opts.pageLimit ?? 100 });
      for (const obj of res.objects) {
        if (obj.id === stixId && (!opts.version || obj.modified === opts.version || obj.created === opts.version)) {
          match = obj;
        }
      }
      if (!res.more || res.objects.length === 0 || !res.dateAddedLast || res.dateAddedLast === cursor) break;
      cursor = res.dateAddedLast;
    }
    return match;
  }
}

function query(params: { addedAfter?: string; limit?: number }): string {
  const q = new URLSearchParams();
  if (params.addedAfter) q.set('added_after', params.addedAfter);
  if (params.limit) q.set('limit', String(params.limit));
  const s = q.toString();
  return s ? `?${s}` : '';
}

function parseStatus(json: unknown): TaxiiStatus {
  if (!json || typeof json !== 'object') throw new BcbctiError('invalid_response', 'Missing TAXII status body');
  const s = json as Partial<TaxiiStatus>;
  if (typeof s.id !== 'string' || (s.status !== 'complete' && s.status !== 'pending')) {
    throw new BcbctiError('invalid_response', 'Malformed TAXII status resource');
  }
  return {
    id: s.id,
    status: s.status,
    request_timestamp: s.request_timestamp,
    total_count: Number(s.total_count ?? 0),
    success_count: Number(s.success_count ?? 0),
    successes: s.successes ?? [],
    failure_count: Number(s.failure_count ?? 0),
    failures: s.failures ?? [],
    pending_count: Number(s.pending_count ?? 0),
    pendings: s.pendings ?? [],
  };
}
