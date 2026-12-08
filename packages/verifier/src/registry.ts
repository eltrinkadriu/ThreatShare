/**
 * Read-only client for the Compellio Registry API (DCAP.Web routes, verified against source):
 *  - GET /api/v1/TAR/{tarId}                      -> latest TAR {id, receipt, data, checksum, version}
 *  - GET /api/v1/TAR/version/raw/{tarId}:{ver}    -> raw payload text that was hashed
 *  - GET /api/v1/TAR/tarId/{receiptId}            -> TAR by receipt
 */

export interface RegistryTar {
  id: string;
  receipt: string;
  data: unknown;
  checksum: string;
  version: number;
}

export class RegistryError extends Error {
  constructor(
    message: string,
    public readonly httpStatus?: number,
    public readonly kind: 'not_found' | 'unavailable' | 'invalid' = 'unavailable',
  ) {
    super(message);
    this.name = 'RegistryError';
  }
}

export class RegistryClient {
  private readonly baseUrl: string;

  constructor(
    baseUrl: string,
    private readonly timeoutMs = 10_000,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {
    this.baseUrl = new URL(baseUrl).toString().replace(/\/+$/, '');
  }

  private async fetchText(path: string, accept: string): Promise<string> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.baseUrl}${path}`, { headers: { Accept: accept }, signal: controller.signal });
    } catch (err) {
      throw new RegistryError(
        controller.signal.aborted ? 'Registry API timed out' : `Registry API unreachable: ${(err as Error).message}`,
      );
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 404) throw new RegistryError('TAR not found in Registry API', 404, 'not_found');
    if (!res.ok) throw new RegistryError(`Registry API returned HTTP ${res.status}`, res.status);
    return res.text();
  }

  async getTar(tarId: string): Promise<RegistryTar> {
    const text = await this.fetchText(`/api/v1/TAR/${encodeURIComponent(tarId)}`, 'application/json');
    try {
      return JSON.parse(text) as RegistryTar;
    } catch {
      throw new RegistryError('Registry API returned invalid JSON', undefined, 'invalid');
    }
  }

  /** Exact payload text stored for a TAR version (what DCAP.Web hashed). */
  async getTarPayloadRaw(tarId: string, version: number): Promise<string> {
    const text = await this.fetchText(
      `/api/v1/TAR/version/raw/${encodeURIComponent(`${tarId}:${version}`)}`,
      'text/plain',
    );
    // If the server content-negotiated JSON, the payload arrives as a JSON string literal.
    if (text.startsWith('"')) {
      try {
        const inner = JSON.parse(text);
        if (typeof inner === 'string') return inner;
      } catch {
        /* fall through */
      }
    }
    return text;
  }
}
