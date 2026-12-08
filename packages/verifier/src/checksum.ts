import { createHash } from 'node:crypto';
import canonicalizeImpl from 'canonicalize';

const canonicalizeFn = canonicalizeImpl as unknown as (value: unknown) => string | undefined;

/** RFC 8785 JSON Canonicalization Scheme. */
export function jcs(value: unknown): string {
  const out = canonicalizeFn(value);
  if (out === undefined) throw new TypeError('Value cannot be canonicalized');
  return out;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** SHA-256 of the RFC 8785 canonical form — how BCBCTI hashes stored STIX objects. */
export function jcsSha256Hex(value: unknown): string {
  return sha256Hex(Buffer.from(jcs(value), 'utf8'));
}

/** Base64url(SHA-256) — BCBCTI's content-addressed storage key: objects/{key}.json */
export function jcsSha256Base64Url(value: unknown): string {
  return createHash('sha256').update(Buffer.from(jcs(value), 'utf8')).digest('base64url');
}

/** Normalize a hex checksum ("0xABC…" / "abc…") to lowercase without prefix. */
export function normalizeHex(value: string): string {
  return value.trim().replace(/^0x/i, '').toLowerCase();
}

export function hexEquals(a: string, b: string): boolean {
  return normalizeHex(a) === normalizeHex(b);
}

/**
 * Decode a SHA-256 digest written as hex (64 chars, optional 0x) or base64/base64url (43–44 chars).
 * Observed: BCBCTI v1.0.0-rc.3 writes the artifact `hashes["SHA-256"]` as standard base64,
 * although STIX 2.1 expects hex. We accept both and compare the decoded bytes.
 */
export function decodeSha256Digest(value: string): Buffer | undefined {
  const v = value.trim();
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(v)) return Buffer.from(v.replace(/^0x/i, ''), 'hex');
  if (/^[A-Za-z0-9+/_-]{43}=?$/.test(v)) {
    const buf = Buffer.from(v.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    return buf.length === 32 ? buf : undefined;
  }
  return undefined;
}

/** Constant-format comparison of two SHA-256 digests in any supported encoding. */
export function digestEquals(a: string, b: string): boolean {
  const da = decodeSha256Digest(a);
  const db = decodeSha256Digest(b);
  return da !== undefined && db !== undefined && da.equals(db);
}

export function digestToHex(value: string): string | undefined {
  return decodeSha256Digest(value)?.toString('hex');
}

/**
 * How the deployed Registry API computes a TAR payload checksum.
 *  - raw: SHA-256 over the exact JSON text it received (observed in DCAP.Web source)
 *  - jcs: SHA-256 over the RFC 8785 canonical form (documented for the Compellio Gateway)
 */
export type ChecksumMode = 'raw' | 'jcs';

export function tarPayloadChecksum(rawPayloadText: string, mode: ChecksumMode): string {
  return mode === 'raw'
    ? sha256Hex(Buffer.from(rawPayloadText, 'utf8'))
    : jcsSha256Hex(JSON.parse(rawPayloadText));
}
