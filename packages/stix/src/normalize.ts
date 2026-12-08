import { domainToASCII } from 'node:url';
import type { IndicatorType } from '@threatshare/shared';

export type NormalizeResult = { ok: true; value: string } | { ok: false; error: string };

const fail = (error: string): NormalizeResult => ({ ok: false, error });

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** Domain: trimmed, lower-case, IDNA (punycode) form, no trailing dot, at least two labels. */
export function normalizeDomain(raw: string): NormalizeResult {
  let v = raw.trim().replace(/\.$/, '');
  if (!v) return fail('Domain is required');
  if (/[\s/:@?#]/.test(v)) return fail('Enter a bare domain name (no scheme, path, port or spaces)');
  v = domainToASCII(v.toLowerCase());
  if (!v) return fail('Not a valid domain name');
  if (v.length > 253) return fail('Domain name is too long');
  const labels = v.split('.');
  if (labels.length < 2) return fail('Domain must include a top-level domain');
  if (!labels.every((l) => LABEL_RE.test(l))) return fail('Not a valid domain name');
  if (/^\d+$/.test(labels[labels.length - 1]!)) return fail('Use the IPv4 type for IP addresses');
  return { ok: true, value: v };
}

/** IPv4: strict dotted quad, no leading zeros (they are ambiguous: octal vs decimal). */
export function normalizeIpv4(raw: string): NormalizeResult {
  const v = raw.trim();
  if (!IPV4_RE.test(v)) return fail('Enter a single IPv4 address such as 192.0.2.10');
  return { ok: true, value: v };
}

/** URL: http(s) only, no credentials, WHATWG-normalized (lower-case scheme/host, default port dropped). */
export function normalizeUrl(raw: string): NormalizeResult {
  const v = raw.trim();
  if (!v) return fail('URL is required');
  if (v.length > 2048) return fail('URL is too long');
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return fail('Not a valid URL');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return fail('Only http and https URLs are supported');
  if (u.username || u.password) return fail('Remove credentials from the URL before sharing it');
  if (!u.hostname) return fail('URL must include a host');
  const host = u.hostname.startsWith('[') ? null : u.hostname;
  if (host && !IPV4_RE.test(host) && !normalizeDomain(host).ok) return fail('URL host is not a valid domain or IPv4 address');
  return { ok: true, value: u.href };
}

/** SHA-256: 64 hex characters, lower-case. */
export function normalizeSha256(raw: string): NormalizeResult {
  const v = raw.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(v)) return fail('A SHA-256 hash is exactly 64 hexadecimal characters');
  return { ok: true, value: v };
}

export function normalizeIndicator(type: IndicatorType, raw: string): NormalizeResult {
  switch (type) {
    case 'domain':
      return normalizeDomain(raw);
    case 'ipv4':
      return normalizeIpv4(raw);
    case 'url':
      return normalizeUrl(raw);
    case 'sha256':
      return normalizeSha256(raw);
  }
}

// ---------------------------------------------------------------------------
// Synthetic-data guard. In the PoC, everything published may reach an open BCBCTI
// collection and a public chain, so only reserved documentation values are accepted
// unless the operator explicitly turns this off.
// ---------------------------------------------------------------------------

const RESERVED_TLDS = ['test', 'example', 'invalid', 'localhost']; // RFC 2606 / RFC 6761
const RESERVED_DOMAINS = ['example.com', 'example.net', 'example.org']; // RFC 2606
const DOC_NETS = ['192.0.2.', '198.51.100.', '203.0.113.']; // RFC 5737

export function isReservedDomain(domain: string): boolean {
  const d = domain.toLowerCase();
  const tld = d.split('.').pop() ?? '';
  return RESERVED_TLDS.includes(tld) || RESERVED_DOMAINS.some((r) => d === r || d.endsWith(`.${r}`));
}

export function isDocumentationIpv4(ip: string): boolean {
  return DOC_NETS.some((n) => ip.startsWith(n));
}

/**
 * True when a normalized indicator is a reserved/documentation value. SHA-256 hashes cannot be
 * classified, so they are accepted (a hash is not infrastructure and reveals nothing by itself).
 */
export function isSyntheticIndicator(type: IndicatorType, normalized: string): boolean {
  switch (type) {
    case 'domain':
      return isReservedDomain(normalized);
    case 'ipv4':
      return isDocumentationIpv4(normalized);
    case 'url': {
      const host = new URL(normalized).hostname;
      return IPV4_RE.test(host) ? isDocumentationIpv4(host) : isReservedDomain(host);
    }
    case 'sha256':
      return true;
  }
}
