/**
 * Minimal STIX 2.1 builders used from Phase 0 (smoke test) onward.
 *
 * Phase 2 extends this package with report/identity/marking builders and validation
 * against the official OASIS STIX 2.1 JSON schemas. Until then the builders here only
 * produce the subset of properties we can guarantee to be valid.
 *
 * IMPORTANT for registration: BCBCTI re-serializes submitted objects before hashing
 * (it drops nulls). Builders must therefore never emit `null`/`undefined` values, so the
 * canonical form we hash locally is byte-identical to the one BCBCTI hashes.
 */
import { randomUUID } from 'node:crypto';
import type { IndicatorType } from '@threatshare/shared';

export const STIX_SPEC_VERSION = '2.1';

export type StixId = `${string}--${string}`;

export interface StixIndicator {
  type: 'indicator';
  spec_version: '2.1';
  id: StixId;
  created: string;
  modified: string;
  name: string;
  description?: string;
  indicator_types?: string[];
  pattern: string;
  pattern_type: 'stix';
  valid_from: string;
  valid_until?: string;
  confidence?: number;
  labels?: string[];
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const STIX_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

export function newStixId(type: string): StixId {
  return `${type}--${randomUUID()}`;
}

export function isValidStixId(id: string, expectedType?: string): boolean {
  const idx = id.indexOf('--');
  if (idx <= 0) return false;
  const type = id.slice(0, idx);
  const uuid = id.slice(idx + 2);
  if (expectedType && type !== expectedType) return false;
  return UUID_RE.test(uuid);
}

/** STIX 2.1 timestamps: UTC, `Z` suffix, millisecond precision here. */
export function stixTimestamp(date: Date = new Date()): string {
  return date.toISOString();
}

export function isValidStixTimestamp(value: string): boolean {
  return STIX_TIMESTAMP_RE.test(value) && !Number.isNaN(Date.parse(value));
}

/** Escape a value for use inside a single-quoted STIX pattern string literal. */
export function escapePatternString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

const PATTERN_PATHS: Record<IndicatorType, string> = {
  domain: 'domain-name:value',
  ipv4: 'ipv4-addr:value',
  url: 'url:value',
  sha256: "file:hashes.'SHA-256'",
};

/** Build a STIX comparison pattern for a (pre-normalized) indicator value. */
export function buildPattern(type: IndicatorType, normalizedValue: string): string {
  return `[${PATTERN_PATHS[type]} = '${escapePatternString(normalizedValue)}']`;
}

export interface IndicatorInput {
  name: string;
  indicatorType: IndicatorType;
  value: string;
  description?: string;
  indicatorTypes?: string[];
  confidence?: number;
  validFrom?: Date;
  validUntil?: Date;
  labels?: string[];
  now?: Date;
  id?: StixId;
}

/** Drop undefined keys so the serialized object never contains null/undefined. */
function compact<T extends object>(obj: T): T {
  return Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined && v !== null)) as T;
}

export * from './normalize.js';
export * from './tlp.js';
export * from './threat.js';
export * from './validate.js';

export function buildIndicator(input: IndicatorInput): StixIndicator {
  const now = stixTimestamp(input.now ?? new Date());
  if (input.confidence !== undefined && (input.confidence < 0 || input.confidence > 100)) {
    throw new RangeError('confidence must be between 0 and 100');
  }
  const indicator: StixIndicator = compact({
    type: 'indicator' as const,
    spec_version: '2.1' as const,
    id: input.id ?? newStixId('indicator'),
    created: now,
    modified: now,
    name: input.name,
    description: input.description,
    indicator_types:
      input.indicatorTypes && input.indicatorTypes.length > 0 ? input.indicatorTypes : undefined,
    pattern: buildPattern(input.indicatorType, input.value),
    pattern_type: 'stix' as const,
    valid_from: input.validFrom ? stixTimestamp(input.validFrom) : now,
    valid_until: input.validUntil ? stixTimestamp(input.validUntil) : undefined,
    confidence: input.confidence,
    labels: input.labels && input.labels.length > 0 ? input.labels : undefined,
  });
  return indicator;
}
