import { createHash } from 'node:crypto';
import type { IndicatorType } from '@threatshare/shared';
import { buildPattern, newStixId, stixTimestamp, type StixId } from './index.js';
import { TLP_MARKING_IDS, type TlpLevel } from './tlp.js';

/** STIX 2.1 indicator-type-ov (open vocabulary). */
export const INDICATOR_CATEGORIES = [
  'malicious-activity',
  'anomalous-activity',
  'anonymization',
  'compromised',
  'attribution',
  'benign',
  'unknown',
] as const;
export type IndicatorCategory = (typeof INDICATOR_CATEGORIES)[number];

export const SEVERITIES = ['low', 'medium', 'high', 'critical', 'unknown'] as const;
export type Severity = (typeof SEVERITIES)[number];

// Fixed namespace for ThreatShare-derived identity ids (UUIDv5).
const THREATSHARE_NAMESPACE = 'c3a1f6d2-6b0e-4f7a-9d3c-2e8b5a4f1c07';

export function uuidv5(name: string, namespace = THREATSHARE_NAMESPACE): string {
  const ns = Buffer.from(namespace.replace(/-/g, ''), 'hex');
  const b = createHash('sha1').update(ns).update(name, 'utf8').digest().subarray(0, 16);
  b[6] = (b[6]! & 0x0f) | 0x50;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Stable STIX identity id for a ThreatShare organization. */
export const identityIdForOrganization = (organizationId: string): StixId =>
  `identity--${uuidv5(`organization:${organizationId}`)}`;

export interface StixExternalReference {
  source_name: string;
  url: string;
}

export interface ThreatStixInput {
  publisher: { organizationId: string; name: string; createdAt: string };
  title: string;
  description?: string;
  indicatorType: IndicatorType;
  /** Already normalized (see normalizeIndicator). */
  indicatorValue: string;
  indicatorCategory: IndicatorCategory;
  confidence: number;
  severity: Severity;
  tlp: TlpLevel;
  validFrom?: Date;
  validUntil?: Date;
  references?: string[];
  /** For a new version of an existing threat: keep ids and `created`, bump `modified`. */
  previous?: { indicatorId: StixId; reportId: StixId; created: string; modified: string };
  now?: Date;
}

export interface ThreatStix {
  bundle: { type: 'bundle'; id: StixId; objects: Record<string, unknown>[] };
  identity: Record<string, unknown>;
  indicator: Record<string, unknown> & { id: StixId; created: string; modified: string };
  report: Record<string, unknown> & { id: StixId };
}

const compact = <T extends object>(obj: T): T =>
  Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined && v !== null)) as T;

/**
 * Build the STIX 2.1 objects for one version of a threat report: the publisher `identity`,
 * the `indicator` and a `report` that references both. Internal-only fields (source note,
 * reviewer notes) are deliberately not part of the STIX output.
 */
export function buildThreatStix(input: ThreatStixInput): ThreatStix {
  if (!Number.isInteger(input.confidence) || input.confidence < 0 || input.confidence > 100) {
    throw new RangeError('confidence must be an integer between 0 and 100');
  }
  const nowMs = (input.now ?? new Date()).getTime();
  // STIX versioning: a new version keeps id + created and must have a strictly later `modified`.
  const modifiedMs = input.previous ? Math.max(nowMs, Date.parse(input.previous.modified) + 1) : nowMs;
  const modified = stixTimestamp(new Date(modifiedMs));
  const created = input.previous?.created ?? modified;

  const validFrom = input.validFrom ? stixTimestamp(input.validFrom) : created;
  const validUntil = input.validUntil ? stixTimestamp(input.validUntil) : undefined;
  if (validUntil && Date.parse(validUntil) <= Date.parse(validFrom)) {
    throw new RangeError('expiry must be after the first-seen / valid-from time');
  }

  const marking = [TLP_MARKING_IDS[input.tlp]];
  const identityId = identityIdForOrganization(input.publisher.organizationId);
  const externalReferences: StixExternalReference[] | undefined = input.references?.length
    ? input.references.map((url) => ({ source_name: 'reference', url }))
    : undefined;

  const identity = {
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: stixTimestamp(new Date(input.publisher.createdAt)),
    modified: stixTimestamp(new Date(input.publisher.createdAt)),
    name: input.publisher.name,
    identity_class: 'organization',
  };

  const indicator = compact({
    type: 'indicator',
    spec_version: '2.1',
    id: input.previous?.indicatorId ?? newStixId('indicator'),
    created_by_ref: identityId,
    created,
    modified,
    name: input.title,
    description: input.description || undefined,
    indicator_types: [input.indicatorCategory],
    pattern: buildPattern(input.indicatorType, input.indicatorValue),
    pattern_type: 'stix',
    valid_from: validFrom,
    valid_until: validUntil,
    confidence: input.confidence,
    external_references: externalReferences,
    object_marking_refs: marking,
  }) as ThreatStix['indicator'];

  const report = compact({
    type: 'report',
    spec_version: '2.1',
    id: input.previous?.reportId ?? newStixId('report'),
    created_by_ref: identityId,
    created,
    modified,
    name: input.title,
    description: input.description || undefined,
    report_types: ['threat-report'],
    published: modified,
    object_refs: [indicator.id, identityId],
    confidence: input.confidence,
    labels: [`severity:${input.severity}`],
    object_marking_refs: marking,
  }) as ThreatStix['report'];

  return {
    bundle: { type: 'bundle', id: newStixId('bundle'), objects: [identity, indicator, report] },
    identity,
    indicator,
    report,
  };
}
