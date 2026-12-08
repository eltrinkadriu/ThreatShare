import { z } from 'zod';
import { INDICATOR_TYPES, type OrgRole } from '@threatshare/shared';
import {
  buildThreatStix,
  INDICATOR_CATEGORIES,
  isSyntheticIndicator,
  normalizeIndicator,
  SEVERITIES,
  TLP_LEVELS,
  validateBundle,
  type StixId,
} from '@threatshare/stix';
import { jcsSha256Hex } from '@threatshare/verifier';
import { AppError } from './errors.js';
import type { ThreatReport, ThreatWrite } from './threat-repo.js';

// Strip control characters except tab/newline/carriage return. Output is always escaped by the UI.
const cleanText = (s: string) => s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();

const isoDate = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?)?$/, 'ISO 8601 date/time expected')
  .refine((s) => !Number.isNaN(Date.parse(s)), 'invalid date')
  .transform((s) => new Date(s));

const httpUrl = z
  .string()
  .trim()
  .max(2048)
  .refine((s) => {
    try {
      const u = new URL(s);
      return (u.protocol === 'http:' || u.protocol === 'https:') && !u.username && !u.password;
    } catch {
      return false;
    }
  }, 'must be an http(s) URL without credentials');

export const threatFieldsSchema = z
  .object({
    title: z.string().transform(cleanText).pipe(z.string().min(3).max(200)),
    description: z.string().max(5000).transform(cleanText).default(''),
    indicatorType: z.enum(INDICATOR_TYPES),
    indicatorValue: z.string().min(1).max(2048),
    indicatorCategory: z.enum(INDICATOR_CATEGORIES).default('malicious-activity'),
    confidence: z.number().int().min(0).max(100),
    severity: z.enum(SEVERITIES),
    tlp: z.enum(TLP_LEVELS),
    sourceNote: z.string().max(2000).transform(cleanText).default(''),
    references: z.array(httpUrl).max(10).default([]),
    firstSeenAt: isoDate.optional(),
    lastSeenAt: isoDate.optional(),
    expiresAt: isoDate.optional(),
  })
  .strict();

export type ThreatFields = z.infer<typeof threatFieldsSchema>;

export interface PublisherInfo {
  organizationId: string;
  name: string;
  createdAt: string;
}

export interface PreparedThreat {
  normalizedValue: string;
  write: ThreatWrite;
  bundle: ThreatWrite['version']['stix_bundle_json'];
}

const badInput = (path: string, message: string) => new AppError(400, 'invalid_input', message, [{ path, message }]);

/**
 * Validate and normalize the fields, apply the synthetic-data policy, generate the STIX 2.1
 * objects, validate them, and produce exactly what is stored for the version.
 */
export function prepareThreat(
  f: ThreatFields,
  publisher: PublisherInfo,
  opts: { syntheticOnly: boolean; previous?: ThreatReport; now?: Date },
): PreparedThreat {
  const n = normalizeIndicator(f.indicatorType, f.indicatorValue);
  if (!n.ok) throw badInput('indicatorValue', n.error);
  if (opts.syntheticOnly && !isSyntheticIndicator(f.indicatorType, n.value)) {
    throw new AppError(
      422,
      'synthetic_data_only',
      'This deployment only accepts synthetic indicators: reserved domains (.test, .example, .invalid, example.com) and documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).',
      [{ path: 'indicatorValue', message: 'not a reserved/documentation value' }],
    );
  }
  if (f.firstSeenAt && f.lastSeenAt && f.lastSeenAt < f.firstSeenAt) throw badInput('lastSeenAt', 'Last seen must not be before first seen');
  if (f.firstSeenAt && f.expiresAt && f.expiresAt <= f.firstSeenAt) throw badInput('expiresAt', 'Expiry must be after first seen');

  let stix;
  try {
    stix = buildThreatStix({
      publisher,
      title: f.title,
      description: f.description || undefined,
      indicatorType: f.indicatorType,
      indicatorValue: n.value,
      indicatorCategory: f.indicatorCategory,
      confidence: f.confidence,
      severity: f.severity,
      tlp: f.tlp,
      validFrom: f.firstSeenAt,
      validUntil: f.expiresAt,
      references: f.references,
      now: opts.now,
      previous: opts.previous && {
        indicatorId: opts.previous.stixIndicatorId as StixId,
        reportId: opts.previous.stixReportId as StixId,
        created: opts.previous.stixCreated,
        modified: opts.previous.stixModified,
      },
    });
  } catch (err) {
    throw badInput('expiresAt', (err as Error).message);
  }

  const validation = validateBundle(stix.bundle);
  if (!validation.valid) {
    // Our own generator produced invalid STIX: a server bug, never silently stored.
    throw new AppError(500, 'stix_generation_failed', 'Generated STIX failed validation', validation.errors);
  }

  const content = {
    title: f.title,
    description: f.description,
    indicatorType: f.indicatorType,
    indicatorValue: n.value,
    indicatorCategory: f.indicatorCategory,
    confidence: f.confidence,
    severity: f.severity,
    tlp: f.tlp,
    sourceNote: f.sourceNote,
    references: f.references,
    firstSeenAt: f.firstSeenAt?.toISOString() ?? null,
    lastSeenAt: f.lastSeenAt?.toISOString() ?? null,
    expiresAt: f.expiresAt?.toISOString() ?? null,
  };

  return {
    normalizedValue: n.value,
    bundle: stix.bundle,
    write: {
      report: {
        publisher_organization_id: publisher.organizationId,
        title: f.title,
        description: f.description || null,
        indicator_type: f.indicatorType,
        indicator_value: n.value,
        indicator_category: f.indicatorCategory,
        confidence: f.confidence,
        severity: f.severity,
        tlp_marking: f.tlp,
        source_note: f.sourceNote || null,
        reference_urls: f.references,
        first_seen_at: content.firstSeenAt,
        last_seen_at: content.lastSeenAt,
        expires_at: content.expiresAt,
        stix_indicator_id: stix.indicator.id,
        stix_report_id: stix.report.id,
        stix_created: stix.indicator.created,
        stix_modified: stix.indicator.modified,
      },
      version: {
        content_json: content,
        stix_bundle_json: stix.bundle,
        stix_object_id: stix.indicator.id,
        content_sha256: jcsSha256Hex(stix.indicator),
      },
    },
  };
}

export const isContributor = (role: OrgRole) => role === 'owner' || role === 'admin' || role === 'analyst';

const EDITABLE = ['submitted', 'under_review', 'changes_requested', 'approved', 'published'];
const REVIEWABLE = ['submitted', 'under_review'];
const TLP_ORDER = ['white', 'green', 'amber', 'red'] as const;
export type PublishableTlp = 'white' | 'green' | 'amber';

/** Reasons a report may not be published to BCBCTI (empty = publishable). */
export function publishBlockers(r: Pick<ThreatReport, 'status' | 'tlp'>, maxTlp: PublishableTlp = 'green'): string[] {
  const reasons: string[] = [];
  if (r.status !== 'approved') reasons.push(`only approved reports can be published (status is ${r.status})`);
  if (r.tlp === 'red') reasons.push('TLP:RED reports are never published to a shared collection');
  else if (TLP_ORDER.indexOf(r.tlp) > TLP_ORDER.indexOf(maxTlp)) {
    reasons.push(
      `this BCBCTI collection has no access control and only accepts up to TLP:${maxTlp.toUpperCase()}; share TLP:${r.tlp.toUpperCase()} reports through a sharing group instead`,
    );
  }
  return reasons;
}

/** Reasons a report may not be shared with a group (empty = shareable). */
export function shareBlockers(r: Pick<ThreatReport, 'status' | 'tlp'>): string[] {
  const reasons: string[] = [];
  if (r.status !== 'approved' && r.status !== 'published') reasons.push(`only approved or published reports can be shared (status is ${r.status})`);
  if (r.tlp === 'red') reasons.push('TLP:RED reports are never shared with a group');
  return reasons;
}

export function threatPermissions(
  report: ThreatReport,
  role: OrgRole | null,
  userId: string,
  currentVersionAuthor: string | null,
  opts: { maxPublishTlp?: PublishableTlp; publicationInFlight?: boolean; currentVersionPublished?: boolean } = {},
) {
  const contributor = role !== null && isContributor(role);
  const manager = role === 'owner' || role === 'admin';
  const notAuthor = currentVersionAuthor !== userId;
  return {
    canEdit: contributor && EDITABLE.includes(report.status) && !opts.publicationInFlight,
    canStartReview: contributor && notAuthor && report.status === 'submitted',
    canReview: contributor && notAuthor && REVIEWABLE.includes(report.status),
    canPublish: contributor && publishBlockers(report, opts.maxPublishTlp).length === 0 && !opts.publicationInFlight && !opts.currentVersionPublished,
    canShare: contributor && shareBlockers(report).length === 0,
    canRevoke: manager && report.status !== 'revoked' && report.status !== 'rejected',
    canSeeSourceNote: contributor,
  };
}
