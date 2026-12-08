import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type { IndicatorType } from '@threatshare/shared';
import type { AuthUser } from './auth.js';
import { AppError, fromDbError } from './errors.js';

export interface ThreatReport {
  id: string;
  publisherOrganizationId: string;
  createdBy: string | null;
  title: string;
  description: string | null;
  indicatorType: IndicatorType;
  indicatorValue: string;
  indicatorCategory: string;
  confidence: number;
  severity: string;
  tlp: 'white' | 'green' | 'amber' | 'red';
  sourceNote: string | null;
  referenceUrls: string[];
  status: string;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  expiresAt: string | null;
  currentVersion: number;
  stixIndicatorId: string;
  stixReportId: string;
  stixCreated: string;
  stixModified: string;
  revokedAt: string | null;
  revokedReason: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ThreatVersion {
  id: string;
  versionNumber: number;
  contentJson: Record<string, unknown>;
  stixBundleJson: { type: 'bundle'; id: string; objects: Record<string, unknown>[] };
  stixObjectId: string;
  contentSha256: string;
  createdBy: string | null;
  createdAt: string;
  changeReason: string | null;
}

export interface Review {
  id: string;
  threatVersionId: string;
  reviewerUserId: string | null;
  decision: 'approved' | 'rejected' | 'needs_changes';
  confidenceNote: string | null;
  reason: string | null;
  createdAt: string;
}

export interface ThreatListFilter {
  orgId: string;
  statuses?: string[];
  severity?: string;
  indicatorType?: string;
  q?: string;
  limit: number;
}

/** Row shape written by ts_submit_threat / ts_create_threat_version (snake_case, as the SQL expects). */
export interface ThreatWrite {
  report: Record<string, unknown>;
  version: {
    content_json: Record<string, unknown>;
    stix_bundle_json: unknown;
    stix_object_id: string;
    content_sha256: string;
  };
}

export interface ThreatRepository {
  list(filter: ThreatListFilter): Promise<ThreatReport[]>;
  get(id: string): Promise<ThreatReport | null>;
  versions(id: string): Promise<ThreatVersion[]>;
  reviews(id: string): Promise<Review[]>;
  findLiveDuplicate(orgId: string, type: IndicatorType, value: string, excludeId?: string): Promise<string | null>;
  submit(w: ThreatWrite): Promise<ThreatReport>;
  createVersion(id: string, expectedVersion: number, w: ThreatWrite, reason: string): Promise<ThreatReport>;
  startReview(id: string): Promise<ThreatReport>;
  review(id: string, version: number, decision: Review['decision'], reason?: string, confidenceNote?: string): Promise<ThreatReport>;
  revoke(id: string, reason: string): Promise<ThreatReport>;
}

export type ThreatRepoFactory = (user: AuthUser, requestId: string) => ThreatRepository;

type Row = Record<string, unknown>;

export const toThreat = (r: Row): ThreatReport => ({
  id: r.id as string,
  publisherOrganizationId: r.publisher_organization_id as string,
  createdBy: (r.created_by as string | null) ?? null,
  title: r.title as string,
  description: (r.description as string | null) ?? null,
  indicatorType: r.indicator_type as IndicatorType,
  indicatorValue: r.indicator_value as string,
  indicatorCategory: r.indicator_category as string,
  confidence: r.confidence as number,
  severity: r.severity as string,
  tlp: r.tlp_marking as ThreatReport['tlp'],
  sourceNote: (r.source_note as string | null) ?? null,
  referenceUrls: (r.reference_urls as string[] | null) ?? [],
  status: r.status as string,
  firstSeenAt: (r.first_seen_at as string | null) ?? null,
  lastSeenAt: (r.last_seen_at as string | null) ?? null,
  expiresAt: (r.expires_at as string | null) ?? null,
  currentVersion: r.current_version as number,
  stixIndicatorId: r.stix_indicator_id as string,
  stixReportId: r.stix_report_id as string,
  stixCreated: r.stix_created as string,
  stixModified: r.stix_modified as string,
  revokedAt: (r.revoked_at as string | null) ?? null,
  revokedReason: (r.revoked_reason as string | null) ?? null,
  createdAt: r.created_at as string,
  updatedAt: r.updated_at as string,
});

const toVersion = (r: Row): ThreatVersion => ({
  id: r.id as string,
  versionNumber: r.version_number as number,
  contentJson: r.content_json as Record<string, unknown>,
  stixBundleJson: r.stix_bundle_json as ThreatVersion['stixBundleJson'],
  stixObjectId: r.stix_object_id as string,
  contentSha256: r.content_sha256 as string,
  createdBy: (r.created_by as string | null) ?? null,
  createdAt: r.created_at as string,
  changeReason: (r.change_reason as string | null) ?? null,
});

const toReview = (r: Row): Review => ({
  id: r.id as string,
  threatVersionId: r.threat_version_id as string,
  reviewerUserId: (r.reviewer_user_id as string | null) ?? null,
  decision: r.decision as Review['decision'],
  confidenceNote: (r.confidence_note as string | null) ?? null,
  reason: (r.reason as string | null) ?? null,
  createdAt: r.created_at as string,
});

function check<T>(res: { data: T; error: { code?: string; message?: string; hint?: string | null } | null }): T {
  if (res.error) throw fromDbError(res.error);
  return res.data;
}

const escapeLike = (s: string) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

export class SupabaseThreatRepository implements ThreatRepository {
  private readonly db: SupabaseClient;
  private readonly admin: SupabaseClient | null;

  constructor(
    url: string,
    publishableKey: string,
    serviceRoleKey: string | undefined,
    private readonly user: AuthUser,
    requestId: string,
  ) {
    const auth = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };
    const headers = { 'x-request-id': requestId };
    this.db = createClient(url, publishableKey, { accessToken: async () => user.token, auth, global: { headers } });
    this.admin = serviceRoleKey ? createClient(url, serviceRoleKey, { auth, global: { headers } }) : null;
  }

  private writer(): SupabaseClient {
    if (!this.admin) throw new AppError(503, 'writes_not_configured', 'Threat writes are not configured on this server');
    return this.admin;
  }

  async list(f: ThreatListFilter) {
    let q = this.db
      .from('threat_reports')
      .select('*')
      .eq('publisher_organization_id', f.orgId)
      .order('updated_at', { ascending: false })
      .limit(f.limit);
    if (f.statuses?.length) q = q.in('status', f.statuses);
    if (f.severity) q = q.eq('severity', f.severity);
    if (f.indicatorType) q = q.eq('indicator_type', f.indicatorType);
    if (f.q) q = q.ilike('title', `%${escapeLike(f.q)}%`);
    return (check(await q) as Row[]).map(toThreat);
  }

  async get(id: string) {
    const row = check(await this.db.from('threat_reports').select('*').eq('id', id).maybeSingle());
    return row ? toThreat(row as Row) : null;
  }

  async versions(id: string) {
    const rows = check(
      await this.db.from('threat_versions').select('*').eq('threat_report_id', id).order('version_number', { ascending: false }),
    ) as Row[];
    return rows.map(toVersion);
  }

  async reviews(id: string) {
    const rows = check(
      await this.db.from('reviews').select('*').eq('threat_report_id', id).order('created_at', { ascending: false }),
    ) as Row[];
    return rows.map(toReview);
  }

  async findLiveDuplicate(orgId: string, type: IndicatorType, value: string, excludeId?: string) {
    let q = this.db
      .from('threat_reports')
      .select('id')
      .eq('publisher_organization_id', orgId)
      .eq('indicator_type', type)
      .eq('indicator_value', value)
      .not('status', 'in', '(rejected,revoked,expired)')
      .limit(1);
    if (excludeId) q = q.neq('id', excludeId);
    const rows = check(await q) as Row[];
    return (rows[0]?.id as string | undefined) ?? null;
  }

  async submit(w: ThreatWrite) {
    const row = check(
      await this.writer().rpc('ts_submit_threat', { p_actor: this.user.id, p_report: w.report, p_version: w.version }).single(),
    );
    return toThreat(row as Row);
  }

  async createVersion(id: string, expectedVersion: number, w: ThreatWrite, reason: string) {
    const row = check(
      await this.writer()
        .rpc('ts_create_threat_version', {
          p_actor: this.user.id,
          p_report_id: id,
          p_expected_version: expectedVersion,
          p_report: w.report,
          p_version: w.version,
          p_reason: reason,
        })
        .single(),
    );
    return toThreat(row as Row);
  }

  async startReview(id: string) {
    const row = check(await this.writer().rpc('ts_start_review', { p_actor: this.user.id, p_report_id: id }).single());
    return toThreat(row as Row);
  }

  async review(id: string, version: number, decision: Review['decision'], reason?: string, confidenceNote?: string) {
    const row = check(
      await this.writer()
        .rpc('ts_review_threat', {
          p_actor: this.user.id,
          p_report_id: id,
          p_version: version,
          p_decision: decision,
          p_reason: reason ?? null,
          p_confidence_note: confidenceNote ?? null,
        })
        .single(),
    );
    return toThreat(row as Row);
  }

  async revoke(id: string, reason: string) {
    const row = check(
      await this.writer().rpc('ts_revoke_threat', { p_actor: this.user.id, p_report_id: id, p_reason: reason }).single(),
    );
    return toThreat(row as Row);
  }
}

export function supabaseThreatRepoFactory(url: string, publishableKey: string, serviceRoleKey?: string): ThreatRepoFactory {
  return (user, requestId) => new SupabaseThreatRepository(url, publishableKey, serviceRoleKey, user, requestId);
}
