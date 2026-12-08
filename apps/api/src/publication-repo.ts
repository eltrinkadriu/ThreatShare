import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type { VerificationResult } from '@threatshare/verifier';
import type { AuthUser } from './auth.js';
import { AppError, fromDbError } from './errors.js';
import type { ClaimedPublication, PublicationEvent, PublicationPatch, PublicationStore } from './publication-worker.js';

export type PublicationStatus = 'queued' | 'submitted' | 'registered' | 'failed';
export type VerificationSource = 'threatshare' | 'bcbcti' | 'provided';

export interface Publication {
  id: string;
  threatReportId: string;
  threatVersionId: string;
  versionNumber: number;
  provider: string;
  collectionId: string;
  stixObjectId: string;
  stixObjectVersion: string;
  publicationStatus: PublicationStatus;
  taxiiStatusId: string | null;
  tarId: string | null;
  tarVersion: number | null;
  receiptId: string | null;
  submitAttempts: number;
  pollCount: number;
  submittedAt: string | null;
  registeredAt: string | null;
  lastPolledAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PublicationListItem {
  publicationId: string;
  origin: 'own' | 'shared';
  threatReportId: string;
  title: string;
  reportStatus: string;
  tlp: string;
  publisherOrganizationId: string;
  publisherName: string;
  versionNumber: number;
  publicationStatus: PublicationStatus;
  stixObjectId: string;
  stixObjectVersion: string;
  taxiiStatusId: string | null;
  tarId: string | null;
  tarVersion: number | null;
  receiptId: string | null;
  submittedAt: string | null;
  registeredAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  createdAt: string;
  lastVerificationStatus: string | null;
  lastVerifiedAt: string | null;
}

export interface VerificationRecord {
  id: string;
  publicationId: string;
  organizationId: string;
  requestedBy: string | null;
  source: VerificationSource;
  status: string;
  message: string;
  stixObjectId: string | null;
  tarId: string | null;
  tarVersion: number | null;
  checks: Record<string, unknown>;
  verifiedAt: string;
  createdAt: string;
}

export interface PublicationEventRecord {
  id: string;
  event: string;
  detail: Record<string, unknown>;
  createdAt: string;
}

export interface OrgPublication {
  publication: Publication;
  origin: 'own' | 'shared';
  title: string;
  tlp: string;
  reportStatus: string;
  publisherOrganizationId: string;
  publisherName: string;
  stixObject: Record<string, unknown> | null;
  events: PublicationEventRecord[];
  verifications: VerificationRecord[];
}

/** Publications and verifications as seen by one authenticated caller. */
export interface PublicationRepository {
  /** Queue the current approved version (service-role write, re-checked in SQL). */
  request(reportId: string, version: number, collectionId: string): Promise<Publication>;
  listForReport(reportId: string): Promise<Publication[]>;
  listForOrg(orgId: string, limit: number): Promise<PublicationListItem[]>;
  getForOrg(orgId: string, publicationId: string): Promise<OrgPublication | null>;
  recordVerification(orgId: string, publicationId: string, source: VerificationSource, result: VerificationResult): Promise<VerificationRecord>;
}

export type PublicationRepoFactory = (user: AuthUser, requestId: string) => PublicationRepository;

type Row = Record<string, unknown>;
const s = (v: unknown) => (v === undefined || v === null ? null : String(v));
const n = (v: unknown) => (v === undefined || v === null ? null : Number(v));

export const toPublication = (r: Row): Publication => ({
  id: r.id as string,
  threatReportId: r.threat_report_id as string,
  threatVersionId: r.threat_version_id as string,
  versionNumber: r.version_number as number,
  provider: r.provider as string,
  collectionId: r.collection_id as string,
  stixObjectId: r.stix_object_id as string,
  stixObjectVersion: r.stix_object_version as string,
  publicationStatus: r.publication_status as PublicationStatus,
  taxiiStatusId: s(r.taxii_status_id),
  tarId: s(r.tar_id),
  tarVersion: n(r.tar_version),
  receiptId: s(r.receipt_id),
  submitAttempts: Number(r.submit_attempts ?? 0),
  pollCount: Number(r.poll_count ?? 0),
  submittedAt: s(r.submitted_at),
  registeredAt: s(r.registered_at),
  lastPolledAt: s(r.last_polled_at),
  errorCode: s(r.error_code),
  errorMessage: s(r.error_message),
  createdAt: r.created_at as string,
  updatedAt: (r.updated_at as string) ?? (r.created_at as string),
});

export const toVerification = (r: Row): VerificationRecord => ({
  id: r.id as string,
  publicationId: r.publication_id as string,
  organizationId: r.organization_id as string,
  requestedBy: s(r.requested_by),
  source: r.source as VerificationSource,
  status: r.status as string,
  message: r.message as string,
  stixObjectId: s(r.stix_object_id),
  tarId: s(r.tar_id),
  tarVersion: n(r.tar_version),
  checks: (r.checks_json as Record<string, unknown>) ?? {},
  verifiedAt: r.verified_at as string,
  createdAt: r.created_at as string,
});

const toListItem = (r: Row): PublicationListItem => ({
  publicationId: r.publication_id as string,
  origin: r.origin as 'own' | 'shared',
  threatReportId: r.threat_report_id as string,
  title: r.title as string,
  reportStatus: r.report_status as string,
  tlp: r.tlp_marking as string,
  publisherOrganizationId: r.publisher_organization_id as string,
  publisherName: r.publisher_name as string,
  versionNumber: r.version_number as number,
  publicationStatus: r.publication_status as PublicationStatus,
  stixObjectId: r.stix_object_id as string,
  stixObjectVersion: r.stix_object_version as string,
  taxiiStatusId: s(r.taxii_status_id),
  tarId: s(r.tar_id),
  tarVersion: n(r.tar_version),
  receiptId: s(r.receipt_id),
  submittedAt: s(r.submitted_at),
  registeredAt: s(r.registered_at),
  errorCode: s(r.error_code),
  errorMessage: s(r.error_message),
  createdAt: r.created_at as string,
  lastVerificationStatus: s(r.last_verification_status),
  lastVerifiedAt: s(r.last_verified_at),
});

function check<T>(res: { data: T; error: { code?: string; message?: string; hint?: string | null } | null }): T {
  if (res.error) throw fromDbError(res.error);
  return res.data;
}

const authOpts = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };

export class SupabasePublicationRepository implements PublicationRepository {
  private readonly db: SupabaseClient;
  private readonly admin: SupabaseClient | null;

  constructor(url: string, publishableKey: string, serviceRoleKey: string | undefined, private readonly user: AuthUser, requestId: string) {
    const headers = { 'x-request-id': requestId };
    this.db = createClient(url, publishableKey, { accessToken: async () => user.token, auth: authOpts, global: { headers } });
    this.admin = serviceRoleKey ? createClient(url, serviceRoleKey, { auth: authOpts, global: { headers } }) : null;
  }

  private writer(): SupabaseClient {
    if (!this.admin) throw new AppError(503, 'writes_not_configured', 'Publication writes are not configured on this server');
    return this.admin;
  }

  async request(reportId: string, version: number, collectionId: string) {
    const row = check(
      await this.writer()
        .rpc('ts_request_publication', { p_actor: this.user.id, p_report_id: reportId, p_version: version, p_collection: collectionId })
        .single(),
    );
    return toPublication(row as Row);
  }

  async listForReport(reportId: string) {
    const rows = check(
      await this.db.from('publications').select('*').eq('threat_report_id', reportId).order('created_at', { ascending: false }),
    ) as Row[];
    return rows.map(toPublication);
  }

  async listForOrg(orgId: string, limit: number) {
    const rows = check(await this.db.rpc('list_org_publications', { p_org: orgId, p_limit: limit })) as Row[];
    return rows.map(toListItem);
  }

  async getForOrg(orgId: string, publicationId: string) {
    const res = await this.db.rpc('get_org_publication', { p_org: orgId, p_publication: publicationId });
    if (res.error?.code === 'P0002') return null;
    const j = check(res) as Row | null;
    if (!j) return null;
    return {
      publication: toPublication(j.publication as Row),
      origin: j.origin as 'own' | 'shared',
      title: j.title as string,
      tlp: j.tlp as string,
      reportStatus: j.report_status as string,
      publisherOrganizationId: j.publisher_organization_id as string,
      publisherName: j.publisher_name as string,
      stixObject: (j.stix_object as Record<string, unknown> | null) ?? null,
      events: ((j.events as Row[]) ?? []).map((e) => ({
        id: e.id as string,
        event: e.event as string,
        detail: (e.detail_json as Record<string, unknown>) ?? {},
        createdAt: e.created_at as string,
      })),
      verifications: ((j.verifications as Row[]) ?? []).map(toVerification),
    };
  }

  async recordVerification(orgId: string, publicationId: string, source: VerificationSource, result: VerificationResult) {
    const row = check(
      await this.writer()
        .rpc('ts_record_verification', {
          p_actor: this.user.id,
          p_org: orgId,
          p_publication: publicationId,
          p_source: source,
          p_result: result,
        })
        .single(),
    );
    return toVerification(row as Row);
  }
}

export function supabasePublicationRepoFactory(url: string, publishableKey: string, serviceRoleKey?: string): PublicationRepoFactory {
  return (user, requestId) => new SupabasePublicationRepository(url, publishableKey, serviceRoleKey, user, requestId);
}

/** Service-role store used only by the background publication worker. */
export class SupabasePublicationStore implements PublicationStore {
  private readonly admin: SupabaseClient;

  constructor(url: string, serviceRoleKey: string) {
    this.admin = createClient(url, serviceRoleKey, { auth: authOpts });
  }

  async claim(limit: number, leaseSeconds: number): Promise<ClaimedPublication[]> {
    const rows = check(await this.admin.rpc('ts_claim_publications', { p_limit: limit, p_lease_seconds: leaseSeconds })) as Row[];
    return rows.map((r) => ({
      id: r.id as string,
      publicationStatus: r.publication_status as 'queued' | 'submitted',
      stixObjectId: r.stix_object_id as string,
      stixObjectVersion: r.stix_object_version as string,
      taxiiStatusId: s(r.taxii_status_id),
      submitAttempts: Number(r.submit_attempts ?? 0),
      pollCount: Number(r.poll_count ?? 0),
      stixObject: (r.stix_object as Record<string, unknown> | null) ?? null,
    }));
  }

  async update(id: string, patch: PublicationPatch, event: PublicationEvent | null, detail?: Record<string, unknown>) {
    check(await this.admin.rpc('ts_update_publication', { p_id: id, p_patch: patch, p_event: event, p_detail: detail ?? {} }));
  }
}
