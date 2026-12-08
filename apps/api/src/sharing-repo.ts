import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type { AuthUser } from './auth.js';
import { fromDbError } from './errors.js';

export type SharingPolicy = 'invite_only' | 'approved_members';
export type GroupMemberStatus = 'pending' | 'active' | 'removed';

export interface GroupSummary {
  id: string;
  name: string;
  description: string | null;
  sharingPolicy: SharingPolicy;
  ownerOrganizationId: string;
  ownerName: string;
  myStatus: GroupMemberStatus;
  activeMembers: number;
  createdAt: string;
}

export interface GroupDetail {
  group: {
    id: string;
    name: string;
    description: string | null;
    sharingPolicy: SharingPolicy;
    ownerOrganizationId: string;
    ownerName: string;
    createdAt: string;
  };
  myStatus: GroupMemberStatus;
  members: { organizationId: string; name: string; slug: string; status: GroupMemberStatus; joinedAt: string | null }[];
  shares: {
    shareId: string;
    threatReportId: string;
    title: string;
    version: number;
    publisherOrganizationId: string;
    publisherName: string;
    sharedAt: string;
  }[];
}

export interface ReportShare {
  id: string;
  threatReportId: string;
  threatVersionId: string;
  sharingGroupId: string;
  sharedBy: string | null;
  sharedAt: string;
  revokedAt: string | null;
  revokeReason: string | null;
}

export interface SharedFeedItem {
  shareId: string;
  threatReportId: string;
  versionNumber: number;
  title: string;
  indicatorType: string;
  severity: string;
  confidence: number;
  tlp: string;
  reportStatus: string;
  publisherOrganizationId: string;
  publisherName: string;
  sharingGroupId: string;
  groupName: string;
  sharedAt: string;
  publicationId: string | null;
  publicationStatus: string | null;
  lastVerificationStatus: string | null;
}

export interface SharedThreat {
  share: { id: string; sharedAt: string; sharingGroupId: string; groupName: string };
  report: {
    id: string;
    status: string;
    revokedAt: string | null;
    revokedReason: string | null;
    publisherOrganizationId: string;
    publisherName: string;
    stixIndicatorId: string;
    stixReportId: string;
  };
  version: {
    id: string;
    versionNumber: number;
    content: Record<string, unknown>;
    stixBundle: { type: 'bundle'; id: string; objects: Record<string, unknown>[] };
    stixObjectId: string;
    contentSha256: string;
    createdAt: string;
    changeReason: string | null;
  };
  publications: {
    id: string;
    publicationStatus: string;
    stixObjectId: string;
    tarId: string | null;
    tarVersion: number | null;
    receiptId: string | null;
    registeredAt: string | null;
    createdAt: string;
  }[];
}

export interface Notification {
  id: string;
  organizationId: string;
  kind: string;
  title: string;
  body: string | null;
  resourceType: string | null;
  resourceId: string | null;
  createdAt: string;
}

export type DashboardSummary = Record<string, unknown>;

/** Sharing groups, shares, the recipient feed, notifications and the dashboard, as one caller. */
export interface SharingRepository {
  listGroups(orgId: string): Promise<GroupSummary[]>;
  getGroup(orgId: string, groupId: string): Promise<GroupDetail | null>;
  createGroup(orgId: string, name: string, description: string | undefined, policy: SharingPolicy): Promise<{ id: string }>;
  inviteOrganization(actorOrgId: string, groupId: string, slug: string): Promise<{ status: GroupMemberStatus }>;
  respondToGroupInvitation(orgId: string, groupId: string, accept: boolean): Promise<{ status: GroupMemberStatus }>;
  removeMember(actorOrgId: string, groupId: string, memberOrgId: string): Promise<{ status: GroupMemberStatus }>;
  shareThreat(reportId: string, groupId: string): Promise<ReportShare>;
  revokeShare(shareId: string, reason: string): Promise<ReportShare>;
  sharesForReport(reportId: string): Promise<(ReportShare & { groupName: string | null })[]>;
  listShared(orgId: string, limit: number): Promise<SharedFeedItem[]>;
  getShared(orgId: string, shareId: string): Promise<SharedThreat | null>;
  listNotifications(orgId: string, limit: number): Promise<Notification[]>;
  dashboard(orgId: string): Promise<DashboardSummary>;
}

export type SharingRepoFactory = (user: AuthUser, requestId: string) => SharingRepository;

type Row = Record<string, unknown>;
const str = (v: unknown) => (v === undefined || v === null ? null : String(v));

function check<T>(res: { data: T; error: { code?: string; message?: string; hint?: string | null } | null }): T {
  if (res.error) throw fromDbError(res.error);
  return res.data;
}

export const toShare = (r: Row): ReportShare => ({
  id: r.id as string,
  threatReportId: r.threat_report_id as string,
  threatVersionId: r.threat_version_id as string,
  sharingGroupId: r.sharing_group_id as string,
  sharedBy: str(r.shared_by),
  sharedAt: r.shared_at as string,
  revokedAt: str(r.revoked_at),
  revokeReason: str(r.revoke_reason),
});

/** snake_case keys from SQL json → camelCase, recursively for plain objects (not STIX content). */
function camel(o: Row): Row {
  return Object.fromEntries(Object.entries(o).map(([k, v]) => [k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase()), v]));
}

export class SupabaseSharingRepository implements SharingRepository {
  private readonly db: SupabaseClient;

  constructor(url: string, publishableKey: string, user: AuthUser, requestId: string) {
    this.db = createClient(url, publishableKey, {
      accessToken: async () => user.token,
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
      global: { headers: { 'x-request-id': requestId } },
    });
  }

  async listGroups(orgId: string) {
    const rows = check(await this.db.rpc('list_org_groups', { p_org: orgId })) as Row[];
    return rows.map((r) => ({
      id: r.id as string,
      name: r.name as string,
      description: str(r.description),
      sharingPolicy: r.sharing_policy as SharingPolicy,
      ownerOrganizationId: r.owner_organization_id as string,
      ownerName: r.owner_name as string,
      myStatus: r.my_status as GroupMemberStatus,
      activeMembers: Number(r.active_members ?? 0),
      createdAt: r.created_at as string,
    }));
  }

  async getGroup(orgId: string, groupId: string) {
    const res = await this.db.rpc('get_sharing_group', { p_org: orgId, p_group: groupId });
    if (res.error?.code === 'P0002') return null;
    const j = check(res) as Row | null;
    if (!j) return null;
    return {
      group: camel(j.group as Row) as GroupDetail['group'],
      myStatus: j.my_status as GroupMemberStatus,
      members: ((j.members as Row[]) ?? []).map((m) => camel(m) as GroupDetail['members'][number]),
      shares: ((j.shares as Row[]) ?? []).map((m) => camel(m) as GroupDetail['shares'][number]),
    };
  }

  async createGroup(orgId: string, name: string, description: string | undefined, policy: SharingPolicy) {
    const row = check(
      await this.db
        .rpc('create_sharing_group', { p_org: orgId, p_name: name, p_description: description ?? null, p_policy: policy })
        .single(),
    ) as Row;
    return { id: row.id as string };
  }

  async inviteOrganization(actorOrgId: string, groupId: string, slug: string) {
    const row = check(
      await this.db.rpc('invite_org_to_group', { p_actor_org: actorOrgId, p_group: groupId, p_org_slug: slug }).single(),
    ) as Row;
    return { status: row.status as GroupMemberStatus };
  }

  async respondToGroupInvitation(orgId: string, groupId: string, accept: boolean) {
    const row = check(
      await this.db.rpc('respond_group_invitation', { p_org: orgId, p_group: groupId, p_accept: accept }).single(),
    ) as Row;
    return { status: row.status as GroupMemberStatus };
  }

  async removeMember(actorOrgId: string, groupId: string, memberOrgId: string) {
    const row = check(
      await this.db.rpc('remove_group_member', { p_actor_org: actorOrgId, p_group: groupId, p_member_org: memberOrgId }).single(),
    ) as Row;
    return { status: row.status as GroupMemberStatus };
  }

  async shareThreat(reportId: string, groupId: string) {
    return toShare(check(await this.db.rpc('share_threat', { p_report: reportId, p_group: groupId }).single()) as Row);
  }

  async revokeShare(shareId: string, reason: string) {
    return toShare(check(await this.db.rpc('revoke_share', { p_share: shareId, p_reason: reason }).single()) as Row);
  }

  async sharesForReport(reportId: string) {
    const rows = check(
      await this.db
        .from('report_shares')
        .select('*, group:sharing_groups(name)')
        .eq('threat_report_id', reportId)
        .order('shared_at', { ascending: false }),
    ) as Row[];
    return rows.map((r) => ({ ...toShare(r), groupName: str((r.group as Row | null)?.name) }));
  }

  async listShared(orgId: string, limit: number) {
    const rows = check(await this.db.rpc('list_shared_threats', { p_org: orgId, p_limit: limit })) as Row[];
    return rows.map((r) => ({
      shareId: r.share_id as string,
      threatReportId: r.threat_report_id as string,
      versionNumber: r.version_number as number,
      title: r.title as string,
      indicatorType: r.indicator_type as string,
      severity: r.severity as string,
      confidence: Number(r.confidence),
      tlp: r.tlp as string,
      reportStatus: r.report_status as string,
      publisherOrganizationId: r.publisher_organization_id as string,
      publisherName: r.publisher_name as string,
      sharingGroupId: r.sharing_group_id as string,
      groupName: r.group_name as string,
      sharedAt: r.shared_at as string,
      publicationId: str(r.publication_id),
      publicationStatus: str(r.publication_status),
      lastVerificationStatus: str(r.last_verification_status),
    }));
  }

  async getShared(orgId: string, shareId: string) {
    const res = await this.db.rpc('get_shared_threat', { p_org: orgId, p_share: shareId });
    if (res.error?.code === 'P0002') return null;
    const j = check(res) as Row | null;
    if (!j) return null;
    const v = j.version as Row;
    return {
      share: camel(j.share as Row) as SharedThreat['share'],
      report: camel(j.report as Row) as SharedThreat['report'],
      version: {
        id: v.id as string,
        versionNumber: v.version_number as number,
        content: v.content as Record<string, unknown>,
        stixBundle: v.stix_bundle as SharedThreat['version']['stixBundle'],
        stixObjectId: v.stix_object_id as string,
        contentSha256: v.content_sha256 as string,
        createdAt: v.created_at as string,
        changeReason: str(v.change_reason),
      },
      publications: ((j.publications as Row[]) ?? []).map((p) => camel(p) as SharedThreat['publications'][number]),
    };
  }

  async listNotifications(orgId: string, limit: number) {
    const rows = check(
      await this.db
        .from('notifications')
        .select('*')
        .eq('organization_id', orgId)
        .order('created_at', { ascending: false })
        .limit(limit),
    ) as Row[];
    return rows.map((r) => ({
      id: r.id as string,
      organizationId: r.organization_id as string,
      kind: r.kind as string,
      title: r.title as string,
      body: str(r.body),
      resourceType: str(r.resource_type),
      resourceId: str(r.resource_id),
      createdAt: r.created_at as string,
    }));
  }

  async dashboard(orgId: string) {
    const j = check(await this.db.rpc('dashboard_summary', { p_org: orgId })) as Row;
    return {
      ...camel(j),
      recentSharing: ((j.recent_sharing as Row[]) ?? []).map(camel),
    };
  }
}

export function supabaseSharingRepoFactory(url: string, publishableKey: string): SharingRepoFactory {
  return (user, requestId) => new SupabaseSharingRepository(url, publishableKey, user, requestId);
}
