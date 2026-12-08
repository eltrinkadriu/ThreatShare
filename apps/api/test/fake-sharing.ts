import { randomUUID } from 'node:crypto';
import type { VerificationResult } from '@threatshare/verifier';
import type {
  Publication,
  PublicationListItem,
  PublicationRepoFactory,
  VerificationRecord,
  VerificationSource,
} from '../src/publication-repo.js';
import type { GroupMemberStatus, ReportShare, SharingPolicy, SharingRepoFactory } from '../src/sharing-repo.js';
import type { FakeStore } from './fake-repo.js';
import type { FakeThreatStore } from './fake-threat-repo.js';

interface Group {
  id: string;
  name: string;
  description: string | null;
  ownerOrganizationId: string;
  sharingPolicy: SharingPolicy;
  createdAt: string;
}
interface GroupMember {
  groupId: string;
  organizationId: string;
  status: GroupMemberStatus;
  joinedAt: string | null;
}

/**
 * In-memory publications, verifications, sharing groups and shares.
 * Reads of shared content mimic the SQL functions (get_shared_threat, org_version_access):
 * the caller must be an active member of the organization context, the organization an active
 * group member, and the share live. Writes are permissive so API-layer denials are what is tested.
 */
export class FakeSharingStore {
  publications: Publication[] = [];
  verifications: VerificationRecord[] = [];
  groups: Group[] = [];
  members: GroupMember[] = [];
  shares: ReportShare[] = [];
  notifications: { id: string; organizationId: string; kind: string; title: string; createdAt: string }[] = [];

  constructor(
    private orgs: FakeStore,
    private threats: FakeThreatStore,
  ) {}

  private activeMember(uid: string, orgId: string) {
    return this.orgs.memberships.find((m) => m.userId === uid && m.organizationId === orgId && m.status === 'active');
  }

  private versionById(versionId: string) {
    for (const [reportId, list] of this.threats.versions) {
      const v = list.find((x) => x.id === versionId);
      if (v) return { reportId, version: v, report: this.threats.reports.get(reportId)! };
    }
    return undefined;
  }

  /** Mirrors private.org_version_access. */
  access(uid: string, orgId: string, versionId: string): 'own' | 'shared' | null {
    const found = this.versionById(versionId);
    if (!found) return null;
    const m = this.activeMember(uid, orgId);
    if (!m) return null;
    const r = found.report;
    if (r.publisherOrganizationId === orgId && (r.tlp !== 'red' || r.createdBy === uid || m.role !== 'viewer')) return 'own';
    const shared = this.shares.some(
      (s) =>
        s.threatVersionId === versionId &&
        !s.revokedAt &&
        this.members.some((gm) => gm.groupId === s.sharingGroupId && gm.organizationId === orgId && gm.status === 'active'),
    );
    return shared ? 'shared' : null;
  }

  /** Set a publication's registration outcome directly (what the worker would do). */
  register(publicationId: string, tarId: string, tarVersion = 1) {
    const p = this.publications.find((x) => x.id === publicationId)!;
    Object.assign(p, { publicationStatus: 'registered', tarId, tarVersion, registeredAt: new Date().toISOString() });
    const report = this.threats.reports.get(p.threatReportId)!;
    if (report.status === 'approved' && report.currentVersion === p.versionNumber) {
      this.threats.reports.set(report.id, { ...report, status: 'published' });
    }
  }

  stixObjectFor(p: Publication) {
    const v = this.versionById(p.threatVersionId)?.version;
    return v?.stixBundleJson.objects.find((o) => o.id === p.stixObjectId) ?? null;
  }

  publicationFactory(): PublicationRepoFactory {
    return (user) => {
      const uid = user.id;
      const s = this;
      return {
        async request(reportId, version, collectionId) {
          const report = s.threats.reports.get(reportId)!;
          const v = s.threats.versions.get(reportId)!.find((x) => x.versionNumber === version)!;
          const obj = v.stixBundleJson.objects.find((o) => o.id === v.stixObjectId)!;
          const now = new Date().toISOString();
          const p: Publication = {
            id: randomUUID(),
            threatReportId: report.id,
            threatVersionId: v.id,
            versionNumber: version,
            provider: 'bcbcti',
            collectionId,
            stixObjectId: v.stixObjectId,
            stixObjectVersion: obj.modified as string,
            publicationStatus: 'queued',
            taxiiStatusId: null,
            tarId: null,
            tarVersion: null,
            receiptId: null,
            submitAttempts: 0,
            pollCount: 0,
            submittedAt: null,
            registeredAt: null,
            lastPolledAt: null,
            errorCode: null,
            errorMessage: null,
            createdAt: now,
            updatedAt: now,
          };
          s.publications.push(p);
          return p;
        },
        async listForReport(reportId) {
          const r = s.threats.reports.get(reportId);
          if (!r || !s.activeMember(uid, r.publisherOrganizationId)) return [];
          return s.publications.filter((p) => p.threatReportId === reportId);
        },
        async listForOrg(orgId) {
          return s.publications
            .map((p) => ({ p, origin: s.access(uid, orgId, p.threatVersionId) }))
            .filter((x) => x.origin)
            .map(({ p, origin }): PublicationListItem => {
              const r = s.threats.reports.get(p.threatReportId)!;
              return {
                publicationId: p.id,
                origin: origin!,
                threatReportId: r.id,
                title: r.title,
                reportStatus: r.status,
                tlp: r.tlp,
                publisherOrganizationId: r.publisherOrganizationId,
                publisherName: s.orgs.orgs.get(r.publisherOrganizationId)!.name,
                versionNumber: p.versionNumber,
                publicationStatus: p.publicationStatus,
                stixObjectId: p.stixObjectId,
                stixObjectVersion: p.stixObjectVersion,
                taxiiStatusId: p.taxiiStatusId,
                tarId: p.tarId,
                tarVersion: p.tarVersion,
                receiptId: p.receiptId,
                submittedAt: p.submittedAt,
                registeredAt: p.registeredAt,
                errorCode: p.errorCode,
                errorMessage: p.errorMessage,
                createdAt: p.createdAt,
                lastVerificationStatus: null,
                lastVerifiedAt: null,
              };
            });
        },
        async getForOrg(orgId, publicationId) {
          const p = s.publications.find((x) => x.id === publicationId);
          const origin = p && s.access(uid, orgId, p.threatVersionId);
          if (!p || !origin) return null;
          const r = s.threats.reports.get(p.threatReportId)!;
          return {
            publication: p,
            origin,
            title: r.title,
            tlp: r.tlp,
            reportStatus: r.status,
            publisherOrganizationId: r.publisherOrganizationId,
            publisherName: s.orgs.orgs.get(r.publisherOrganizationId)!.name,
            stixObject: s.stixObjectFor(p),
            events: [],
            verifications: s.verifications.filter((v) => v.publicationId === p.id && v.organizationId === orgId),
          };
        },
        async recordVerification(orgId: string, publicationId: string, source: VerificationSource, result: VerificationResult) {
          const rec: VerificationRecord = {
            id: randomUUID(),
            publicationId,
            organizationId: orgId,
            requestedBy: uid,
            source,
            status: result.status,
            message: result.message,
            stixObjectId: result.stixObjectId ?? null,
            tarId: result.tarId || null,
            tarVersion: result.tarVersion || null,
            checks: result.checks,
            verifiedAt: result.verifiedAt,
            createdAt: new Date().toISOString(),
          };
          s.verifications.push(rec);
          return rec;
        },
      };
    };
  }

  sharingFactory(): SharingRepoFactory {
    return (user) => {
      const uid = user.id;
      const s = this;
      const orgName = (id: string) => s.orgs.orgs.get(id)!.name;
      const sharedView = (orgId: string, shareId: string) => {
        if (!s.activeMember(uid, orgId)) return undefined;
        const share = s.shares.find((x) => x.id === shareId && !x.revokedAt);
        if (!share) return undefined;
        const ok = s.members.some((gm) => gm.groupId === share.sharingGroupId && gm.organizationId === orgId && gm.status === 'active');
        return ok ? share : undefined;
      };
      return {
        async listGroups(orgId) {
          return s.members
            .filter((m) => m.organizationId === orgId && m.status !== 'removed')
            .map((m) => {
              const g = s.groups.find((x) => x.id === m.groupId)!;
              return {
                ...g,
                ownerName: orgName(g.ownerOrganizationId),
                myStatus: m.status,
                activeMembers: s.members.filter((x) => x.groupId === g.id && x.status === 'active').length,
              };
            });
        },
        async getGroup(orgId, groupId) {
          const mine = s.members.find((m) => m.groupId === groupId && m.organizationId === orgId && m.status !== 'removed');
          const g = s.groups.find((x) => x.id === groupId);
          if (!mine || !g || !s.activeMember(uid, orgId)) return null;
          return {
            group: { ...g, ownerName: orgName(g.ownerOrganizationId) },
            myStatus: mine.status,
            members: s.members
              .filter((m) => m.groupId === groupId && m.status !== 'removed')
              .map((m) => ({ organizationId: m.organizationId, name: orgName(m.organizationId), slug: s.orgs.orgs.get(m.organizationId)!.slug, status: m.status, joinedAt: m.joinedAt })),
            shares: [],
          };
        },
        async createGroup(orgId, name, description, policy) {
          const g: Group = { id: randomUUID(), name, description: description ?? null, ownerOrganizationId: orgId, sharingPolicy: policy, createdAt: new Date().toISOString() };
          s.groups.push(g);
          s.members.push({ groupId: g.id, organizationId: orgId, status: 'active', joinedAt: g.createdAt });
          return { id: g.id };
        },
        async inviteOrganization(_actor, groupId, slug) {
          const org = [...s.orgs.orgs.values()].find((o) => o.slug === slug)!;
          s.members.push({ groupId, organizationId: org.id, status: 'pending', joinedAt: null });
          s.notifications.push({ id: randomUUID(), organizationId: org.id, kind: 'group.invited', title: 'Invitation', createdAt: new Date().toISOString() });
          return { status: 'pending' as const };
        },
        async respondToGroupInvitation(orgId, groupId, accept) {
          const m = s.members.find((x) => x.groupId === groupId && x.organizationId === orgId)!;
          m.status = accept ? 'active' : 'removed';
          m.joinedAt = accept ? new Date().toISOString() : null;
          return { status: m.status };
        },
        async removeMember(_actor, groupId, memberOrgId) {
          const m = s.members.find((x) => x.groupId === groupId && x.organizationId === memberOrgId)!;
          m.status = 'removed';
          return { status: m.status };
        },
        async shareThreat(reportId, groupId) {
          const r = s.threats.reports.get(reportId)!;
          const v = s.threats.versions.get(reportId)!.find((x) => x.versionNumber === r.currentVersion)!;
          for (const old of s.shares.filter((x) => x.threatReportId === reportId && x.sharingGroupId === groupId && !x.revokedAt)) {
            old.revokedAt = new Date().toISOString();
            old.revokeReason = `superseded by version ${r.currentVersion}`;
          }
          const share: ReportShare = { id: randomUUID(), threatReportId: reportId, threatVersionId: v.id, sharingGroupId: groupId, sharedBy: uid, sharedAt: new Date().toISOString(), revokedAt: null, revokeReason: null };
          s.shares.push(share);
          return share;
        },
        async revokeShare(shareId, reason) {
          const sh = s.shares.find((x) => x.id === shareId)!;
          sh.revokedAt = new Date().toISOString();
          sh.revokeReason = reason;
          return sh;
        },
        async sharesForReport(reportId) {
          const r = s.threats.reports.get(reportId);
          if (!r || !s.activeMember(uid, r.publisherOrganizationId)) return [];
          return s.shares
            .filter((x) => x.threatReportId === reportId)
            .map((x) => ({ ...x, groupName: s.groups.find((g) => g.id === x.sharingGroupId)?.name ?? null }));
        },
        async listShared(orgId) {
          if (!s.activeMember(uid, orgId)) return [];
          return s.shares
            .filter((sh) => sharedView(orgId, sh.id))
            .filter((sh) => s.threats.reports.get(sh.threatReportId)!.publisherOrganizationId !== orgId)
            .map((sh) => {
              const r = s.threats.reports.get(sh.threatReportId)!;
              const v = s.versionById(sh.threatVersionId)!.version;
              const c = v.contentJson as Record<string, unknown>;
              const pub = s.publications.find((p) => p.threatVersionId === v.id);
              return {
                shareId: sh.id,
                threatReportId: r.id,
                versionNumber: v.versionNumber,
                title: c.title as string,
                indicatorType: c.indicatorType as string,
                severity: c.severity as string,
                confidence: c.confidence as number,
                tlp: c.tlp as string,
                reportStatus: r.status,
                publisherOrganizationId: r.publisherOrganizationId,
                publisherName: orgName(r.publisherOrganizationId),
                sharingGroupId: sh.sharingGroupId,
                groupName: s.groups.find((g) => g.id === sh.sharingGroupId)!.name,
                sharedAt: sh.sharedAt,
                publicationId: pub?.id ?? null,
                publicationStatus: pub?.publicationStatus ?? null,
                lastVerificationStatus: null,
              };
            });
        },
        async getShared(orgId, shareId) {
          const sh = sharedView(orgId, shareId);
          if (!sh) return null;
          const r = s.threats.reports.get(sh.threatReportId)!;
          const v = s.versionById(sh.threatVersionId)!.version;
          const { sourceNote: _n, ...content } = v.contentJson as Record<string, unknown>;
          return {
            share: { id: sh.id, sharedAt: sh.sharedAt, sharingGroupId: sh.sharingGroupId, groupName: s.groups.find((g) => g.id === sh.sharingGroupId)!.name },
            report: {
              id: r.id,
              status: r.status,
              revokedAt: r.revokedAt,
              revokedReason: r.revokedReason,
              publisherOrganizationId: r.publisherOrganizationId,
              publisherName: orgName(r.publisherOrganizationId),
              stixIndicatorId: r.stixIndicatorId,
              stixReportId: r.stixReportId,
            },
            version: {
              id: v.id,
              versionNumber: v.versionNumber,
              content,
              stixBundle: v.stixBundleJson,
              stixObjectId: v.stixObjectId,
              contentSha256: v.contentSha256,
              createdAt: v.createdAt,
              changeReason: v.changeReason,
            },
            publications: s.publications
              .filter((p) => p.threatVersionId === v.id)
              .map((p) => ({ id: p.id, publicationStatus: p.publicationStatus, stixObjectId: p.stixObjectId, tarId: p.tarId, tarVersion: p.tarVersion, receiptId: p.receiptId, registeredAt: p.registeredAt, createdAt: p.createdAt })),
          };
        },
        async listNotifications(orgId) {
          return s.notifications
            .filter((n) => n.organizationId === orgId && s.activeMember(uid, orgId))
            .map((n) => ({ ...n, body: null, resourceType: null, resourceId: null }));
        },
        async dashboard(orgId) {
          return {
            ownReports: [...s.threats.reports.values()].filter((r) => r.publisherOrganizationId === orgId).length,
            verificationsPassed: s.verifications.filter((v) => v.organizationId === orgId && v.status === 'verified').length,
            recentSharing: [],
          };
        },
      };
    };
  }
}
