import { randomUUID } from 'node:crypto';
import type { Review, ThreatRepoFactory, ThreatReport, ThreatVersion, ThreatWrite } from '../src/threat-repo.js';
import { toThreat } from '../src/threat-repo.js';
import type { FakeStore } from './fake-repo.js';

/**
 * In-memory threat storage. Reads mimic the RLS policy (active member of the publisher;
 * TLP:RED hidden from viewers unless they wrote it). Writes do NOT check roles or the four-eyes
 * rule: those denials must come from the API layer under test. Status transitions mirror the
 * SQL functions so end-to-end flows can be exercised.
 */
export class FakeThreatStore {
  reports = new Map<string, ThreatReport>();
  versions = new Map<string, ThreatVersion[]>();
  reviews = new Map<string, Review[]>();
  writes: string[] = [];

  constructor(private orgs: FakeStore) {}

  private visible(r: ThreatReport, uid: string) {
    const m = this.orgs.memberships.find((x) => x.organizationId === r.publisherOrganizationId && x.userId === uid && x.status === 'active');
    if (!m) return false;
    return r.tlp !== 'red' || r.createdBy === uid || m.role !== 'viewer';
  }

  factory(): ThreatRepoFactory {
    return (user) => {
      const uid = user.id;
      const s = this;
      const addVersion = (id: string, n: number, w: ThreatWrite, reason: string | null) => {
        const list = s.versions.get(id) ?? [];
        list.unshift({
          id: randomUUID(),
          versionNumber: n,
          contentJson: w.version.content_json,
          stixBundleJson: w.version.stix_bundle_json as ThreatVersion['stixBundleJson'],
          stixObjectId: w.version.stix_object_id,
          contentSha256: w.version.content_sha256,
          createdBy: uid,
          createdAt: new Date().toISOString(),
          changeReason: reason,
        });
        s.versions.set(id, list);
      };
      return {
        async list(f) {
          return [...s.reports.values()].filter(
            (r) =>
              r.publisherOrganizationId === f.orgId &&
              s.visible(r, uid) &&
              (!f.statuses || f.statuses.includes(r.status)) &&
              (!f.severity || r.severity === f.severity) &&
              (!f.indicatorType || r.indicatorType === f.indicatorType),
          );
        },
        async get(id) {
          const r = s.reports.get(id);
          return r && s.visible(r, uid) ? r : null;
        },
        async versions(id) {
          const r = s.reports.get(id);
          return r && s.visible(r, uid) ? (s.versions.get(id) ?? []) : [];
        },
        async reviews(id) {
          return s.reviews.get(id) ?? [];
        },
        async findLiveDuplicate(orgId, type, value, excludeId) {
          const hit = [...s.reports.values()].find(
            (r) =>
              r.publisherOrganizationId === orgId &&
              r.indicatorType === type &&
              r.indicatorValue === value &&
              r.id !== excludeId &&
              !['rejected', 'revoked', 'expired'].includes(r.status),
          );
          return hit?.id ?? null;
        },
        async submit(w) {
          s.writes.push('submit');
          const now = new Date().toISOString();
          const report = toThreat({ ...w.report, id: randomUUID(), created_by: uid, status: 'submitted', current_version: 1, created_at: now, updated_at: now });
          s.reports.set(report.id, report);
          addVersion(report.id, 1, w, null);
          return report;
        },
        async createVersion(id, _expected, w, reason) {
          s.writes.push('createVersion');
          const old = s.reports.get(id)!;
          const next = toThreat({
            ...w.report,
            id,
            created_by: old.createdBy,
            status: 'submitted',
            current_version: old.currentVersion + 1,
            stix_created: old.stixCreated,
            created_at: old.createdAt,
            updated_at: new Date().toISOString(),
          });
          s.reports.set(id, next);
          addVersion(id, next.currentVersion, w, reason);
          return next;
        },
        async startReview(id) {
          s.writes.push('startReview');
          const r = { ...s.reports.get(id)!, status: 'under_review' };
          s.reports.set(id, r);
          return r;
        },
        async review(id, version, decision, reason, confidenceNote) {
          s.writes.push('review');
          const v = (s.versions.get(id) ?? []).find((x) => x.versionNumber === version)!;
          const list = s.reviews.get(id) ?? [];
          list.unshift({ id: randomUUID(), threatVersionId: v.id, reviewerUserId: uid, decision, reason: reason ?? null, confidenceNote: confidenceNote ?? null, createdAt: new Date().toISOString() });
          s.reviews.set(id, list);
          const status = decision === 'approved' ? 'approved' : decision === 'rejected' ? 'rejected' : 'changes_requested';
          const r = { ...s.reports.get(id)!, status };
          s.reports.set(id, r);
          return r;
        },
        async revoke(id, reason) {
          s.writes.push('revoke');
          const r = { ...s.reports.get(id)!, status: 'revoked', revokedAt: new Date().toISOString(), revokedReason: reason };
          s.reports.set(id, r);
          return r;
        },
      };
    };
  }
}
