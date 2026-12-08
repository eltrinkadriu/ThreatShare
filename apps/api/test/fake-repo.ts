import { randomUUID } from 'node:crypto';
import type { OrgRole } from '@threatshare/shared';
import type { MembershipRef } from '../src/authz.js';
import type { Member, OrgRepository, Organization, RepoFactory } from '../src/repo.js';

/**
 * In-memory stand-in for Supabase used to test the API's OWN authorization layer.
 * Writes are deliberately permissive (no role checks) so that every denial seen in the
 * route tests comes from the API, not from this fake. Database-side enforcement (RLS and
 * the SQL functions) is tested separately in supabase/tests.
 */
export class FakeStore {
  orgs = new Map<string, Organization>();
  memberships: MembershipRef[] = [];
  emails = new Map<string, string>(); // userId -> email
  calls: string[] = [];

  addUser(id: string, email: string) {
    this.emails.set(id, email);
  }

  addOrg(name: string, slug: string): Organization {
    const org: Organization = {
      id: randomUUID(),
      name,
      slug,
      description: null,
      organizationType: 'other',
      verificationStatus: 'unverified',
      createdAt: new Date().toISOString(),
    };
    this.orgs.set(org.id, org);
    return org;
  }

  addMember(organizationId: string, userId: string, role: OrgRole, status: MembershipRef['status'] = 'active') {
    const m: MembershipRef = { id: randomUUID(), organizationId, userId, role, status };
    this.memberships.push(m);
    return m;
  }

  factory(): RepoFactory {
    return (user) => new FakeRepo(this, user.id);
  }
}

class FakeRepo implements OrgRepository {
  constructor(
    private s: FakeStore,
    private uid: string,
  ) {}

  async getProfile() {
    return { id: this.uid, displayName: null };
  }
  async listMyMemberships() {
    return this.s.memberships
      .filter((m) => m.userId === this.uid)
      .map((m) => ({ ...m, organization: this.s.orgs.get(m.organizationId)! }));
  }
  async getMyMembership(orgId: string) {
    return this.s.memberships.find((m) => m.organizationId === orgId && m.userId === this.uid) ?? null;
  }
  async getOrganization(orgId: string) {
    return this.s.orgs.get(orgId) ?? null;
  }
  async getMembership(id: string) {
    return this.s.memberships.find((m) => m.id === id) ?? null;
  }
  async createOrganization(input: { name: string; slug: string }) {
    this.s.calls.push('createOrganization');
    const org = this.s.addOrg(input.name, input.slug);
    this.s.addMember(org.id, this.uid, 'owner');
    return org;
  }
  async listMembers(orgId: string): Promise<Member[]> {
    return this.s.memberships
      .filter((m) => m.organizationId === orgId)
      .map((m) => ({
        membershipId: m.id,
        userId: m.userId,
        displayName: null,
        email: this.s.emails.get(m.userId) ?? null,
        role: m.role,
        status: m.status,
        invitedBy: null,
        createdAt: new Date().toISOString(),
      }));
  }
  async inviteMember(orgId: string, email: string, role: OrgRole) {
    this.s.calls.push('inviteMember');
    const userId = [...this.s.emails].find(([, e]) => e === email)?.[0] ?? randomUUID();
    return this.s.addMember(orgId, userId, role, 'invited');
  }
  async respondToInvitation(orgId: string, accept: boolean) {
    this.s.calls.push('respondToInvitation');
    const m = await this.getMyMembership(orgId);
    if (m && accept) m.status = 'active';
    return { status: accept ? 'active' : 'declined' };
  }
  async updateMembership(id: string, patch: { role?: OrgRole; status?: 'active' | 'suspended' }) {
    this.s.calls.push('updateMembership');
    const m = this.s.memberships.find((x) => x.id === id)!;
    Object.assign(m, patch);
    return m;
  }
}
