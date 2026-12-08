import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type { OrgRole } from '@threatshare/shared';
import type { AuthUser } from './auth.js';
import type { MembershipRef, MembershipStatus } from './authz.js';
import { fromDbError } from './errors.js';

export const ORGANIZATION_TYPES = ['mssp', 'software_company', 'cert', 'university', 'other'] as const;
export type OrganizationType = (typeof ORGANIZATION_TYPES)[number];

export interface Organization {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  organizationType: OrganizationType;
  verificationStatus: 'unverified' | 'pending' | 'verified';
  createdAt: string;
}

export interface MyMembership extends MembershipRef {
  organization: Organization;
}

export interface Member {
  membershipId: string;
  userId: string;
  displayName: string | null;
  /** Only returned to owners/admins. */
  email: string | null;
  role: OrgRole;
  status: MembershipStatus;
  invitedBy: string | null;
  createdAt: string;
}

export interface Profile {
  id: string;
  displayName: string | null;
}

export interface CreateOrganizationInput {
  name: string;
  slug: string;
  description?: string;
  organizationType: OrganizationType;
}

/** Data access for one authenticated caller. Every query runs as that user (RLS applies). */
export interface OrgRepository {
  getProfile(): Promise<Profile | null>;
  listMyMemberships(): Promise<MyMembership[]>;
  getMyMembership(orgId: string): Promise<MembershipRef | null>;
  getOrganization(orgId: string): Promise<Organization | null>;
  getMembership(membershipId: string): Promise<MembershipRef | null>;
  createOrganization(input: CreateOrganizationInput): Promise<Organization>;
  listMembers(orgId: string): Promise<Member[]>;
  inviteMember(orgId: string, email: string, role: OrgRole): Promise<MembershipRef>;
  respondToInvitation(orgId: string, accept: boolean): Promise<{ status: string }>;
  updateMembership(
    membershipId: string,
    patch: { role?: OrgRole; status?: 'active' | 'suspended' },
  ): Promise<MembershipRef>;
}

export type RepoFactory = (user: AuthUser, requestId: string) => OrgRepository;

type Row = Record<string, unknown>;

const toOrg = (r: Row): Organization => ({
  id: r.id as string,
  name: r.name as string,
  slug: r.slug as string,
  description: (r.description as string | null) ?? null,
  organizationType: r.organization_type as OrganizationType,
  verificationStatus: r.verification_status as Organization['verificationStatus'],
  createdAt: r.created_at as string,
});

const toMembership = (r: Row): MembershipRef => ({
  id: r.id as string,
  organizationId: r.organization_id as string,
  userId: r.user_id as string,
  role: r.role as OrgRole,
  status: r.status as MembershipStatus,
});

const ORG_COLUMNS = 'id,name,slug,description,organization_type,verification_status,created_at';
const MEMBERSHIP_COLUMNS = 'id,organization_id,user_id,role,status';

function check<T>(res: { data: T; error: { code?: string; message?: string } | null }): T {
  if (res.error) throw fromDbError(res.error);
  return res.data;
}

export class SupabaseOrgRepository implements OrgRepository {
  private readonly db: SupabaseClient;

  constructor(
    url: string,
    publishableKey: string,
    private readonly user: AuthUser,
    requestId: string,
  ) {
    this.db = createClient(url, publishableKey, {
      accessToken: async () => user.token,
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
      global: { headers: { 'x-request-id': requestId } },
    });
  }

  async getProfile() {
    const row = check(await this.db.from('profiles').select('id,display_name').eq('id', this.user.id).maybeSingle());
    return row ? { id: row.id as string, displayName: (row.display_name as string | null) ?? null } : null;
  }

  async listMyMemberships() {
    const rows = check(
      await this.db
        .from('memberships')
        .select(`${MEMBERSHIP_COLUMNS},organization:organizations(${ORG_COLUMNS})`)
        .eq('user_id', this.user.id)
        .order('created_at'),
    ) as Row[];
    return rows
      .filter((r) => r.organization)
      .map((r) => ({ ...toMembership(r), organization: toOrg(r.organization as Row) }));
  }

  async getMyMembership(orgId: string) {
    const row = check(
      await this.db
        .from('memberships')
        .select(MEMBERSHIP_COLUMNS)
        .eq('organization_id', orgId)
        .eq('user_id', this.user.id)
        .maybeSingle(),
    );
    return row ? toMembership(row as Row) : null;
  }

  async getOrganization(orgId: string) {
    const row = check(await this.db.from('organizations').select(ORG_COLUMNS).eq('id', orgId).maybeSingle());
    return row ? toOrg(row as Row) : null;
  }

  async getMembership(membershipId: string) {
    const row = check(await this.db.from('memberships').select(MEMBERSHIP_COLUMNS).eq('id', membershipId).maybeSingle());
    return row ? toMembership(row as Row) : null;
  }

  async createOrganization(input: CreateOrganizationInput) {
    const row = check(
      await this.db
        .rpc('create_organization', {
          p_name: input.name,
          p_slug: input.slug,
          p_description: input.description ?? null,
          p_organization_type: input.organizationType,
        })
        .single(),
    );
    return toOrg(row as Row);
  }

  async listMembers(orgId: string) {
    const rows = check(await this.db.rpc('list_org_members', { p_org: orgId })) as Row[];
    return rows.map((r) => ({
      membershipId: r.membership_id as string,
      userId: r.user_id as string,
      displayName: (r.display_name as string | null) ?? null,
      email: (r.email as string | null) ?? null,
      role: r.role as OrgRole,
      status: r.status as MembershipStatus,
      invitedBy: (r.invited_by as string | null) ?? null,
      createdAt: r.created_at as string,
    }));
  }

  async inviteMember(orgId: string, email: string, role: OrgRole) {
    const row = check(await this.db.rpc('invite_member', { p_org: orgId, p_email: email, p_role: role }).single());
    return toMembership(row as Row);
  }

  async respondToInvitation(orgId: string, accept: boolean) {
    const row = check(await this.db.rpc('respond_to_invitation', { p_org: orgId, p_accept: accept }).single());
    return { status: (row as Row).status as string };
  }

  async updateMembership(membershipId: string, patch: { role?: OrgRole; status?: 'active' | 'suspended' }) {
    const row = check(
      await this.db
        .rpc('update_membership', {
          p_membership: membershipId,
          p_role: patch.role ?? null,
          p_status: patch.status ?? null,
        })
        .single(),
    );
    return toMembership(row as Row);
  }
}

export function supabaseRepoFactory(url: string, publishableKey: string): RepoFactory {
  return (user, requestId) => new SupabaseOrgRepository(url, publishableKey, user, requestId);
}
