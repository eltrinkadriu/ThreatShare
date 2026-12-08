import type { OrgRole } from '@threatshare/shared';
import { forbidden } from './errors.js';

/**
 * Role rules enforced by the API before it calls the database. The SQL functions in
 * supabase/migrations enforce the same rules again (plus "keep at least one owner").
 */

export type MembershipStatus = 'invited' | 'active' | 'suspended';

export interface MembershipRef {
  id: string;
  organizationId: string;
  userId: string;
  role: OrgRole;
  status: MembershipStatus;
}

export const isManager = (role: OrgRole) => role === 'owner' || role === 'admin';

/** Roles an actor may give in an invitation. Nobody is invited directly as owner. */
export function invitableRoles(actor: OrgRole): OrgRole[] {
  if (actor === 'owner') return ['admin', 'analyst', 'viewer'];
  if (actor === 'admin') return ['analyst', 'viewer'];
  return [];
}

/** Roles an actor may assign to an existing member. */
export function assignableRoles(actor: OrgRole): OrgRole[] {
  if (actor === 'owner') return ['owner', 'admin', 'analyst', 'viewer'];
  if (actor === 'admin') return ['analyst', 'viewer'];
  return [];
}

export function assertActive(m: MembershipRef | null): asserts m is MembershipRef {
  if (!m || m.status !== 'active') throw forbidden('An active membership in this organization is required');
}

export function assertCanInvite(actor: MembershipRef, role: OrgRole) {
  if (!isManager(actor.role)) throw forbidden('Only owners and admins can invite members');
  if (!invitableRoles(actor.role).includes(role)) throw forbidden(`A ${actor.role} cannot invite a ${role}`);
}

export function assertCanUpdateMember(
  actor: MembershipRef,
  target: MembershipRef,
  patch: { role?: OrgRole; status?: 'active' | 'suspended' },
) {
  if (!isManager(actor.role)) throw forbidden('Only owners and admins can manage members');
  if (actor.userId === target.userId) throw forbidden('You cannot change your own membership');
  if (actor.role === 'admin' && !assignableRoles('admin').includes(target.role)) {
    throw forbidden('Admins can only manage analysts and viewers');
  }
  if (patch.role && !assignableRoles(actor.role).includes(patch.role)) {
    throw forbidden(`A ${actor.role} cannot assign the ${patch.role} role`);
  }
}
