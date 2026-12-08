import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Navigate } from 'react-router';
import type { OrgRole } from '@threatshare/shared';
import { useAuth } from '../auth/AuthProvider';
import { api, type Member, type Organization } from '../lib/api';
import { PendingInvitations } from '../components/PendingInvitations';
import { Alert, Button, Card, Field, Input, Select, StatusBadge } from '../components/ui';

// Mirrors the server rules (apps/api/src/authz.ts); the server is authoritative.
const assignable = (actor: OrgRole): OrgRole[] =>
  actor === 'owner' ? ['owner', 'admin', 'analyst', 'viewer'] : actor === 'admin' ? ['analyst', 'viewer'] : [];
const invitable = (actor: OrgRole): OrgRole[] =>
  actor === 'owner' ? ['admin', 'analyst', 'viewer'] : actor === 'admin' ? ['analyst', 'viewer'] : [];

const membershipTone = (s: Member['status']) => (s === 'active' ? 'approved' : s === 'invited' ? 'pending' : 'revoked');

export function OrganizationPage() {
  const { me, activeOrgId } = useAuth();
  const [org, setOrg] = useState<(Organization & { role: OrgRole }) | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [rowError, setRowError] = useState<string | null>(null);
  const [busyRow, setBusyRow] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!activeOrgId) return;
    setError(null);
    try {
      const [o, m] = await Promise.all([
        api<{ organization: Organization & { role: OrgRole } }>('GET', `/api/v1/organizations/${activeOrgId}`),
        api<{ members: Member[] }>('GET', `/api/v1/organizations/${activeOrgId}/members`),
      ]);
      setOrg(o.organization);
      setMembers(m.members);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [activeOrgId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeOrgId) return <Navigate to="/onboarding" replace />;

  const myRole = org?.role;
  const canManage = myRole === 'owner' || myRole === 'admin';

  async function update(m: Member, patch: { role?: OrgRole; status?: 'active' | 'suspended' }) {
    setBusyRow(m.membershipId);
    setRowError(null);
    try {
      await api('PATCH', `/api/v1/organizations/${activeOrgId}/members/${m.membershipId}`, patch);
      await load();
    } catch (e) {
      setRowError((e as Error).message);
    } finally {
      setBusyRow(null);
    }
  }

  const canEditRow = (m: Member) =>
    canManage &&
    m.userId !== me?.user.id &&
    (myRole === 'owner' || (m.role === 'analyst' || m.role === 'viewer'));

  return (
    <div className="space-y-6">
      {error && <Alert>{error}</Alert>}

      {org && (
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-semibold tracking-tight">{org.name}</h1>
            <StatusBadge status="none" label={org.verificationStatus === 'verified' ? 'platform-verified' : org.verificationStatus} />
          </div>
          <p className="mt-1 text-sm text-muted">
            {org.organizationType.replace('_', ' ')} · /{org.slug} · your role: <span className="text-fg">{org.role}</span>
          </p>
          {org.description && <p className="mt-2 max-w-2xl text-sm text-fg-2">{org.description}</p>}
          <p className="mt-2 text-xs text-subtle">
            Verification status is set by the platform operator and does not imply external accreditation.
          </p>
        </div>
      )}

      <PendingInvitations />

      <Card title={`Members (${members.length})`}>
        {rowError && (
          <div className="mb-3">
            <Alert>{rowError}</Alert>
          </div>
        )}
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wide text-subtle">
              <tr>
                <th className="py-2 pr-4 font-medium">Member</th>
                <th className="py-2 pr-4 font-medium">Role</th>
                <th className="py-2 pr-4 font-medium">Status</th>
                {canManage && <th className="py-2 font-medium text-right">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {members.map((m) => (
                <tr key={m.membershipId}>
                  <td className="py-2 pr-4">
                    <div className="text-fg">
                      {m.displayName ?? 'Unnamed user'}
                      {m.userId === me?.user.id && <span className="ml-2 text-xs text-subtle">(you)</span>}
                    </div>
                    {m.email && <div className="text-xs text-subtle">{m.email}</div>}
                  </td>
                  <td className="py-2 pr-4">
                    {canEditRow(m) && myRole ? (
                      <Select
                        value={m.role}
                        disabled={busyRow === m.membershipId}
                        onChange={(e) => void update(m, { role: e.target.value as OrgRole })}
                        aria-label={`Role for ${m.displayName ?? 'member'}`}
                      >
                        {assignable(myRole).map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </Select>
                    ) : (
                      <span className="text-fg-2">{m.role}</span>
                    )}
                  </td>
                  <td className="py-2 pr-4">
                    <StatusBadge status={membershipTone(m.status)} label={m.status} />
                  </td>
                  {canManage && (
                    <td className="py-2 text-right">
                      {canEditRow(m) && m.status !== 'invited' && (
                        <Button
                          variant={m.status === 'active' ? 'danger' : 'secondary'}
                          disabled={busyRow === m.membershipId}
                          onClick={() => void update(m, { status: m.status === 'active' ? 'suspended' : 'active' })}
                        >
                          {m.status === 'active' ? 'Suspend' : 'Reactivate'}
                        </Button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {canManage && myRole && <InviteForm orgId={activeOrgId} roles={invitable(myRole)} onInvited={load} />}
    </div>
  );
}

function InviteForm({ orgId, roles, onInvited }: { orgId: string; roles: OrgRole[]; onInvited: () => Promise<void> }) {
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<OrgRole>(roles.includes('analyst') ? 'analyst' : roles[0]!);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      await api('POST', `/api/v1/organizations/${orgId}/invitations`, { email: email.trim(), role });
      setDone(`Invitation created for ${email.trim()}. They will see it after signing in.`);
      setEmail('');
      await onInvited();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Invite a member">
      <form onSubmit={submit} className="grid gap-4 sm:grid-cols-[1fr_10rem_auto] sm:items-end" noValidate>
        <Field label="Email of a registered user">
          <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        </Field>
        <Field label="Role">
          <Select value={role} onChange={(e) => setRole(e.target.value as OrgRole)}>
            {roles.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </Select>
        </Field>
        <Button type="submit" disabled={busy || !email}>
          {busy ? 'Inviting…' : 'Invite'}
        </Button>
      </form>
      <div className="mt-3 space-y-2">
        {error && <Alert>{error}</Alert>}
        {done && <Alert tone="success">{done}</Alert>}
        <p className="text-xs text-subtle">
          The person must already have a ThreatShare account. They join only after accepting the invitation.
        </p>
      </div>
    </Card>
  );
}
