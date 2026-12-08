import { useState } from 'react';
import { useAuth } from '../auth/AuthProvider';
import { api } from '../lib/api';
import { Alert, Button, Card } from './ui';

export function PendingInvitations() {
  const { me, refreshMe, setActiveOrgId } = useAuth();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const invites = me?.memberships.filter((m) => m.status === 'invited') ?? [];
  if (invites.length === 0) return null;

  async function respond(orgId: string, accept: boolean) {
    setBusy(orgId);
    setError(null);
    try {
      await api('POST', `/api/v1/organizations/${orgId}/invitation/${accept ? 'accept' : 'decline'}`);
      await refreshMe();
      if (accept) setActiveOrgId(orgId);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card title="Pending invitations">
      <ul className="divide-y divide-line">
        {invites.map((m) => (
          <li key={m.membershipId} className="flex flex-wrap items-center justify-between gap-3 py-2">
            <div>
              <div className="text-sm text-fg">{m.organization.name}</div>
              <div className="text-xs text-subtle">Invited as {m.role}</div>
            </div>
            <div className="flex gap-2">
              <Button onClick={() => void respond(m.organization.id, true)} disabled={busy !== null}>
                Accept
              </Button>
              <Button variant="secondary" onClick={() => void respond(m.organization.id, false)} disabled={busy !== null}>
                Decline
              </Button>
            </div>
          </li>
        ))}
      </ul>
      {error && (
        <div className="mt-3">
          <Alert>{error}</Alert>
        </div>
      )}
    </Card>
  );
}
