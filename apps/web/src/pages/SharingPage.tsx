import { useCallback, useEffect, useState } from 'react';
import { Link, Navigate } from 'react-router';
import { useAuth } from '../auth/AuthProvider';
import { api, type GroupDetail, type GroupSummary } from '../lib/api';
import { Alert, Button, Card, Field, Input, Select, StatusBadge } from '../components/ui';

export function SharingPage() {
  const { activeOrgId, me } = useAuth();
  const [groups, setGroups] = useState<GroupSummary[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const role = me?.memberships.find((m) => m.organization.id === activeOrgId)?.role;
  const manager = role === 'owner' || role === 'admin';

  const load = useCallback(async () => {
    if (!activeOrgId) return;
    try {
      const g = (await api<{ groups: GroupSummary[] }>('GET', `/api/v1/sharing-groups?orgId=${activeOrgId}`)).groups;
      setGroups(g);
      setError(null);
      setSelected((cur) => (cur && g.some((x) => x.id === cur) ? cur : (g.find((x) => x.myStatus === 'active')?.id ?? null)));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [activeOrgId]);

  useEffect(() => {
    setSelected(null);
    void load();
  }, [load]);

  if (!activeOrgId) return <Navigate to="/onboarding" replace />;
  const pending = groups.filter((g) => g.myStatus === 'pending');
  const active = groups.filter((g) => g.myStatus === 'active');

  async function respond(groupId: string, accept: boolean) {
    try {
      await api('POST', `/api/v1/sharing-groups/${groupId}/invitation/${accept ? 'accept' : 'decline'}`, { orgId: activeOrgId });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Sharing groups</h1>
        <p className="mt-1 text-sm text-muted">
          Organizations in a group receive the exact report versions shared with it. TLP:RED is never shared. Access is
          enforced by ThreatShare; TLP is a handling marking, not access control.
        </p>
      </div>
      {error && <Alert>{error}</Alert>}

      {pending.length > 0 && (
        <Card title="Invitations for your organization">
          <ul className="space-y-3">
            {pending.map((g) => (
              <li key={g.id} className="flex flex-wrap items-center justify-between gap-3 text-sm">
                <span>
                  <strong>{g.name}</strong> <span className="text-subtle">owned by {g.ownerName}</span>
                </span>
                {manager ? (
                  <span className="flex gap-2">
                    <Button onClick={() => void respond(g.id, true)}>Accept</Button>
                    <Button variant="secondary" onClick={() => void respond(g.id, false)}>
                      Decline
                    </Button>
                  </span>
                ) : (
                  <span className="text-xs text-subtle">An owner or admin must accept.</span>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-[20rem_1fr]">
        <div className="space-y-6">
          <Card title="Your groups">
            {active.length === 0 ? (
              <p className="text-sm text-subtle">Not in any group yet.</p>
            ) : (
              <ul className="space-y-1">
                {active.map((g) => (
                  <li key={g.id}>
                    <button
                      onClick={() => setSelected(g.id)}
                      className={`w-full rounded-md px-2 py-1.5 text-left text-sm ${selected === g.id ? 'bg-active text-fg' : 'text-fg-2 hover:bg-surface-2'}`}
                    >
                      {g.name}
                      <span className="block text-xs text-subtle">
                        {g.activeMembers} organization{g.activeMembers === 1 ? '' : 's'} · owner {g.ownerName}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          {manager && <CreateGroup orgId={activeOrgId} onCreated={(id) => void load().then(() => setSelected(id))} />}
        </div>
        {selected && <GroupView key={selected} orgId={activeOrgId} groupId={selected} manager={manager} onChanged={load} />}
      </div>
    </div>
  );
}

function CreateGroup({ orgId, onCreated }: { orgId: string; onCreated: (id: string) => void }) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [policy, setPolicy] = useState<'invite_only' | 'approved_members'>('invite_only');
  const [error, setError] = useState<string | null>(null);
  return (
    <Card title="Create a group">
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          try {
            const r = await api<{ group: { id: string } }>('POST', '/api/v1/sharing-groups', {
              orgId,
              name: name.trim(),
              ...(description.trim() ? { description: description.trim() } : {}),
              sharingPolicy: policy,
            });
            setName('');
            setDescription('');
            setError(null);
            onCreated(r.group.id);
          } catch (err) {
            setError((err as Error).message);
          }
        }}
      >
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} minLength={2} maxLength={120} required />
        </Field>
        <Field label="Description">
          <Input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
        </Field>
        <Field label="Who may invite" hint="Invited organizations must always accept.">
          <Select value={policy} onChange={(e) => setPolicy(e.target.value as typeof policy)}>
            <option value="invite_only">Only my organization</option>
            <option value="approved_members">Admins of any member organization</option>
          </Select>
        </Field>
        {error && <Alert>{error}</Alert>}
        <Button type="submit" disabled={name.trim().length < 2}>
          Create group
        </Button>
      </form>
    </Card>
  );
}

function GroupView({ orgId, groupId, manager, onChanged }: { orgId: string; groupId: string; manager: boolean; onChanged: () => Promise<void> }) {
  const [g, setG] = useState<GroupDetail | null>(null);
  const [slug, setSlug] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setG(await api<GroupDetail>('GET', `/api/v1/sharing-groups/${groupId}?orgId=${orgId}`));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [groupId, orgId]);
  useEffect(() => {
    void load();
  }, [load]);

  async function run(fn: () => Promise<unknown>, done?: string) {
    setError(null);
    setInfo(null);
    try {
      await fn();
      if (done) setInfo(done);
      await load();
      await onChanged();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (!g) return error ? <Alert>{error}</Alert> : <p className="text-sm text-muted">Loading…</p>;
  const isOwnerOrg = g.group.ownerOrganizationId === orgId;
  const canInvite = manager && (isOwnerOrg || g.group.sharingPolicy === 'approved_members');

  return (
    <div className="space-y-6">
      <Card title={g.group.name}>
        {g.group.description && <p className="mb-3 text-sm text-muted">{g.group.description}</p>}
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase tracking-wide text-subtle">
            <tr>
              <th className="py-2 font-medium">Organization</th>
              <th className="py-2 font-medium">Status</th>
              <th className="py-2" />
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {g.members.map((m) => (
              <tr key={m.organizationId}>
                <td className="py-2">
                  {m.name} <span className="font-mono text-xs text-subtle">{m.slug}</span>
                  {m.organizationId === g.group.ownerOrganizationId && <span className="ml-2 text-xs text-subtle">owner</span>}
                </td>
                <td className="py-2">
                  <StatusBadge status={m.status === 'active' ? 'approved' : 'pending'} label={m.status} />
                </td>
                <td className="py-2 text-right">
                  {manager && m.organizationId !== g.group.ownerOrganizationId && (isOwnerOrg || m.organizationId === orgId) && (
                    <Button
                      variant="danger"
                      onClick={() =>
                        void run(() => api('DELETE', `/api/v1/sharing-groups/${groupId}/members/${m.organizationId}?actingOrgId=${orgId}`),
                          m.organizationId === orgId ? 'Your organization left the group.' : `${m.name} removed; it can no longer open reports shared here.`)
                      }
                    >
                      {m.organizationId === orgId ? 'Leave' : 'Remove'}
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {canInvite && (
          <form
            className="mt-4 flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => api('POST', `/api/v1/sharing-groups/${groupId}/members`, { orgId, organizationSlug: slug.trim() }), 'Invitation sent.').then(() => setSlug(''));
            }}
          >
            <div className="w-64">
              <Field label="Invite organization by slug">
                <Input value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="org-slug" required />
              </Field>
            </div>
            <Button type="submit" disabled={slug.trim().length < 2}>
              Invite
            </Button>
          </form>
        )}
        {error && <div className="mt-3"><Alert>{error}</Alert></div>}
        {info && <div className="mt-3"><Alert tone="success">{info}</Alert></div>}
      </Card>

      <Card title="Reports shared in this group">
        {g.shares.length === 0 ? (
          <p className="text-sm text-subtle">Nothing shared yet. Share an approved report from its detail page.</p>
        ) : (
          <ul className="space-y-2 text-sm">
            {g.shares.map((s) => (
              <li key={s.shareId} className="flex justify-between gap-2">
                <span>
                  <Link to={`/shared/${s.shareId}`} className="text-link hover:underline">
                    {s.title}
                  </Link>{' '}
                  <span className="text-xs text-subtle">
                    v{s.version} · {s.publisherName}
                  </span>
                </span>
                <span className="text-xs text-subtle">{new Date(s.sharedAt).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
