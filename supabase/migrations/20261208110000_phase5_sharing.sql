-- ThreatShare Phase 5: sharing groups, exact-version report shares, the recipient feed,
-- in-app notifications and the dashboard summary.
--
-- Recipients never read threat_reports / threat_versions directly: those rows carry the
-- publisher's current (possibly unreviewed) content and the internal source note. Recipients
-- read the exact shared version through SECURITY DEFINER functions that strip internal fields
-- and check, on every call: caller is an active member of p_org, p_org is an active member of
-- the group, and the share is not revoked.
--
-- Group and share writes are callable by `authenticated` (they take no API-generated content);
-- each checks auth.uid()'s role and writes an audit event in the same transaction.

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------
create table public.sharing_groups (
  id                    uuid primary key default gen_random_uuid(),
  name                  text not null check (char_length(name) between 2 and 120),
  description           text check (description is null or char_length(description) <= 2000),
  owner_organization_id uuid not null references public.organizations (id) on delete restrict,
  -- invite_only: only the owner organization's owners/admins invite.
  -- approved_members: owners/admins of any active member organization may invite.
  -- Either way the invited organization's owner/admin must accept.
  sharing_policy        text not null default 'invite_only' check (sharing_policy in ('invite_only', 'approved_members')),
  created_by            uuid references public.profiles (id) on delete set null,
  created_at            timestamptz not null default now(),
  updated_at            timestamptz not null default now()
);

create table public.sharing_group_members (
  id               uuid primary key default gen_random_uuid(),
  sharing_group_id uuid not null references public.sharing_groups (id) on delete cascade,
  organization_id  uuid not null references public.organizations (id) on delete cascade,
  status           text not null default 'pending' check (status in ('pending', 'active', 'removed')),
  invited_by       uuid references public.profiles (id) on delete set null,
  joined_at        timestamptz,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  unique (sharing_group_id, organization_id)
);
create index sharing_group_members_org_idx on public.sharing_group_members (organization_id, status);

create table public.report_shares (
  id                uuid primary key default gen_random_uuid(),
  threat_report_id  uuid not null references public.threat_reports (id) on delete restrict,
  threat_version_id uuid not null references public.threat_versions (id) on delete restrict,
  sharing_group_id  uuid not null references public.sharing_groups (id) on delete restrict,
  shared_by         uuid references public.profiles (id) on delete set null,
  shared_at         timestamptz not null default now(),
  revoked_at        timestamptz,
  revoked_by        uuid references public.profiles (id) on delete set null,
  revoke_reason     text check (revoke_reason is null or char_length(revoke_reason) between 3 and 1000)
);
-- One live share per report and group; sharing a newer version supersedes the older share.
create unique index report_shares_live_uniq on public.report_shares (threat_report_id, sharing_group_id)
  where revoked_at is null;
create index report_shares_group_idx on public.report_shares (sharing_group_id, shared_at desc);
create index report_shares_version_idx on public.report_shares (threat_version_id);

create table public.notifications (
  id              uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations (id) on delete cascade,
  kind            text not null check (kind ~ '^[a-z][a-z0-9_.]{1,63}$'),
  title           text not null check (char_length(title) <= 300),
  body            text check (body is null or char_length(body) <= 1000),
  resource_type   text,
  resource_id     text,
  created_at      timestamptz not null default now()
);
create index notifications_org_idx on public.notifications (organization_id, created_at desc);

create trigger sharing_groups_set_updated_at before update on public.sharing_groups
  for each row execute function private.set_updated_at();
create trigger sharing_group_members_set_updated_at before update on public.sharing_group_members
  for each row execute function private.set_updated_at();
create trigger notifications_append_only before update on public.notifications
  for each row execute function private.prevent_mutation();

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

-- Caller is an active member of an organization that is pending/active in the group.
create or replace function private.can_see_group(p_group uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.sharing_group_members gm
      join public.memberships m on m.organization_id = gm.organization_id
     where gm.sharing_group_id = p_group and gm.status in ('pending', 'active')
       and m.user_id = (select auth.uid()) and m.status = 'active');
$$;

-- Organization `other` is in a (pending/active) group with one of the caller's active organizations.
create or replace function private.is_group_peer(other uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.sharing_group_members theirs
      join public.sharing_group_members mine on mine.sharing_group_id = theirs.sharing_group_id
      join public.memberships m on m.organization_id = mine.organization_id
     where theirs.organization_id = other and theirs.status in ('pending', 'active')
       and mine.status in ('pending', 'active')
       and m.user_id = (select auth.uid()) and m.status = 'active');
$$;

create or replace function private.notify(
  p_org uuid, p_kind text, p_title text, p_body text, p_resource_type text, p_resource_id text
)
returns void language sql security definer set search_path = '' as $$
  insert into public.notifications (organization_id, kind, title, body, resource_type, resource_id)
  values (p_org, p_kind, left(p_title, 300), left(p_body, 1000), p_resource_type, p_resource_id);
$$;

-- Replaces the Phase 4 helper: an organization also sees versions shared with it.
create or replace function private.org_version_access(p_user uuid, p_org uuid, p_version_id uuid)
returns text language sql stable security definer set search_path = '' as $$
  select case
    when exists (
      select 1 from public.threat_versions v
        join public.threat_reports r on r.id = v.threat_report_id
        join public.memberships m on m.organization_id = r.publisher_organization_id
       where v.id = p_version_id and r.publisher_organization_id = p_org
         and m.user_id = p_user and m.status = 'active'
         and (r.tlp_marking <> 'red' or r.created_by = p_user or m.role <> 'viewer'))
    then 'own'
    when exists (
      select 1 from public.report_shares s
        join public.sharing_group_members gm on gm.sharing_group_id = s.sharing_group_id
        join public.memberships m on m.organization_id = gm.organization_id
       where s.threat_version_id = p_version_id and s.revoked_at is null
         and gm.organization_id = p_org and gm.status = 'active'
         and m.user_id = p_user and m.status = 'active')
    then 'shared'
    else null
  end;
$$;

revoke all on function private.can_see_group(uuid) from public, anon;
revoke all on function private.is_group_peer(uuid) from public, anon;
revoke all on function private.notify(uuid, text, text, text, text, text) from public, anon, authenticated;
revoke all on function private.org_version_access(uuid, uuid, uuid) from public, anon, authenticated;
grant execute on function private.can_see_group(uuid) to authenticated;
grant execute on function private.is_group_peer(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Privileges and RLS (read-only for clients)
-- ---------------------------------------------------------------------------
revoke all on public.sharing_groups, public.sharing_group_members, public.report_shares, public.notifications
  from anon, authenticated;
grant select on public.sharing_groups, public.sharing_group_members, public.report_shares, public.notifications
  to authenticated;

alter table public.sharing_groups enable row level security;
alter table public.sharing_group_members enable row level security;
alter table public.report_shares enable row level security;
alter table public.notifications enable row level security;

create policy sharing_groups_select on public.sharing_groups
  for select to authenticated using (private.can_see_group(id));

create policy sharing_group_members_select on public.sharing_group_members
  for select to authenticated using (private.can_see_group(sharing_group_id));

-- Share rows directly: only the publisher's members (report RLS applies). Recipients use functions.
create policy report_shares_select_publisher on public.report_shares
  for select to authenticated
  using (exists (select 1 from public.threat_reports r where r.id = threat_report_id));

create policy notifications_select on public.notifications
  for select to authenticated using (private.is_active_member(organization_id));

-- Group peers can see each other's organization profile (name, slug, type).
create policy organizations_select_group_peer on public.organizations
  for select to authenticated using (private.is_group_peer(id));

-- Recipients can read publication rows/events of versions shared with one of their organizations.
create policy publications_select_recipient on public.publications
  for select to authenticated
  using (exists (
    select 1 from public.report_shares s
      join public.sharing_group_members gm on gm.sharing_group_id = s.sharing_group_id
     where s.threat_version_id = publications.threat_version_id and s.revoked_at is null
       and gm.status = 'active' and private.is_active_member(gm.organization_id)));

-- ---------------------------------------------------------------------------
-- Group management (authenticated)
-- ---------------------------------------------------------------------------
create or replace function private.require_manager(p_org uuid)
returns void language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if not private.has_role(p_org, array['owner', 'admin']) then
    raise exception 'only owners and admins can manage sharing groups' using errcode = '42501', hint = 'ts';
  end if;
end;
$$;
revoke all on function private.require_manager(uuid) from public, anon;
grant execute on function private.require_manager(uuid) to authenticated;

create or replace function public.create_sharing_group(
  p_org uuid, p_name text, p_description text default null, p_policy text default 'invite_only'
)
returns public.sharing_groups language plpgsql security definer set search_path = '' as $$
declare
  v_row public.sharing_groups;
begin
  perform private.require_manager(p_org);
  insert into public.sharing_groups (name, description, owner_organization_id, sharing_policy, created_by)
  values (btrim(p_name), nullif(btrim(coalesce(p_description, '')), ''), p_org, coalesce(p_policy, 'invite_only'),
          (select auth.uid()))
  returning * into v_row;
  insert into public.sharing_group_members (sharing_group_id, organization_id, status, invited_by, joined_at)
  values (v_row.id, p_org, 'active', (select auth.uid()), now());
  perform private.audit(p_org, 'sharing_group.created', 'sharing_group', v_row.id::text,
                        jsonb_build_object('name', v_row.name, 'policy', v_row.sharing_policy));
  return v_row;
end;
$$;

create or replace function public.invite_org_to_group(p_actor_org uuid, p_group uuid, p_org_slug text)
returns public.sharing_group_members language plpgsql security definer set search_path = '' as $$
declare
  v_group public.sharing_groups;
  v_target uuid;
  v_row public.sharing_group_members;
begin
  perform private.require_manager(p_actor_org);
  select * into v_group from public.sharing_groups where id = p_group;
  if v_group.id is null or not exists (
       select 1 from public.sharing_group_members
        where sharing_group_id = p_group and organization_id = p_actor_org and status = 'active') then
    raise exception 'sharing group not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if v_group.sharing_policy = 'invite_only' and v_group.owner_organization_id <> p_actor_org then
    raise exception 'only the owning organization can invite to this group' using errcode = '42501', hint = 'ts';
  end if;

  select id into v_target from public.organizations where slug = lower(btrim(p_org_slug));
  if v_target is null then
    raise exception 'no organization with that slug' using errcode = 'P0002', hint = 'ts';
  end if;

  select * into v_row from public.sharing_group_members
   where sharing_group_id = p_group and organization_id = v_target for update;
  if v_row.id is not null and v_row.status <> 'removed' then
    raise exception 'that organization is already in this group or invited' using errcode = '23505', hint = 'ts';
  elsif v_row.id is not null then
    update public.sharing_group_members set status = 'pending', joined_at = null, invited_by = (select auth.uid())
     where id = v_row.id returning * into v_row;
  else
    insert into public.sharing_group_members (sharing_group_id, organization_id, status, invited_by)
    values (p_group, v_target, 'pending', (select auth.uid()))
    returning * into v_row;
  end if;

  perform private.audit(p_actor_org, 'sharing_group.invited', 'sharing_group', p_group::text,
                        jsonb_build_object('organization_id', v_target));
  perform private.notify(v_target, 'group.invited', 'Invitation to sharing group "' || v_group.name || '"',
                         'An owner or admin can accept or decline it on the Sharing page.', 'sharing_group', p_group::text);
  return v_row;
end;
$$;

create or replace function public.respond_group_invitation(p_org uuid, p_group uuid, p_accept boolean)
returns public.sharing_group_members language plpgsql security definer set search_path = '' as $$
declare
  v_row public.sharing_group_members;
  v_group public.sharing_groups;
begin
  perform private.require_manager(p_org);
  select * into v_row from public.sharing_group_members
   where sharing_group_id = p_group and organization_id = p_org and status = 'pending' for update;
  if v_row.id is null then
    raise exception 'no pending group invitation' using errcode = 'P0002', hint = 'ts';
  end if;
  select * into v_group from public.sharing_groups where id = p_group;

  update public.sharing_group_members
     set status = case when p_accept then 'active' else 'removed' end,
         joined_at = case when p_accept then now() else null end
   where id = v_row.id returning * into v_row;

  perform private.audit(p_org, case when p_accept then 'sharing_group.joined' else 'sharing_group.declined' end,
                        'sharing_group', p_group::text, '{}'::jsonb);
  if p_accept then
    perform private.notify(v_group.owner_organization_id, 'group.joined',
                           (select name from public.organizations where id = p_org) || ' joined "' || v_group.name || '"',
                           null, 'sharing_group', p_group::text);
  end if;
  return v_row;
end;
$$;

-- The owner organization removes members; any member organization may leave. The owner
-- organization cannot be removed. Removal blocks future access to everything shared in the group.
create or replace function public.remove_group_member(p_actor_org uuid, p_group uuid, p_member_org uuid)
returns public.sharing_group_members language plpgsql security definer set search_path = '' as $$
declare
  v_group public.sharing_groups;
  v_row public.sharing_group_members;
begin
  perform private.require_manager(p_actor_org);
  select * into v_group from public.sharing_groups where id = p_group;
  if v_group.id is null or not exists (
       select 1 from public.sharing_group_members
        where sharing_group_id = p_group and organization_id = p_actor_org and status in ('pending', 'active')) then
    raise exception 'sharing group not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if p_member_org = v_group.owner_organization_id then
    raise exception 'the owning organization cannot be removed from its group' using errcode = '22023', hint = 'ts';
  end if;
  if p_actor_org <> p_member_org and p_actor_org <> v_group.owner_organization_id then
    raise exception 'only the owning organization can remove other members' using errcode = '42501', hint = 'ts';
  end if;

  update public.sharing_group_members set status = 'removed', joined_at = null
   where sharing_group_id = p_group and organization_id = p_member_org and status <> 'removed'
  returning * into v_row;
  if v_row.id is null then
    raise exception 'that organization is not in this group' using errcode = 'P0002', hint = 'ts';
  end if;
  perform private.audit(p_actor_org, 'sharing_group.member_removed', 'sharing_group', p_group::text,
                        jsonb_build_object('organization_id', p_member_org));
  return v_row;
end;
$$;

-- ---------------------------------------------------------------------------
-- Sharing (authenticated)
-- ---------------------------------------------------------------------------

-- Share the CURRENT approved/published version of a report with a group the publisher belongs to.
create or replace function public.share_threat(p_report uuid, p_group uuid)
returns public.report_shares language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := (select auth.uid());
  v_report public.threat_reports;
  v_group public.sharing_groups;
  v_version_id uuid;
  v_old public.report_shares;
  v_row public.report_shares;
  v_member record;
begin
  select * into v_report from public.threat_reports where id = p_report for update;
  if v_report.id is null or not private.can_read_threat(v_report.publisher_organization_id, v_report.tlp_marking, v_report.created_by) then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if not private.has_role(v_report.publisher_organization_id, array['owner', 'admin', 'analyst']) then
    raise exception 'only analysts, admins and owners can share reports' using errcode = '42501', hint = 'ts';
  end if;
  if v_report.status not in ('approved', 'published') then
    raise exception 'only approved or published reports can be shared' using errcode = '22023', hint = 'ts';
  end if;
  if v_report.tlp_marking = 'red' then
    raise exception 'TLP:RED reports are never shared with a group' using errcode = '22023', hint = 'ts';
  end if;

  select * into v_group from public.sharing_groups where id = p_group;
  if v_group.id is null or not exists (
       select 1 from public.sharing_group_members
        where sharing_group_id = p_group and organization_id = v_report.publisher_organization_id and status = 'active') then
    raise exception 'sharing group not found' using errcode = 'P0002', hint = 'ts';
  end if;

  select id into v_version_id from public.threat_versions
   where threat_report_id = v_report.id and version_number = v_report.current_version;

  select * into v_old from public.report_shares
   where threat_report_id = v_report.id and sharing_group_id = p_group and revoked_at is null for update;
  if v_old.id is not null and v_old.threat_version_id = v_version_id then
    raise exception 'this version is already shared with that group' using errcode = '23505', hint = 'ts';
  elsif v_old.id is not null then
    update public.report_shares
       set revoked_at = now(), revoked_by = v_uid, revoke_reason = 'superseded by version ' || v_report.current_version
     where id = v_old.id;
  end if;

  insert into public.report_shares (threat_report_id, threat_version_id, sharing_group_id, shared_by)
  values (v_report.id, v_version_id, p_group, v_uid)
  returning * into v_row;

  perform private.audit(v_report.publisher_organization_id, 'threat.shared', 'threat_report', v_report.id::text,
                        jsonb_build_object('share_id', v_row.id, 'sharing_group_id', p_group,
                                           'version', v_report.current_version, 'superseded_share_id', v_old.id));
  for v_member in
    select organization_id from public.sharing_group_members
     where sharing_group_id = p_group and status = 'active' and organization_id <> v_report.publisher_organization_id
  loop
    perform private.notify(v_member.organization_id, 'share.received',
                           'New report shared in "' || v_group.name || '": ' || v_report.title,
                           null, 'report_share', v_row.id::text);
  end loop;
  return v_row;
end;
$$;

-- Revoke a share: blocks future access through ThreatShare for the group's organizations.
-- Copies already downloaded cannot be recalled; the reason is recorded.
create or replace function public.revoke_share(p_share uuid, p_reason text)
returns public.report_shares language plpgsql security definer set search_path = '' as $$
declare
  v_share public.report_shares;
  v_report public.threat_reports;
begin
  select * into v_share from public.report_shares where id = p_share for update;
  if v_share.id is not null then
    select * into v_report from public.threat_reports where id = v_share.threat_report_id;
  end if;
  if v_share.id is null or not private.can_read_threat(v_report.publisher_organization_id, v_report.tlp_marking, v_report.created_by) then
    raise exception 'share not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if not private.has_role(v_report.publisher_organization_id, array['owner', 'admin', 'analyst']) then
    raise exception 'only analysts, admins and owners can revoke shares' using errcode = '42501', hint = 'ts';
  end if;
  if v_share.revoked_at is not null then
    raise exception 'this share is already revoked' using errcode = '22023', hint = 'ts';
  end if;
  if p_reason is null or char_length(btrim(p_reason)) < 3 then
    raise exception 'a reason is required to revoke a share' using errcode = '22023', hint = 'ts';
  end if;

  update public.report_shares set revoked_at = now(), revoked_by = (select auth.uid()), revoke_reason = btrim(p_reason)
   where id = v_share.id returning * into v_share;
  perform private.audit(v_report.publisher_organization_id, 'threat.unshared', 'threat_report', v_report.id::text,
                        jsonb_build_object('share_id', v_share.id, 'sharing_group_id', v_share.sharing_group_id,
                                           'reason', v_share.revoke_reason));
  return v_share;
end;
$$;

-- ---------------------------------------------------------------------------
-- Read functions (authenticated)
-- ---------------------------------------------------------------------------

create or replace function public.list_org_groups(p_org uuid)
returns table (
  id uuid, name text, description text, sharing_policy text, owner_organization_id uuid, owner_name text,
  my_status text, active_members bigint, created_at timestamptz
)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  return query
    select g.id, g.name, g.description, g.sharing_policy, g.owner_organization_id, o.name, mine.status,
           (select count(*) from public.sharing_group_members x where x.sharing_group_id = g.id and x.status = 'active'),
           g.created_at
      from public.sharing_group_members mine
      join public.sharing_groups g on g.id = mine.sharing_group_id
      join public.organizations o on o.id = g.owner_organization_id
     where mine.organization_id = p_org and mine.status in ('pending', 'active')
     order by mine.status, g.name;
end;
$$;

create or replace function public.get_sharing_group(p_org uuid, p_group uuid)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  v_status text;
  v_result jsonb;
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  select status into v_status from public.sharing_group_members
   where sharing_group_id = p_group and organization_id = p_org and status in ('pending', 'active');
  if v_status is null then
    raise exception 'sharing group not found' using errcode = 'P0002', hint = 'ts';
  end if;

  select jsonb_build_object(
    'group', jsonb_build_object('id', g.id, 'name', g.name, 'description', g.description,
                                'sharing_policy', g.sharing_policy, 'owner_organization_id', g.owner_organization_id,
                                'owner_name', o.name, 'created_at', g.created_at),
    'my_status', v_status,
    'members', coalesce((
      select jsonb_agg(jsonb_build_object('organization_id', mo.id, 'name', mo.name, 'slug', mo.slug,
                                          'status', m.status, 'joined_at', m.joined_at) order by m.status, mo.name)
        from public.sharing_group_members m join public.organizations mo on mo.id = m.organization_id
       where m.sharing_group_id = g.id and m.status in ('pending', 'active')), '[]'::jsonb),
    -- Live shares are listed for active members only (titles, never indicator values).
    'shares', case when v_status = 'active' then coalesce((
      select jsonb_agg(jsonb_build_object('share_id', s.id, 'threat_report_id', s.threat_report_id,
                                          'title', v.content_json ->> 'title', 'version', v.version_number,
                                          'publisher_organization_id', r.publisher_organization_id,
                                          'publisher_name', po.name, 'shared_at', s.shared_at) order by s.shared_at desc)
        from public.report_shares s
        join public.threat_versions v on v.id = s.threat_version_id
        join public.threat_reports r on r.id = s.threat_report_id
        join public.organizations po on po.id = r.publisher_organization_id
       where s.sharing_group_id = g.id and s.revoked_at is null), '[]'::jsonb) else '[]'::jsonb end
  ) into v_result
    from public.sharing_groups g join public.organizations o on o.id = g.owner_organization_id
   where g.id = p_group;
  return v_result;
end;
$$;

-- Reports shared WITH the organization (excludes its own), one row per shared version.
create or replace function public.list_shared_threats(p_org uuid, p_limit integer default 100)
returns table (
  share_id uuid, threat_report_id uuid, version_number integer, title text, indicator_type text,
  severity text, confidence integer, tlp text, report_status text, publisher_organization_id uuid,
  publisher_name text, sharing_group_id uuid, group_name text, shared_at timestamptz,
  publication_id uuid, publication_status text, last_verification_status text
)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  return query
    select * from (
      select distinct on (s.threat_version_id)
             s.id as c_share_id, r.id as c_report_id, v.version_number as c_version,
             v.content_json ->> 'title' as c_title, v.content_json ->> 'indicatorType' as c_type,
             v.content_json ->> 'severity' as c_severity, (v.content_json ->> 'confidence')::integer as c_confidence,
             v.content_json ->> 'tlp' as c_tlp, r.status as c_status, r.publisher_organization_id as c_publisher,
             po.name as c_publisher_name, g.id as c_group, g.name as c_group_name, s.shared_at as c_shared_at,
             pub.id as c_pub, pub.publication_status as c_pub_status, lv.status as c_verification
        from public.report_shares s
        join public.sharing_group_members gm on gm.sharing_group_id = s.sharing_group_id
                                            and gm.organization_id = p_org and gm.status = 'active'
        join public.sharing_groups g on g.id = s.sharing_group_id
        join public.threat_versions v on v.id = s.threat_version_id
        join public.threat_reports r on r.id = s.threat_report_id
        join public.organizations po on po.id = r.publisher_organization_id
        left join lateral (
          select p.id, p.publication_status from public.publications p
           where p.threat_version_id = s.threat_version_id
           order by (p.publication_status = 'registered') desc, p.created_at desc limit 1) pub on true
        left join lateral (
          select x.status from public.verifications x
           where x.publication_id = pub.id and x.organization_id = p_org
           order by x.created_at desc limit 1) lv on true
       where s.revoked_at is null and r.publisher_organization_id <> p_org
         and coalesce(v.content_json ->> 'tlp', 'red') <> 'red'
       order by s.threat_version_id, s.shared_at desc
    ) t
    order by t.c_shared_at desc
    limit greatest(least(p_limit, 500), 1);
end;
$$;

-- One shared version as the recipient organization may see it: no internal source note.
create or replace function public.get_shared_threat(p_org uuid, p_share uuid)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  v_share public.report_shares;
  v_result jsonb;
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  select s.* into v_share from public.report_shares s
    join public.sharing_group_members gm on gm.sharing_group_id = s.sharing_group_id
   where s.id = p_share and s.revoked_at is null and gm.organization_id = p_org and gm.status = 'active';
  if v_share.id is null then
    raise exception 'shared report not found' using errcode = 'P0002', hint = 'ts';
  end if;

  select jsonb_build_object(
    'share', jsonb_build_object('id', v_share.id, 'shared_at', v_share.shared_at,
                                'sharing_group_id', g.id, 'group_name', g.name),
    'report', jsonb_build_object('id', r.id, 'status', r.status, 'revoked_at', r.revoked_at,
                                 'revoked_reason', r.revoked_reason, 'publisher_organization_id', r.publisher_organization_id,
                                 'publisher_name', po.name, 'stix_indicator_id', r.stix_indicator_id,
                                 'stix_report_id', r.stix_report_id),
    'version', jsonb_build_object('id', v.id, 'version_number', v.version_number,
                                  'content', v.content_json - 'sourceNote', 'stix_bundle', v.stix_bundle_json,
                                  'stix_object_id', v.stix_object_id, 'content_sha256', v.content_sha256,
                                  'created_at', v.created_at, 'change_reason', v.change_reason),
    'publications', coalesce((
      select jsonb_agg(jsonb_build_object('id', p.id, 'publication_status', p.publication_status,
                                          'stix_object_id', p.stix_object_id, 'tar_id', p.tar_id,
                                          'tar_version', p.tar_version, 'receipt_id', p.receipt_id,
                                          'registered_at', p.registered_at, 'created_at', p.created_at)
                       order by p.created_at desc)
        from public.publications p where p.threat_version_id = v.id), '[]'::jsonb)
  ) into v_result
    from public.threat_versions v
    join public.threat_reports r on r.id = v.threat_report_id
    join public.organizations po on po.id = r.publisher_organization_id
    join public.sharing_groups g on g.id = v_share.sharing_group_id
   where v.id = v_share.threat_version_id;
  return v_result;
end;
$$;

-- Overview cards. Every number is a query scoped to what the caller may see in p_org.
create or replace function public.dashboard_summary(p_org uuid)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  v_own bigint;
  v_shared bigint;
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  select count(*) into v_own from public.threat_reports r
   where r.publisher_organization_id = p_org and private.can_read_threat(r.publisher_organization_id, r.tlp_marking, r.created_by);
  select count(*) into v_shared from public.list_shared_threats(p_org, 500);

  return jsonb_build_object(
    'reports_visible', v_own + v_shared,
    'own_reports', v_own,
    'shared_with_us', v_shared,
    'awaiting_review', (select count(*) from public.threat_reports r
                         where r.publisher_organization_id = p_org and r.status in ('submitted', 'under_review')
                           and private.can_read_threat(r.publisher_organization_id, r.tlp_marking, r.created_by)),
    'registered_publications', (select count(*) from public.publications p
                                  join public.threat_reports r on r.id = p.threat_report_id
                                 where r.publisher_organization_id = p_org and p.publication_status = 'registered'),
    'publications_in_progress', (select count(*) from public.publications p
                                   join public.threat_reports r on r.id = p.threat_report_id
                                  where r.publisher_organization_id = p_org and p.publication_status in ('queued', 'submitted')),
    'publications_failed', (select count(*) from public.publications p
                              join public.threat_reports r on r.id = p.threat_report_id
                             where r.publisher_organization_id = p_org and p.publication_status = 'failed'),
    'verifications_passed', (select count(*) from public.verifications where organization_id = p_org and status = 'verified'),
    'verifications_mismatch', (select count(*) from public.verifications where organization_id = p_org and status = 'mismatch'),
    'verifications_total', (select count(*) from public.verifications where organization_id = p_org),
    'recent_sharing', coalesce((
      select jsonb_agg(x order by x.at desc) from (
        select 'outgoing' as direction, s.id as share_id, v.content_json ->> 'title' as title, g.name as group_name,
               v.version_number as version, coalesce(s.revoked_at, s.shared_at) as at,
               case when s.revoked_at is null then 'shared' else 'revoked' end as event
          from public.report_shares s
          join public.threat_reports r on r.id = s.threat_report_id
          join public.threat_versions v on v.id = s.threat_version_id
          join public.sharing_groups g on g.id = s.sharing_group_id
         where r.publisher_organization_id = p_org
           and private.can_read_threat(r.publisher_organization_id, r.tlp_marking, r.created_by)
        union all
        select 'incoming', t.share_id, t.title, t.group_name, t.version_number, t.shared_at, 'shared'
          from public.list_shared_threats(p_org, 500) t
        order by 6 desc limit 10) x), '[]'::jsonb)
  );
end;
$$;

revoke all on function public.create_sharing_group(uuid, text, text, text) from public, anon;
revoke all on function public.invite_org_to_group(uuid, uuid, text) from public, anon;
revoke all on function public.respond_group_invitation(uuid, uuid, boolean) from public, anon;
revoke all on function public.remove_group_member(uuid, uuid, uuid) from public, anon;
revoke all on function public.share_threat(uuid, uuid) from public, anon;
revoke all on function public.revoke_share(uuid, text) from public, anon;
revoke all on function public.list_org_groups(uuid) from public, anon;
revoke all on function public.get_sharing_group(uuid, uuid) from public, anon;
revoke all on function public.list_shared_threats(uuid, integer) from public, anon;
revoke all on function public.get_shared_threat(uuid, uuid) from public, anon;
revoke all on function public.dashboard_summary(uuid) from public, anon;

grant execute on function public.create_sharing_group(uuid, text, text, text) to authenticated;
grant execute on function public.invite_org_to_group(uuid, uuid, text) to authenticated;
grant execute on function public.respond_group_invitation(uuid, uuid, boolean) to authenticated;
grant execute on function public.remove_group_member(uuid, uuid, uuid) to authenticated;
grant execute on function public.share_threat(uuid, uuid) to authenticated;
grant execute on function public.revoke_share(uuid, text) to authenticated;
grant execute on function public.list_org_groups(uuid) to authenticated;
grant execute on function public.get_sharing_group(uuid, uuid) to authenticated;
grant execute on function public.list_shared_threats(uuid, integer) to authenticated;
grant execute on function public.get_shared_threat(uuid, uuid) to authenticated;
grant execute on function public.dashboard_summary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Publication notifications for the publisher organization.
-- ---------------------------------------------------------------------------
create or replace function private.notify_publication_change()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_report public.threat_reports;
begin
  if new.publication_status is distinct from old.publication_status
     and new.publication_status in ('registered', 'failed') then
    select * into v_report from public.threat_reports where id = new.threat_report_id;
    perform private.notify(v_report.publisher_organization_id, 'publication.' || new.publication_status,
                           case when new.publication_status = 'registered'
                                then 'Registered in BCBCTI: ' || v_report.title || ' (v' || new.version_number || ')'
                                else 'Publication failed: ' || v_report.title || ' (v' || new.version_number || ')' end,
                           new.error_message, 'publication', new.id::text);
  end if;
  return new;
end;
$$;
revoke all on function private.notify_publication_change() from public, anon, authenticated;
create trigger publications_notify after update of publication_status on public.publications
  for each row execute function private.notify_publication_change();
