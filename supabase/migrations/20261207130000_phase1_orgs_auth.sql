-- ThreatShare Phase 1: profiles, organizations, memberships, audit events and RLS.
--
-- Security model
--  * RLS is the second protection layer; the API also checks membership and role.
--  * Clients (and the API acting with the caller's JWT) may only READ these tables directly.
--    Every write that changes who can see what goes through a SECURITY DEFINER function
--    below, which checks auth.uid(), the caller's active membership and role, and writes
--    an audit event in the same transaction.
--  * `anon` gets no access at all.
--  * Helper functions live in the `private` schema, which PostgREST does not expose.

create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

-- ---------------------------------------------------------------------------
-- Shared helpers
-- ---------------------------------------------------------------------------

create or replace function private.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create or replace function private.prevent_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception '% is append-only', tg_table_name using errcode = '42501';
end;
$$;

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table public.profiles (
  id           uuid primary key references auth.users (id) on delete cascade,
  display_name text check (display_name is null or char_length(display_name) between 1 and 100),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

create table public.organizations (
  id                  uuid primary key default gen_random_uuid(),
  name                text not null check (char_length(name) between 2 and 120),
  slug                text not null unique
                        check (slug ~ '^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])$'),
  description         text check (description is null or char_length(description) <= 2000),
  organization_type   text not null default 'other'
                        check (organization_type in ('mssp', 'software_company', 'cert', 'university', 'other')),
  -- Platform-controlled. Organization admins cannot change it (no column grant, not set by RPCs).
  -- It never implies external accreditation.
  verification_status text not null default 'unverified'
                        check (verification_status in ('unverified', 'pending', 'verified')),
  created_by          uuid references public.profiles (id) on delete set null,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now()
);

create table public.memberships (
  id              uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations (id) on delete cascade,
  user_id         uuid not null references public.profiles (id) on delete cascade,
  role            text not null check (role in ('owner', 'admin', 'analyst', 'viewer')),
  status          text not null default 'active' check (status in ('invited', 'active', 'suspended')),
  invited_by      uuid references public.profiles (id) on delete set null,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  unique (organization_id, user_id)
);
create index memberships_user_id_idx on public.memberships (user_id);

-- Application audit history (append-only by trigger). Not described as tamper-proof.
create table public.audit_events (
  id              uuid primary key default gen_random_uuid(),
  organization_id uuid references public.organizations (id) on delete set null,
  actor_user_id   uuid references public.profiles (id) on delete set null,
  action          text not null check (action ~ '^[a-z][a-z0-9_.]{1,63}$'),
  resource_type   text not null check (char_length(resource_type) between 1 and 64),
  resource_id     text,
  metadata_json   jsonb not null default '{}'::jsonb,
  request_id      text check (request_id is null or char_length(request_id) <= 64),
  created_at      timestamptz not null default now()
);
create index audit_events_org_created_idx on public.audit_events (organization_id, created_at desc);
create index audit_events_actor_idx on public.audit_events (actor_user_id);

create trigger profiles_set_updated_at before update on public.profiles
  for each row execute function private.set_updated_at();
create trigger organizations_set_updated_at before update on public.organizations
  for each row execute function private.set_updated_at();
create trigger memberships_set_updated_at before update on public.memberships
  for each row execute function private.set_updated_at();
create trigger audit_events_append_only before update or delete on public.audit_events
  for each row execute function private.prevent_mutation();

-- Every new auth user gets a profile row.
create or replace function private.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, nullif(left(btrim(coalesce(new.raw_user_meta_data ->> 'display_name', '')), 100), ''));
  return new;
end;
$$;

create trigger on_auth_user_created after insert on auth.users
  for each row execute function private.handle_new_user();

-- ---------------------------------------------------------------------------
-- Membership predicates (SECURITY DEFINER so policies on memberships don't recurse)
-- ---------------------------------------------------------------------------

create or replace function private.is_active_member(org uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.memberships m
    where m.organization_id = org
      and m.user_id = (select auth.uid())
      and m.status = 'active'
  );
$$;

create or replace function private.has_role(org uuid, roles text[])
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.memberships m
    where m.organization_id = org
      and m.user_id = (select auth.uid())
      and m.status = 'active'
      and m.role = any (roles)
  );
$$;

create or replace function private.is_invited(org uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.memberships m
    where m.organization_id = org
      and m.user_id = (select auth.uid())
      and m.status = 'invited'
  );
$$;

-- True when the caller is an active member of an organization that `other` belongs to.
create or replace function private.shares_org_with(other uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.memberships mine
    join public.memberships theirs on theirs.organization_id = mine.organization_id
    where mine.user_id = (select auth.uid())
      and mine.status = 'active'
      and theirs.user_id = other
  );
$$;

create or replace function private.audit(
  p_org uuid, p_action text, p_resource_type text, p_resource_id text, p_metadata jsonb default '{}'::jsonb
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_request_id text;
begin
  -- The API forwards its request id as the x-request-id header; PostgREST exposes it here.
  begin
    v_request_id := left(nullif(current_setting('request.headers', true), '')::json ->> 'x-request-id', 64);
  exception when others then
    v_request_id := null;
  end;
  insert into public.audit_events (organization_id, actor_user_id, action, resource_type, resource_id, metadata_json, request_id)
  values (p_org, (select auth.uid()), p_action, p_resource_type, p_resource_id, coalesce(p_metadata, '{}'::jsonb), v_request_id);
end;
$$;

revoke all on all functions in schema private from public, anon;
grant execute on function private.is_active_member(uuid) to authenticated;
grant execute on function private.has_role(uuid, text[]) to authenticated;
grant execute on function private.is_invited(uuid) to authenticated;
grant execute on function private.shares_org_with(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Table privileges: read-only for clients; narrow column updates; nothing for anon
-- ---------------------------------------------------------------------------

revoke all on public.profiles, public.organizations, public.memberships, public.audit_events from anon, authenticated;

grant select on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;

grant select on public.organizations to authenticated;
grant update (name, description, organization_type) on public.organizations to authenticated;

grant select on public.memberships to authenticated;
grant select on public.audit_events to authenticated;

-- ---------------------------------------------------------------------------
-- Row level security
-- ---------------------------------------------------------------------------

alter table public.profiles enable row level security;
alter table public.organizations enable row level security;
alter table public.memberships enable row level security;
alter table public.audit_events enable row level security;

create policy profiles_select on public.profiles
  for select to authenticated
  using (id = (select auth.uid()) or private.shares_org_with(id));

create policy profiles_update_own on public.profiles
  for update to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

create policy organizations_select on public.organizations
  for select to authenticated
  using (private.is_active_member(id) or private.is_invited(id));

create policy organizations_update_admin on public.organizations
  for update to authenticated
  using (private.has_role(id, array['owner', 'admin']))
  with check (private.has_role(id, array['owner', 'admin']));

create policy memberships_select on public.memberships
  for select to authenticated
  using (user_id = (select auth.uid()) or private.is_active_member(organization_id));

create policy audit_events_select_admin on public.audit_events
  for select to authenticated
  using (organization_id is not null and private.has_role(organization_id, array['owner', 'admin']));

-- ---------------------------------------------------------------------------
-- RPCs (the only write path). Errors use SQLSTATEs the API maps to HTTP:
--   42501 forbidden, P0002 not found, 23505 conflict, 22023 invalid input.
-- ---------------------------------------------------------------------------

create or replace function public.create_organization(
  p_name text, p_slug text, p_description text default null, p_organization_type text default 'other'
)
returns public.organizations
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_org public.organizations;
begin
  if v_uid is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;

  insert into public.organizations (name, slug, description, organization_type, created_by)
  values (btrim(p_name), lower(btrim(p_slug)), nullif(btrim(coalesce(p_description, '')), ''),
          coalesce(p_organization_type, 'other'), v_uid)
  returning * into v_org;

  insert into public.memberships (organization_id, user_id, role, status)
  values (v_org.id, v_uid, 'owner', 'active');

  perform private.audit(v_org.id, 'organization.created', 'organization', v_org.id::text,
                        jsonb_build_object('slug', v_org.slug));
  return v_org;
end;
$$;

-- Invite an existing registered user by email. Owners may invite admin/analyst/viewer;
-- admins may invite analyst/viewer. The invitee must accept before gaining access.
create or replace function public.invite_member(p_org uuid, p_email text, p_role text)
returns public.memberships
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_actor_role text;
  v_target uuid;
  v_row public.memberships;
begin
  select role into v_actor_role from public.memberships
   where organization_id = p_org and user_id = v_uid and status = 'active';

  if v_actor_role is null or v_actor_role not in ('owner', 'admin') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if p_role not in ('admin', 'analyst', 'viewer') then
    raise exception 'invalid role' using errcode = '22023';
  end if;
  if v_actor_role = 'admin' and p_role = 'admin' then
    raise exception 'only owners can invite admins' using errcode = '42501';
  end if;

  select id into v_target from auth.users where lower(email) = lower(btrim(p_email)) limit 1;
  if v_target is null then
    raise exception 'no registered user with that email' using errcode = 'P0002';
  end if;
  if exists (select 1 from public.memberships where organization_id = p_org and user_id = v_target) then
    raise exception 'user already has a membership in this organization' using errcode = '23505';
  end if;

  insert into public.memberships (organization_id, user_id, role, status, invited_by)
  values (p_org, v_target, p_role, 'invited', v_uid)
  returning * into v_row;

  perform private.audit(p_org, 'membership.invited', 'membership', v_row.id::text,
                        jsonb_build_object('user_id', v_target, 'role', p_role));
  return v_row;
end;
$$;

create or replace function public.respond_to_invitation(p_org uuid, p_accept boolean)
returns public.memberships
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_row public.memberships;
begin
  select * into v_row from public.memberships
   where organization_id = p_org and user_id = v_uid and status = 'invited'
   for update;
  if v_row.id is null then
    raise exception 'no pending invitation' using errcode = 'P0002';
  end if;

  if p_accept then
    update public.memberships set status = 'active' where id = v_row.id returning * into v_row;
    perform private.audit(p_org, 'membership.accepted', 'membership', v_row.id::text, '{}'::jsonb);
  else
    perform private.audit(p_org, 'membership.declined', 'membership', v_row.id::text,
                          jsonb_build_object('role', v_row.role));
    delete from public.memberships where id = v_row.id;
    v_row.status := 'declined';
  end if;
  return v_row;
end;
$$;

-- Change role and/or status of another member.
--  * Nobody can change their own membership (no self-escalation, no accidental lock-out).
--  * Admins can only manage analysts/viewers and can only assign analyst/viewer.
--  * Owners can assign any role. The last active owner cannot be demoted or suspended.
--  * An invitation can't be force-activated; the invitee must accept.
create or replace function public.update_membership(p_membership uuid, p_role text default null, p_status text default null)
returns public.memberships
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_actor_role text;
  v_old public.memberships;
  v_row public.memberships;
  v_new_role text;
  v_new_status text;
begin
  select * into v_old from public.memberships where id = p_membership for update;
  if v_old.id is null then
    raise exception 'membership not found' using errcode = 'P0002';
  end if;

  select role into v_actor_role from public.memberships
   where organization_id = v_old.organization_id and user_id = v_uid and status = 'active';
  if v_actor_role is null then
    -- Do not reveal that the membership exists to non-members.
    raise exception 'membership not found' using errcode = 'P0002';
  end if;
  if v_actor_role not in ('owner', 'admin') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if v_old.user_id = v_uid then
    raise exception 'you cannot change your own membership' using errcode = '42501';
  end if;

  v_new_role := coalesce(p_role, v_old.role);
  v_new_status := coalesce(p_status, v_old.status);

  if v_new_role not in ('owner', 'admin', 'analyst', 'viewer') then
    raise exception 'invalid role' using errcode = '22023';
  end if;
  if v_new_status not in ('active', 'suspended') and v_new_status <> v_old.status then
    raise exception 'invalid status' using errcode = '22023';
  end if;
  if v_old.status = 'invited' and v_new_status = 'active' then
    raise exception 'the invited user must accept the invitation' using errcode = '22023';
  end if;

  if v_actor_role = 'admin'
     and (v_old.role not in ('analyst', 'viewer') or v_new_role not in ('analyst', 'viewer')) then
    raise exception 'admins can only manage analysts and viewers' using errcode = '42501';
  end if;

  if v_old.role = 'owner' and v_old.status = 'active'
     and (v_new_role <> 'owner' or v_new_status <> 'active')
     and not exists (
       select 1 from public.memberships
        where organization_id = v_old.organization_id and role = 'owner' and status = 'active' and id <> v_old.id
     ) then
    raise exception 'an organization must keep at least one active owner' using errcode = '22023';
  end if;

  update public.memberships set role = v_new_role, status = v_new_status
   where id = v_old.id returning * into v_row;

  perform private.audit(v_old.organization_id, 'membership.updated', 'membership', v_row.id::text,
                        jsonb_build_object('user_id', v_row.user_id,
                                           'from', jsonb_build_object('role', v_old.role, 'status', v_old.status),
                                           'to', jsonb_build_object('role', v_row.role, 'status', v_row.status)));
  return v_row;
end;
$$;

-- Member list with display names; emails only for owners/admins of that organization.
create or replace function public.list_org_members(p_org uuid)
returns table (
  membership_id uuid, user_id uuid, display_name text, email text,
  role text, status text, invited_by uuid, created_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_can_see_email boolean := private.has_role(p_org, array['owner', 'admin']);
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002';
  end if;
  return query
    select m.id, m.user_id, p.display_name,
           case when v_can_see_email then u.email::text else null end,
           m.role, m.status, m.invited_by, m.created_at
      from public.memberships m
      join public.profiles p on p.id = m.user_id
      join auth.users u on u.id = m.user_id
     where m.organization_id = p_org
     order by case m.role when 'owner' then 0 when 'admin' then 1 when 'analyst' then 2 else 3 end, m.created_at;
end;
$$;

revoke all on function public.create_organization(text, text, text, text) from public, anon;
revoke all on function public.invite_member(uuid, text, text) from public, anon;
revoke all on function public.respond_to_invitation(uuid, boolean) from public, anon;
revoke all on function public.update_membership(uuid, text, text) from public, anon;
revoke all on function public.list_org_members(uuid) from public, anon;

grant execute on function public.create_organization(text, text, text, text) to authenticated;
grant execute on function public.invite_member(uuid, text, text) to authenticated;
grant execute on function public.respond_to_invitation(uuid, boolean) to authenticated;
grant execute on function public.update_membership(uuid, text, text) to authenticated;
grant execute on function public.list_org_members(uuid) to authenticated;
