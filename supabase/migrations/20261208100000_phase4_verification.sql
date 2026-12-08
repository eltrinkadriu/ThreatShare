-- ThreatShare Phase 4: integrity verification records.
--
-- A verification row is written only by the API (service_role) after it ran the real checks
-- (Registry API payload ↔ on-chain checksum, STIX object ↔ artifact hash). A browser cannot
-- record a verification result, so a `verified` row always reflects a server-side check.

create table public.verifications (
  id              uuid primary key default gen_random_uuid(),
  publication_id  uuid not null references public.publications (id) on delete restrict,
  -- Organization context the check was requested in (publisher or a recipient organization).
  organization_id uuid not null references public.organizations (id) on delete restrict,
  requested_by    uuid references public.profiles (id) on delete set null,
  -- threatshare: the stored version; bcbcti: the copy BCBCTI serves; provided: a copy supplied
  -- by the user (e.g. the controlled tamper demonstration).
  source          text not null check (source in ('threatshare', 'bcbcti', 'provided')),
  status          text not null check (status in ('verified', 'mismatch', 'not_registered', 'unavailable', 'verification_error')),
  message         text not null check (char_length(message) <= 1000),
  stix_object_id  text,
  tar_id          text,
  tar_version     integer,
  checks_json     jsonb not null default '{}'::jsonb,
  verified_at     timestamptz not null,
  created_at      timestamptz not null default now()
);
create index verifications_pub_idx on public.verifications (publication_id, created_at desc);
create index verifications_org_idx on public.verifications (organization_id, created_at desc);

create trigger verifications_append_only before update or delete on public.verifications
  for each row execute function private.prevent_mutation();

revoke all on public.verifications from anon, authenticated;
grant select on public.verifications to authenticated;
alter table public.verifications enable row level security;

-- Each organization sees the verifications it requested.
create policy verifications_select on public.verifications
  for select to authenticated
  using (private.is_active_member(organization_id));

-- ---------------------------------------------------------------------------
-- Access helper. Phase 5 replaces it to include versions shared with the organization.
-- True when organization p_org may see the given threat version, from p_user's point of view.
-- ---------------------------------------------------------------------------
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
    else null
  end;
$$;
revoke all on function private.org_version_access(uuid, uuid, uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Read functions (authenticated). They run as the caller (auth.uid()) and always take an
-- explicit organization context.
-- ---------------------------------------------------------------------------

-- Publications the organization can see, newest first, with its own latest verification.
create or replace function public.list_org_publications(p_org uuid, p_limit integer default 100)
returns table (
  publication_id uuid, origin text, threat_report_id uuid, title text, report_status text, tlp_marking text,
  publisher_organization_id uuid, publisher_name text, version_number integer,
  publication_status text, stix_object_id text, stix_object_version text, taxii_status_id text,
  tar_id text, tar_version integer, receipt_id text, submitted_at timestamptz, registered_at timestamptz,
  error_code text, error_message text, created_at timestamptz,
  last_verification_status text, last_verified_at timestamptz
)
language plpgsql stable security definer set search_path = '' as $$
declare
  v_uid uuid := (select auth.uid());
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  return query
    select p.id, a.origin, r.id, (v.content_json ->> 'title'), r.status, (v.content_json ->> 'tlp'),
           r.publisher_organization_id, o.name, p.version_number,
           p.publication_status, p.stix_object_id, p.stix_object_version, p.taxii_status_id,
           p.tar_id, p.tar_version, p.receipt_id, p.submitted_at, p.registered_at,
           p.error_code, p.error_message, p.created_at,
           lv.status, lv.verified_at
      from public.publications p
      join public.threat_versions v on v.id = p.threat_version_id
      join public.threat_reports r on r.id = p.threat_report_id
      join public.organizations o on o.id = r.publisher_organization_id
      cross join lateral (select private.org_version_access(v_uid, p_org, p.threat_version_id) as origin) a
      left join lateral (
        select x.status, x.verified_at from public.verifications x
         where x.publication_id = p.id and x.organization_id = p_org
         order by x.created_at desc limit 1) lv on true
     where a.origin is not null
     order by p.created_at desc
     limit greatest(least(p_limit, 500), 1);
end;
$$;

-- One publication with the exact STIX object of its version (for verification) and history.
create or replace function public.get_org_publication(p_org uuid, p_publication uuid)
returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  v_uid uuid := (select auth.uid());
  v_pub public.publications;
  v_origin text;
  v_result jsonb;
begin
  if not private.is_active_member(p_org) then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  select * into v_pub from public.publications where id = p_publication;
  v_origin := case when v_pub.id is null then null
                   else private.org_version_access(v_uid, p_org, v_pub.threat_version_id) end;
  if v_origin is null then
    raise exception 'publication not found' using errcode = 'P0002', hint = 'ts';
  end if;

  select jsonb_build_object(
    'publication', to_jsonb(v_pub) - 'lease_until',
    'origin', v_origin,
    'title', v.content_json ->> 'title',
    'tlp', v.content_json ->> 'tlp',
    'report_status', r.status,
    'publisher_organization_id', r.publisher_organization_id,
    'publisher_name', o.name,
    'stix_object', (select ob from jsonb_array_elements(v.stix_bundle_json -> 'objects') ob
                     where ob ->> 'id' = v_pub.stix_object_id limit 1),
    'events', coalesce((select jsonb_agg(to_jsonb(e) order by e.created_at)
                          from public.publication_events e where e.publication_id = v_pub.id), '[]'::jsonb),
    'verifications', coalesce((select jsonb_agg(to_jsonb(x) order by x.created_at desc)
                                 from (select * from public.verifications
                                        where publication_id = v_pub.id and organization_id = p_org
                                        order by created_at desc limit 50) x), '[]'::jsonb)
  ) into v_result
    from public.threat_versions v
    join public.threat_reports r on r.id = v.threat_report_id
    join public.organizations o on o.id = r.publisher_organization_id
   where v.id = v_pub.threat_version_id;
  return v_result;
end;
$$;

revoke all on function public.list_org_publications(uuid, integer) from public, anon;
revoke all on function public.get_org_publication(uuid, uuid) from public, anon;
grant execute on function public.list_org_publications(uuid, integer) to authenticated;
grant execute on function public.get_org_publication(uuid, uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Write function (service_role only): store the result the API computed.
-- ---------------------------------------------------------------------------
create or replace function public.ts_record_verification(
  p_actor uuid, p_org uuid, p_publication uuid, p_source text, p_result jsonb
)
returns public.verifications language plpgsql security definer set search_path = '' as $$
declare
  v_pub public.publications;
  v_row public.verifications;
begin
  select * into v_pub from public.publications where id = p_publication;
  if v_pub.id is null or private.org_version_access(p_actor, p_org, v_pub.threat_version_id) is null then
    raise exception 'publication not found' using errcode = 'P0002', hint = 'ts';
  end if;

  insert into public.verifications (publication_id, organization_id, requested_by, source, status, message,
                                    stix_object_id, tar_id, tar_version, checks_json, verified_at)
  values (v_pub.id, p_org, p_actor, p_source, p_result ->> 'status', left(p_result ->> 'message', 1000),
          p_result ->> 'stixObjectId', p_result ->> 'tarId', (p_result ->> 'tarVersion')::integer,
          coalesce(p_result -> 'checks', '{}'::jsonb), (p_result ->> 'verifiedAt')::timestamptz)
  returning * into v_row;

  perform private.audit_as(p_actor, p_org, 'verification.requested', 'publication', v_pub.id::text,
                           jsonb_build_object('verification_id', v_row.id, 'status', v_row.status,
                                              'source', p_source, 'tar_id', v_row.tar_id, 'tar_version', v_row.tar_version));
  return v_row;
end;
$$;
revoke all on function public.ts_record_verification(uuid, uuid, uuid, text, jsonb) from public, anon, authenticated;
grant execute on function public.ts_record_verification(uuid, uuid, uuid, text, jsonb) to service_role;
