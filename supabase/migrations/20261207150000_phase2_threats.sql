-- ThreatShare Phase 2: threat reports, append-only versions, reviews.
--
-- Reads: clients read through RLS with their own JWT.
-- Writes: only through the ts_* functions below, which are executable by `service_role` only.
--   The API calls them after verifying the caller's JWT, passing the verified user id as
--   p_actor. They take API-generated STIX, so a browser must not be able to call them directly
--   and store a STIX bundle that differs from the reviewed content. Each function re-checks the
--   actor's active membership and role and writes an audit event in the same transaction.
-- Errors raised here carry HINT 'ts' so the API knows the message is safe to show.

-- ---------------------------------------------------------------------------
-- Audit helper with an explicit actor (service-role calls have no auth.uid()).
-- ---------------------------------------------------------------------------
create or replace function private.audit_as(
  p_actor uuid, p_org uuid, p_action text, p_resource_type text, p_resource_id text, p_metadata jsonb default '{}'::jsonb
)
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_request_id text;
begin
  begin
    v_request_id := left(nullif(current_setting('request.headers', true), '')::json ->> 'x-request-id', 64);
  exception when others then
    v_request_id := null;
  end;
  insert into public.audit_events (organization_id, actor_user_id, action, resource_type, resource_id, metadata_json, request_id)
  values (p_org, p_actor, p_action, p_resource_type, p_resource_id, coalesce(p_metadata, '{}'::jsonb), v_request_id);
end;
$$;
revoke all on function private.audit_as(uuid, uuid, text, text, text, jsonb) from public, anon, authenticated;

create or replace function private.actor_role(p_actor uuid, p_org uuid)
returns text language sql stable security definer set search_path = '' as $$
  select role from public.memberships
   where organization_id = p_org and user_id = p_actor and status = 'active';
$$;
revoke all on function private.actor_role(uuid, uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------
create table public.threat_reports (
  id                        uuid primary key default gen_random_uuid(),
  publisher_organization_id uuid not null references public.organizations (id) on delete restrict,
  created_by                uuid references public.profiles (id) on delete set null,
  title                     text not null check (char_length(title) between 3 and 200),
  description               text check (description is null or char_length(description) <= 5000),
  indicator_type            text not null check (indicator_type in ('domain', 'ipv4', 'url', 'sha256')),
  indicator_value           text not null check (char_length(indicator_value) between 1 and 2048),
  indicator_category        text not null default 'malicious-activity'
                              check (indicator_category ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  confidence                smallint not null check (confidence between 0 and 100),
  severity                  text not null check (severity in ('low', 'medium', 'high', 'critical', 'unknown')),
  tlp_marking               text not null check (tlp_marking in ('white', 'green', 'amber', 'red')),
  -- Internal only: never part of the STIX output.
  source_note               text check (source_note is null or char_length(source_note) <= 2000),
  reference_urls            text[] not null default '{}' check (cardinality(reference_urls) <= 10),
  status                    text not null default 'submitted'
                              check (status in ('submitted', 'under_review', 'changes_requested', 'approved',
                                                'rejected', 'published', 'revoked', 'expired')),
  first_seen_at             timestamptz,
  last_seen_at              timestamptz,
  expires_at                timestamptz,
  current_version           integer not null default 1 check (current_version > 0),
  stix_indicator_id         text not null unique check (stix_indicator_id ~ '^indicator--[0-9a-f-]{36}$'),
  stix_report_id            text not null unique check (stix_report_id ~ '^report--[0-9a-f-]{36}$'),
  -- Exact STIX timestamps (strings, to keep millisecond formatting byte-identical).
  stix_created              text not null,
  stix_modified             text not null,
  created_at                timestamptz not null default now(),
  updated_at                timestamptz not null default now(),
  check (last_seen_at is null or first_seen_at is null or last_seen_at >= first_seen_at),
  check (expires_at is null or first_seen_at is null or expires_at > first_seen_at)
);

-- Duplicate detection scope: exact (type, normalized value) within the publishing
-- organization, among reports that are still live. Other organizations' reports are never
-- consulted, so a duplicate check cannot reveal another organization's intelligence.
create unique index threat_reports_live_indicator_uniq
  on public.threat_reports (publisher_organization_id, indicator_type, indicator_value)
  where status not in ('rejected', 'revoked', 'expired');
create index threat_reports_org_status_idx on public.threat_reports (publisher_organization_id, status, updated_at desc);

create table public.threat_versions (
  id               uuid primary key default gen_random_uuid(),
  threat_report_id uuid not null references public.threat_reports (id) on delete restrict,
  version_number   integer not null check (version_number > 0),
  content_json     jsonb not null,
  stix_bundle_json jsonb not null,
  stix_object_id   text not null,
  -- SHA-256 of the RFC 8785 canonical STIX indicator. Diagnostic only; not TAR verification.
  content_sha256   text not null check (content_sha256 ~ '^[0-9a-f]{64}$'),
  created_by       uuid references public.profiles (id) on delete set null,
  created_at       timestamptz not null default now(),
  change_reason    text check (change_reason is null or char_length(change_reason) between 3 and 1000),
  unique (threat_report_id, version_number),
  check (version_number = 1 or change_reason is not null)
);

create table public.reviews (
  id                uuid primary key default gen_random_uuid(),
  threat_report_id  uuid not null references public.threat_reports (id) on delete restrict,
  threat_version_id uuid not null references public.threat_versions (id) on delete restrict,
  reviewer_user_id  uuid references public.profiles (id) on delete set null,
  decision          text not null check (decision in ('approved', 'rejected', 'needs_changes')),
  confidence_note   text check (confidence_note is null or char_length(confidence_note) <= 1000),
  reason            text check (reason is null or char_length(reason) between 3 and 2000),
  created_at        timestamptz not null default now(),
  check (decision = 'approved' or reason is not null)
);
create index reviews_report_idx on public.reviews (threat_report_id, created_at);

create trigger threat_reports_set_updated_at before update on public.threat_reports
  for each row execute function private.set_updated_at();
create trigger threat_versions_append_only before update or delete on public.threat_versions
  for each row execute function private.prevent_mutation();
create trigger reviews_append_only before update or delete on public.reviews
  for each row execute function private.prevent_mutation();

-- ---------------------------------------------------------------------------
-- Visibility: active members of the publisher. TLP:RED is limited to the author and
-- analysts/admins/owners (never viewers, never a general feed).
-- ---------------------------------------------------------------------------
create or replace function private.can_read_threat(p_org uuid, p_tlp text, p_created_by uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select private.is_active_member(p_org)
     and (p_tlp <> 'red'
          or p_created_by = (select auth.uid())
          or private.has_role(p_org, array['owner', 'admin', 'analyst']));
$$;
revoke all on function private.can_read_threat(uuid, text, uuid) from public, anon;
grant execute on function private.can_read_threat(uuid, text, uuid) to authenticated;

revoke all on public.threat_reports, public.threat_versions, public.reviews from anon, authenticated;
grant select on public.threat_reports, public.threat_versions, public.reviews to authenticated;

alter table public.threat_reports enable row level security;
alter table public.threat_versions enable row level security;
alter table public.reviews enable row level security;

create policy threat_reports_select on public.threat_reports
  for select to authenticated
  using (private.can_read_threat(publisher_organization_id, tlp_marking, created_by));

-- Child rows are visible exactly when the parent report is (RLS on threat_reports applies).
create policy threat_versions_select on public.threat_versions
  for select to authenticated
  using (exists (select 1 from public.threat_reports r where r.id = threat_report_id));

create policy reviews_select on public.reviews
  for select to authenticated
  using (exists (select 1 from public.threat_reports r where r.id = threat_report_id));

-- ---------------------------------------------------------------------------
-- Write functions (service_role only)
-- ---------------------------------------------------------------------------

-- p_report: publisher_organization_id, title, description, indicator_type, indicator_value,
--           indicator_category, confidence, severity, tlp_marking, source_note, reference_urls,
--           first_seen_at, last_seen_at, expires_at, stix_indicator_id, stix_report_id,
--           stix_created, stix_modified
-- p_version: content_json, stix_bundle_json, stix_object_id, content_sha256
create or replace function public.ts_submit_threat(p_actor uuid, p_report jsonb, p_version jsonb)
returns public.threat_reports language plpgsql security definer set search_path = '' as $$
declare
  v_org uuid := (p_report ->> 'publisher_organization_id')::uuid;
  v_role text := private.actor_role(p_actor, v_org);
  v_row public.threat_reports;
begin
  if v_role is null then
    raise exception 'organization not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if v_role not in ('owner', 'admin', 'analyst') then
    raise exception 'viewers cannot submit threat reports' using errcode = '42501', hint = 'ts';
  end if;

  insert into public.threat_reports (
    publisher_organization_id, created_by, title, description, indicator_type, indicator_value,
    indicator_category, confidence, severity, tlp_marking, source_note, reference_urls,
    first_seen_at, last_seen_at, expires_at, stix_indicator_id, stix_report_id, stix_created, stix_modified)
  values (
    v_org, p_actor, p_report ->> 'title', p_report ->> 'description', p_report ->> 'indicator_type',
    p_report ->> 'indicator_value', p_report ->> 'indicator_category', (p_report ->> 'confidence')::smallint,
    p_report ->> 'severity', p_report ->> 'tlp_marking', p_report ->> 'source_note',
    coalesce(array(select jsonb_array_elements_text(p_report -> 'reference_urls')), '{}'),
    (p_report ->> 'first_seen_at')::timestamptz, (p_report ->> 'last_seen_at')::timestamptz,
    (p_report ->> 'expires_at')::timestamptz, p_report ->> 'stix_indicator_id', p_report ->> 'stix_report_id',
    p_report ->> 'stix_created', p_report ->> 'stix_modified')
  returning * into v_row;

  insert into public.threat_versions (threat_report_id, version_number, content_json, stix_bundle_json,
                                      stix_object_id, content_sha256, created_by)
  values (v_row.id, 1, p_version -> 'content_json', p_version -> 'stix_bundle_json',
          p_version ->> 'stix_object_id', p_version ->> 'content_sha256', p_actor);

  perform private.audit_as(p_actor, v_org, 'threat.created', 'threat_report', v_row.id::text,
                           jsonb_build_object('version', 1, 'tlp', v_row.tlp_marking, 'indicator_type', v_row.indicator_type));
  return v_row;
end;
$$;

-- Edit before publication: creates version n+1 and sends the report back to review.
create or replace function public.ts_create_threat_version(
  p_actor uuid, p_report_id uuid, p_expected_version integer, p_report jsonb, p_version jsonb, p_reason text
)
returns public.threat_reports language plpgsql security definer set search_path = '' as $$
declare
  v_old public.threat_reports;
  v_role text;
  v_row public.threat_reports;
begin
  select * into v_old from public.threat_reports where id = p_report_id for update;
  if v_old.id is null then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  v_role := private.actor_role(p_actor, v_old.publisher_organization_id);
  if v_role is null or (v_old.tlp_marking = 'red' and v_role = 'viewer' and v_old.created_by is distinct from p_actor) then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if v_role not in ('owner', 'admin', 'analyst') then
    raise exception 'viewers cannot edit threat reports' using errcode = '42501', hint = 'ts';
  end if;
  if v_old.status not in ('submitted', 'under_review', 'changes_requested', 'approved') then
    raise exception 'this report can no longer be edited in place; published reports need a correction' using errcode = '22023', hint = 'ts';
  end if;
  if v_old.current_version <> p_expected_version then
    raise exception 'the report was changed by someone else; reload and try again' using errcode = '40001', hint = 'ts';
  end if;
  if p_reason is null or char_length(btrim(p_reason)) < 3 then
    raise exception 'a change reason is required' using errcode = '22023', hint = 'ts';
  end if;

  update public.threat_reports set
    title = p_report ->> 'title',
    description = p_report ->> 'description',
    indicator_type = p_report ->> 'indicator_type',
    indicator_value = p_report ->> 'indicator_value',
    indicator_category = p_report ->> 'indicator_category',
    confidence = (p_report ->> 'confidence')::smallint,
    severity = p_report ->> 'severity',
    tlp_marking = p_report ->> 'tlp_marking',
    source_note = p_report ->> 'source_note',
    reference_urls = coalesce(array(select jsonb_array_elements_text(p_report -> 'reference_urls')), '{}'),
    first_seen_at = (p_report ->> 'first_seen_at')::timestamptz,
    last_seen_at = (p_report ->> 'last_seen_at')::timestamptz,
    expires_at = (p_report ->> 'expires_at')::timestamptz,
    stix_modified = p_report ->> 'stix_modified',
    current_version = v_old.current_version + 1,
    status = 'submitted'
  where id = v_old.id
  returning * into v_row;

  insert into public.threat_versions (threat_report_id, version_number, content_json, stix_bundle_json,
                                      stix_object_id, content_sha256, created_by, change_reason)
  values (v_row.id, v_row.current_version, p_version -> 'content_json', p_version -> 'stix_bundle_json',
          p_version ->> 'stix_object_id', p_version ->> 'content_sha256', p_actor, btrim(p_reason));

  perform private.audit_as(p_actor, v_row.publisher_organization_id, 'threat.edited', 'threat_report', v_row.id::text,
                           jsonb_build_object('from_version', v_old.current_version, 'to_version', v_row.current_version,
                                              'previous_status', v_old.status, 'reason', btrim(p_reason)));
  return v_row;
end;
$$;

-- Shared checks for reviewers. Four-eyes rule: nobody reviews a version they wrote.
create or replace function private.reviewable(p_actor uuid, p_report_id uuid)
returns public.threat_reports language plpgsql security definer set search_path = '' as $$
declare
  v_report public.threat_reports;
  v_role text;
  v_author uuid;
begin
  select * into v_report from public.threat_reports where id = p_report_id for update;
  if v_report.id is null then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  v_role := private.actor_role(p_actor, v_report.publisher_organization_id);
  if v_role is null then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if v_role not in ('owner', 'admin', 'analyst') then
    raise exception 'only analysts, admins and owners can review' using errcode = '42501', hint = 'ts';
  end if;
  select created_by into v_author from public.threat_versions
   where threat_report_id = v_report.id and version_number = v_report.current_version;
  if v_author = p_actor then
    raise exception 'a different member must review this version (four-eyes rule)' using errcode = '42501', hint = 'ts';
  end if;
  return v_report;
end;
$$;
revoke all on function private.reviewable(uuid, uuid) from public, anon, authenticated;

create or replace function public.ts_start_review(p_actor uuid, p_report_id uuid)
returns public.threat_reports language plpgsql security definer set search_path = '' as $$
declare
  v_report public.threat_reports := private.reviewable(p_actor, p_report_id);
begin
  if v_report.status <> 'submitted' then
    raise exception 'only submitted reports can be taken into review' using errcode = '22023', hint = 'ts';
  end if;
  update public.threat_reports set status = 'under_review' where id = v_report.id returning * into v_report;
  perform private.audit_as(p_actor, v_report.publisher_organization_id, 'threat.review_started', 'threat_report',
                           v_report.id::text, jsonb_build_object('version', v_report.current_version));
  return v_report;
end;
$$;

create or replace function public.ts_review_threat(
  p_actor uuid, p_report_id uuid, p_version integer, p_decision text, p_reason text, p_confidence_note text
)
returns public.threat_reports language plpgsql security definer set search_path = '' as $$
declare
  v_report public.threat_reports := private.reviewable(p_actor, p_report_id);
  v_version_id uuid;
  v_status text;
begin
  if v_report.status not in ('submitted', 'under_review') then
    raise exception 'this report is not awaiting review' using errcode = '22023', hint = 'ts';
  end if;
  if p_version <> v_report.current_version then
    raise exception 'a newer version exists; review the current version' using errcode = '40001', hint = 'ts';
  end if;
  if p_decision not in ('approved', 'rejected', 'needs_changes') then
    raise exception 'invalid decision' using errcode = '22023', hint = 'ts';
  end if;
  if p_decision <> 'approved' and (p_reason is null or char_length(btrim(p_reason)) < 3) then
    raise exception 'a reason is required to reject or request changes' using errcode = '22023', hint = 'ts';
  end if;

  select id into v_version_id from public.threat_versions
   where threat_report_id = v_report.id and version_number = p_version;

  insert into public.reviews (threat_report_id, threat_version_id, reviewer_user_id, decision, confidence_note, reason)
  values (v_report.id, v_version_id, p_actor, p_decision, nullif(btrim(coalesce(p_confidence_note, '')), ''),
          nullif(btrim(coalesce(p_reason, '')), ''));

  v_status := case p_decision when 'approved' then 'approved' when 'rejected' then 'rejected' else 'changes_requested' end;
  update public.threat_reports set status = v_status where id = v_report.id returning * into v_report;

  perform private.audit_as(p_actor, v_report.publisher_organization_id, 'threat.' || p_decision, 'threat_report',
                           v_report.id::text, jsonb_build_object('version', p_version));
  return v_report;
end;
$$;

revoke all on function public.ts_submit_threat(uuid, jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.ts_create_threat_version(uuid, uuid, integer, jsonb, jsonb, text) from public, anon, authenticated;
revoke all on function public.ts_start_review(uuid, uuid) from public, anon, authenticated;
revoke all on function public.ts_review_threat(uuid, uuid, integer, text, text, text) from public, anon, authenticated;
grant execute on function public.ts_submit_threat(uuid, jsonb, jsonb) to service_role;
grant execute on function public.ts_create_threat_version(uuid, uuid, integer, jsonb, jsonb, text) to service_role;
grant execute on function public.ts_start_review(uuid, uuid) to service_role;
grant execute on function public.ts_review_threat(uuid, uuid, integer, text, text, text) to service_role;
