-- ThreatShare Phase 3: BCBCTI publications (one row per attempt), publication events,
-- corrections of published reports and report revocation.
--
-- Writes to publications go through ts_* functions executable by `service_role` only:
--   * ts_request_publication  — called by the API after it verified the caller (p_actor)
--   * ts_claim_publications   — called by the API's background publication worker
--   * ts_update_publication   — called by the worker after each BCBCTI interaction
-- A browser can never mark a publication as registered or invent TAR metadata.

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------
create table public.publications (
  id                   uuid primary key default gen_random_uuid(),
  threat_report_id     uuid not null references public.threat_reports (id) on delete restrict,
  threat_version_id    uuid not null references public.threat_versions (id) on delete restrict,
  version_number       integer not null check (version_number > 0),
  provider             text not null default 'bcbcti' check (provider = 'bcbcti'),
  collection_id        text not null check (char_length(collection_id) between 1 and 200),
  stix_object_id       text not null check (stix_object_id ~ '^[a-z0-9-]+--[0-9a-f-]{36}$'),
  -- STIX `modified` of the submitted object = the TAXII object version BCBCTI reports.
  stix_object_version  text not null,
  publication_status   text not null default 'queued'
                         check (publication_status in ('queued', 'submitted', 'registered', 'failed')),
  taxii_status_id      text check (taxii_status_id is null or char_length(taxii_status_id) <= 200),
  tar_id               text check (tar_id is null or char_length(tar_id) <= 200),
  tar_version          integer check (tar_version is null or tar_version > 0),
  receipt_id           text check (receipt_id is null or char_length(receipt_id) <= 200),
  submit_attempts      integer not null default 0 check (submit_attempts >= 0),
  poll_count           integer not null default 0 check (poll_count >= 0),
  requested_by         uuid references public.profiles (id) on delete set null,
  submitted_at         timestamptz,
  registered_at        timestamptz,
  last_polled_at       timestamptz,
  next_attempt_at      timestamptz not null default now(),
  lease_until          timestamptz,
  error_code           text check (error_code is null or error_code ~ '^[a-z][a-z0-9_]{1,63}$'),
  error_message        text check (error_message is null or char_length(error_message) <= 1000),
  -- Last TAXII status resource and the matching manifest record, exactly as received.
  taxii_status_json    jsonb,
  manifest_json        jsonb,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now(),
  check (publication_status <> 'registered' or (tar_id is not null and tar_version is not null))
);

-- At most one live (queued/submitted/registered) publication per exact version. A failed
-- attempt can be retried, which creates a new row; history is kept.
create unique index publications_live_version_uniq
  on public.publications (threat_version_id) where publication_status <> 'failed';
create index publications_report_idx on public.publications (threat_report_id, created_at desc);
create index publications_work_idx on public.publications (next_attempt_at)
  where publication_status in ('queued', 'submitted');

create table public.publication_events (
  id             uuid primary key default gen_random_uuid(),
  publication_id uuid not null references public.publications (id) on delete restrict,
  event          text not null check (event in ('queued', 'submitted', 'polled', 'registered', 'failed', 'retry_scheduled')),
  detail_json    jsonb not null default '{}'::jsonb,
  created_at     timestamptz not null default now()
);
create index publication_events_pub_idx on public.publication_events (publication_id, created_at);

create trigger publications_set_updated_at before update on public.publications
  for each row execute function private.set_updated_at();
create trigger publication_events_append_only before update or delete on public.publication_events
  for each row execute function private.prevent_mutation();

-- Report revocation keeps every version; the reason is recorded.
alter table public.threat_reports add column revoked_at timestamptz;
alter table public.threat_reports add column revoked_reason text
  check (revoked_reason is null or char_length(revoked_reason) between 3 and 1000);

-- ---------------------------------------------------------------------------
-- Read access: publications/events are visible exactly when the parent report is (RLS on
-- threat_reports applies). Phase 5 adds recipients of a shared version.
-- ---------------------------------------------------------------------------
revoke all on public.publications, public.publication_events from anon, authenticated;
grant select on public.publications, public.publication_events to authenticated;
alter table public.publications enable row level security;
alter table public.publication_events enable row level security;

create policy publications_select_publisher on public.publications
  for select to authenticated
  using (exists (select 1 from public.threat_reports r where r.id = threat_report_id));

create policy publication_events_select on public.publication_events
  for select to authenticated
  using (exists (select 1 from public.publications p where p.id = publication_id));

-- ---------------------------------------------------------------------------
-- Publication functions (service_role only)
-- ---------------------------------------------------------------------------

-- Queue the CURRENT approved version for BCBCTI. The STIX object registered is the version's
-- indicator (threat_versions.stix_object_id); BCBCTI turns each submitted object into its own TAR.
create or replace function public.ts_request_publication(
  p_actor uuid, p_report_id uuid, p_version integer, p_collection text
)
returns public.publications language plpgsql security definer set search_path = '' as $$
declare
  v_report public.threat_reports;
  v_role text;
  v_version public.threat_versions;
  v_object jsonb;
  v_row public.publications;
begin
  select * into v_report from public.threat_reports where id = p_report_id for update;
  if v_report.id is null then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  v_role := private.actor_role(p_actor, v_report.publisher_organization_id);
  if v_role is null or (v_report.tlp_marking = 'red' and v_role = 'viewer') then
    raise exception 'threat report not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if v_role not in ('owner', 'admin', 'analyst') then
    raise exception 'only analysts, admins and owners can publish' using errcode = '42501', hint = 'ts';
  end if;
  if v_report.status <> 'approved' then
    raise exception 'only approved reports can be published' using errcode = '22023', hint = 'ts';
  end if;
  if v_report.tlp_marking = 'red' then
    raise exception 'TLP:RED reports are never published to a shared collection' using errcode = '22023', hint = 'ts';
  end if;
  if p_version <> v_report.current_version then
    raise exception 'a newer version exists; publish the current version' using errcode = '40001', hint = 'ts';
  end if;

  select * into v_version from public.threat_versions
   where threat_report_id = v_report.id and version_number = p_version;
  select o into v_object from jsonb_array_elements(v_version.stix_bundle_json -> 'objects') o
   where o ->> 'id' = v_version.stix_object_id limit 1;
  if v_object is null or v_object ->> 'modified' is null then
    raise exception 'the stored STIX bundle does not contain the version''s object' using errcode = '22023', hint = 'ts';
  end if;

  begin
    insert into public.publications (threat_report_id, threat_version_id, version_number, collection_id,
                                     stix_object_id, stix_object_version, requested_by)
    values (v_report.id, v_version.id, p_version, p_collection, v_version.stix_object_id,
            v_object ->> 'modified', p_actor)
    returning * into v_row;
  exception when unique_violation then
    raise exception 'this version is already queued, submitted or registered' using errcode = '23505', hint = 'ts';
  end;

  insert into public.publication_events (publication_id, event, detail_json)
  values (v_row.id, 'queued', jsonb_build_object('requested_by', p_actor, 'version', p_version));
  perform private.audit_as(p_actor, v_report.publisher_organization_id, 'publication.requested', 'publication',
                           v_row.id::text, jsonb_build_object('threat_report_id', v_report.id, 'version', p_version,
                                                              'stix_object_id', v_row.stix_object_id));
  return v_row;
end;
$$;

-- Worker: lease due publications so concurrent API instances never process the same row.
create or replace function public.ts_claim_publications(p_limit integer, p_lease_seconds integer)
returns table (
  id uuid, publication_status text, collection_id text, stix_object_id text, stix_object_version text,
  taxii_status_id text, submit_attempts integer, poll_count integer, submitted_at timestamptz,
  created_at timestamptz, stix_object jsonb
)
language sql security definer set search_path = '' as $$
  with claimed as (
    update public.publications p
       set lease_until = now() + make_interval(secs => greatest(p_lease_seconds, 5))
     where p.id in (
       select q.id from public.publications q
        where q.publication_status in ('queued', 'submitted')
          and q.next_attempt_at <= now()
          and (q.lease_until is null or q.lease_until < now())
        order by q.next_attempt_at
        limit greatest(least(p_limit, 50), 1)
        for update skip locked)
    returning p.*
  )
  select c.id, c.publication_status, c.collection_id, c.stix_object_id, c.stix_object_version,
         c.taxii_status_id, c.submit_attempts, c.poll_count, c.submitted_at, c.created_at,
         (select o from public.threat_versions v, jsonb_array_elements(v.stix_bundle_json -> 'objects') o
           where v.id = c.threat_version_id and o ->> 'id' = c.stix_object_id limit 1)
    from claimed c;
$$;

-- Worker: record the outcome of one BCBCTI interaction. Registered and failed are terminal.
create or replace function public.ts_update_publication(p_id uuid, p_patch jsonb, p_event text, p_detail jsonb)
returns public.publications language plpgsql security definer set search_path = '' as $$
declare
  v_old public.publications;
  v_row public.publications;
  v_report public.threat_reports;
  v_status text := coalesce(p_patch ->> 'publication_status', null);
begin
  select * into v_old from public.publications where id = p_id for update;
  if v_old.id is null then
    raise exception 'publication not found' using errcode = 'P0002', hint = 'ts';
  end if;
  if v_old.publication_status in ('registered', 'failed') then
    raise exception 'publication is already %', v_old.publication_status using errcode = '22023', hint = 'ts';
  end if;
  if v_status is not null and v_status not in ('queued', 'submitted', 'registered', 'failed') then
    raise exception 'invalid publication status' using errcode = '22023', hint = 'ts';
  end if;

  update public.publications set
    publication_status = coalesce(v_status, publication_status),
    taxii_status_id   = case when p_patch ? 'taxii_status_id' then p_patch ->> 'taxii_status_id' else taxii_status_id end,
    tar_id            = case when p_patch ? 'tar_id' then p_patch ->> 'tar_id' else tar_id end,
    tar_version       = case when p_patch ? 'tar_version' then (p_patch ->> 'tar_version')::integer else tar_version end,
    receipt_id        = case when p_patch ? 'receipt_id' then p_patch ->> 'receipt_id' else receipt_id end,
    submit_attempts   = case when p_patch ? 'submit_attempts' then (p_patch ->> 'submit_attempts')::integer else submit_attempts end,
    poll_count        = case when p_patch ? 'poll_count' then (p_patch ->> 'poll_count')::integer else poll_count end,
    submitted_at      = case when p_patch ? 'submitted_at' then (p_patch ->> 'submitted_at')::timestamptz else submitted_at end,
    registered_at     = case when p_patch ? 'registered_at' then (p_patch ->> 'registered_at')::timestamptz else registered_at end,
    last_polled_at    = case when p_patch ? 'last_polled_at' then (p_patch ->> 'last_polled_at')::timestamptz else last_polled_at end,
    next_attempt_at   = case when p_patch ? 'next_attempt_at' then (p_patch ->> 'next_attempt_at')::timestamptz else next_attempt_at end,
    error_code        = case when p_patch ? 'error_code' then p_patch ->> 'error_code' else error_code end,
    error_message     = case when p_patch ? 'error_message' then left(p_patch ->> 'error_message', 1000) else error_message end,
    taxii_status_json = case when p_patch ? 'taxii_status_json' then p_patch -> 'taxii_status_json' else taxii_status_json end,
    manifest_json     = case when p_patch ? 'manifest_json' then p_patch -> 'manifest_json' else manifest_json end,
    lease_until       = null
  where id = p_id
  returning * into v_row;

  if p_event is not null then
    insert into public.publication_events (publication_id, event, detail_json)
    values (p_id, p_event, coalesce(p_detail, '{}'::jsonb));
  end if;

  if v_row.publication_status <> v_old.publication_status then
    select * into v_report from public.threat_reports where id = v_row.threat_report_id for update;
    perform private.audit_as(null, v_report.publisher_organization_id, 'publication.' || v_row.publication_status,
                             'publication', v_row.id::text,
                             jsonb_build_object('threat_report_id', v_report.id, 'version', v_row.version_number,
                                                'taxii_status_id', v_row.taxii_status_id, 'tar_id', v_row.tar_id,
                                                'tar_version', v_row.tar_version, 'error_code', v_row.error_code));
    -- The report becomes `published` only when the version that is still current got registered.
    if v_row.publication_status = 'registered'
       and v_report.status = 'approved' and v_report.current_version = v_row.version_number then
      update public.threat_reports set status = 'published' where id = v_report.id;
    end if;
  end if;
  return v_row;
end;
$$;

revoke all on function public.ts_request_publication(uuid, uuid, integer, text) from public, anon, authenticated;
revoke all on function public.ts_claim_publications(integer, integer) from public, anon, authenticated;
revoke all on function public.ts_update_publication(uuid, jsonb, text, jsonb) from public, anon, authenticated;
grant execute on function public.ts_request_publication(uuid, uuid, integer, text) to service_role;
grant execute on function public.ts_claim_publications(integer, integer) to service_role;
grant execute on function public.ts_update_publication(uuid, jsonb, text, jsonb) to service_role;

-- ---------------------------------------------------------------------------
-- Corrections: a published report can get a new version (same STIX id, later `modified`).
-- It goes back through review; publishing it updates the same TAR. Editing is blocked while a
-- publication of the current version is still in flight.
-- ---------------------------------------------------------------------------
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
  if v_old.status not in ('submitted', 'under_review', 'changes_requested', 'approved', 'published') then
    raise exception 'this report can no longer be edited' using errcode = '22023', hint = 'ts';
  end if;
  if exists (select 1 from public.publications
              where threat_report_id = v_old.id and publication_status in ('queued', 'submitted')) then
    raise exception 'a publication is in progress; wait until it is registered or failed' using errcode = '22023', hint = 'ts';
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

  perform private.audit_as(p_actor, v_row.publisher_organization_id,
                           case when v_old.status = 'published' then 'threat.corrected' else 'threat.edited' end,
                           'threat_report', v_row.id::text,
                           jsonb_build_object('from_version', v_old.current_version, 'to_version', v_row.current_version,
                                              'previous_status', v_old.status, 'reason', btrim(p_reason)));
  return v_row;
end;
$$;

-- Revocation: a status change with a reason, never a deletion. Versions, reviews,
-- publications and TARs remain; recipients keep seeing the report marked as revoked.
create or replace function public.ts_revoke_threat(p_actor uuid, p_report_id uuid, p_reason text)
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
  if v_role not in ('owner', 'admin') then
    raise exception 'only owners and admins can revoke a report' using errcode = '42501', hint = 'ts';
  end if;
  if v_old.status in ('revoked', 'rejected') then
    raise exception 'this report is already %', v_old.status using errcode = '22023', hint = 'ts';
  end if;
  if p_reason is null or char_length(btrim(p_reason)) < 3 then
    raise exception 'a revocation reason is required' using errcode = '22023', hint = 'ts';
  end if;

  update public.threat_reports
     set status = 'revoked', revoked_at = now(), revoked_reason = btrim(p_reason)
   where id = v_old.id
  returning * into v_row;

  perform private.audit_as(p_actor, v_row.publisher_organization_id, 'threat.revoked', 'threat_report', v_row.id::text,
                           jsonb_build_object('previous_status', v_old.status, 'version', v_row.current_version,
                                              'reason', btrim(p_reason)));
  return v_row;
end;
$$;

revoke all on function public.ts_create_threat_version(uuid, uuid, integer, jsonb, jsonb, text) from public, anon, authenticated;
revoke all on function public.ts_revoke_threat(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.ts_create_threat_version(uuid, uuid, integer, jsonb, jsonb, text) to service_role;
grant execute on function public.ts_revoke_threat(uuid, uuid, text) to service_role;
