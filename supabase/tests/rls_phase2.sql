-- Database-side tests for Phase 2 (threat reports, versions, reviews). Rolls back.
--   pnpm db:test   (or paste into the Supabase SQL editor)

begin;

insert into auth.users (id, instance_id, aud, role, email, encrypted_password, raw_app_meta_data, raw_user_meta_data, created_at, updated_at)
values
  ('a1000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p2-alice@org-a.example.test', '', '{}', '{}', now(), now()),
  ('a2000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p2-anna@org-a.example.test',  '', '{}', '{}', now(), now()),
  ('a3000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p2-vera@org-a.example.test',  '', '{}', '{}', now(), now()),
  ('b1000000-0000-4000-8000-00000000000b', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p2-bob@org-b.example.test',   '', '{}', '{}', now(), now());

insert into public.organizations (id, name, slug, created_by) values
  ('0a000000-0000-4000-8000-0000000000a1', 'P2 Org A', 'p2-test-org-a', 'a1000000-0000-4000-8000-00000000000a'),
  ('0b000000-0000-4000-8000-0000000000b1', 'P2 Org B', 'p2-test-org-b', 'b1000000-0000-4000-8000-00000000000b');
insert into public.memberships (organization_id, user_id, role) values
  ('0a000000-0000-4000-8000-0000000000a1', 'a1000000-0000-4000-8000-00000000000a', 'owner'),
  ('0a000000-0000-4000-8000-0000000000a1', 'a2000000-0000-4000-8000-00000000000a', 'analyst'),
  ('0a000000-0000-4000-8000-0000000000a1', 'a3000000-0000-4000-8000-00000000000a', 'viewer'),
  ('0b000000-0000-4000-8000-0000000000b1', 'b1000000-0000-4000-8000-00000000000b', 'owner');

create function pg_temp.act_as(uid uuid) returns void language plpgsql as $$
begin
  perform set_config('role', 'authenticated', true);
  perform set_config('request.jwt.claims', json_build_object('sub', uid, 'role', 'authenticated')::text, true);
end $$;
create function pg_temp.as_service() returns void language plpgsql as $$
begin
  perform set_config('role', 'service_role', true);
  perform set_config('request.jwt.claims', '{"role":"service_role"}', true);
end $$;
create function pg_temp.as_owner() returns void language plpgsql as $$
begin
  perform set_config('role', 'postgres', true);
  perform set_config('request.jwt.claims', '', true);
end $$;
create function pg_temp.expect(ok boolean, what text) returns void language plpgsql as $$
begin
  if not coalesce(ok, false) then raise exception 'PHASE 2 TEST FAILED: %', what; end if;
end $$;

create function pg_temp.report(p_value text, p_tlp text, p_n int) returns jsonb language sql as $$
  select jsonb_build_object(
    'publisher_organization_id', '0a000000-0000-4000-8000-0000000000a1',
    'title', 'Synthetic test ' || p_n, 'indicator_type', 'domain', 'indicator_value', p_value,
    'indicator_category', 'malicious-activity', 'confidence', 70, 'severity', 'high', 'tlp_marking', p_tlp,
    'reference_urls', '[]'::jsonb,
    'stix_indicator_id', 'indicator--00000000-0000-4000-8000-00000000000' || p_n,
    'stix_report_id', 'report--00000000-0000-4000-8000-00000000000' || p_n,
    'stix_created', '2026-12-07T12:00:00.000Z', 'stix_modified', '2026-12-07T12:00:00.000Z');
$$;
create function pg_temp.version(p_n int) returns jsonb language sql as $$
  select jsonb_build_object('content_json', '{}'::jsonb, 'stix_bundle_json', '{"type":"bundle"}'::jsonb,
    'stix_object_id', 'indicator--00000000-0000-4000-8000-00000000000' || p_n, 'content_sha256', repeat('a', 64));
$$;

-- 1. Clients cannot call the write functions or write tables directly
select pg_temp.act_as('a2000000-0000-4000-8000-00000000000a');
do $$ begin
  perform public.ts_submit_threat('a2000000-0000-4000-8000-00000000000a', pg_temp.report('x.example.test', 'green', 9), pg_temp.version(9));
  raise exception 'PHASE 2 TEST FAILED: authenticated called ts_submit_threat';
exception when insufficient_privilege then null; end $$;
do $$ begin
  insert into public.threat_reports (publisher_organization_id, title, indicator_type, indicator_value, confidence, severity, tlp_marking, stix_indicator_id, stix_report_id, stix_created, stix_modified)
  values ('0a000000-0000-4000-8000-0000000000a1', 'direct', 'domain', 'd.example.test', 1, 'low', 'green', 'indicator--00000000-0000-4000-8000-000000000009', 'report--00000000-0000-4000-8000-000000000009', 'x', 'x');
  raise exception 'PHASE 2 TEST FAILED: direct insert allowed';
exception when insufficient_privilege then null; end $$;

-- 2. Service role submits on behalf of the analyst; viewer and outsiders are refused
select pg_temp.as_service();
create temp table t_ids (k text primary key, id uuid);
grant all on t_ids to authenticated, service_role;
insert into t_ids select 'green', (public.ts_submit_threat('a2000000-0000-4000-8000-00000000000a', pg_temp.report('login-example.test', 'green', 1), pg_temp.version(1))).id;
insert into t_ids select 'red', (public.ts_submit_threat('a2000000-0000-4000-8000-00000000000a', pg_temp.report('red-example.test', 'red', 2), pg_temp.version(2))).id;
do $$ begin
  perform public.ts_submit_threat('a3000000-0000-4000-8000-00000000000a', pg_temp.report('v.example.test', 'green', 3), pg_temp.version(3));
  raise exception 'PHASE 2 TEST FAILED: viewer submitted';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.ts_submit_threat('b1000000-0000-4000-8000-00000000000b', pg_temp.report('b.example.test', 'green', 4), pg_temp.version(4));
  raise exception 'PHASE 2 TEST FAILED: outsider submitted into Org A';
exception when no_data_found then null; end $$;
-- Duplicate within the org is refused by the unique index
do $$ begin
  perform public.ts_submit_threat('a1000000-0000-4000-8000-00000000000a', pg_temp.report('login-example.test', 'green', 5), pg_temp.version(5));
  raise exception 'PHASE 2 TEST FAILED: duplicate accepted';
exception when unique_violation then null; end $$;

-- 3. Visibility
select pg_temp.act_as('b1000000-0000-4000-8000-00000000000b');
select pg_temp.expect((select count(*) from public.threat_reports) = 0, 'Org B sees no Org A reports');
select pg_temp.expect((select count(*) from public.threat_versions) = 0, 'Org B sees no Org A versions');
select pg_temp.act_as('a3000000-0000-4000-8000-00000000000a');
select pg_temp.expect((select count(*) from public.threat_reports) = 1, 'viewer sees the GREEN report only');
select pg_temp.expect(not exists (select 1 from public.threat_reports where tlp_marking = 'red'), 'viewer cannot see TLP:RED');
select pg_temp.act_as('a1000000-0000-4000-8000-00000000000a');
select pg_temp.expect((select count(*) from public.threat_reports) = 2, 'owner sees GREEN and RED');

-- 4. Review rules
select pg_temp.as_service();
do $$ begin
  perform public.ts_review_threat('a2000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1, 'approved', null, null);
  raise exception 'PHASE 2 TEST FAILED: author approved own version';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.ts_review_threat('a3000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1, 'approved', null, null);
  raise exception 'PHASE 2 TEST FAILED: viewer approved';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.ts_review_threat('b1000000-0000-4000-8000-00000000000b', (select id from t_ids where k = 'green'), 1, 'approved', null, null);
  raise exception 'PHASE 2 TEST FAILED: outsider reviewed';
exception when no_data_found then null; end $$;
do $$ begin
  perform public.ts_review_threat('a1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1, 'rejected', null, null);
  raise exception 'PHASE 2 TEST FAILED: rejection without reason';
exception when invalid_parameter_value then null; end $$;

select public.ts_start_review('a1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'));
select public.ts_review_threat('a1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1, 'needs_changes', 'Lower confidence', null);
select pg_temp.expect((select status from public.threat_reports where id = (select id from t_ids where k = 'green')) = 'changes_requested', 'needs_changes status');

-- 5. New version: stale expected version refused; v1 preserved; review must target v2
do $$ begin
  perform public.ts_create_threat_version('a2000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 7, pg_temp.report('login-example.test', 'green', 1), pg_temp.version(1), 'stale');
  raise exception 'PHASE 2 TEST FAILED: stale version accepted';
exception when serialization_failure then null; end $$;
select public.ts_create_threat_version('a2000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1,
  pg_temp.report('login-example.test', 'green', 1) || '{"confidence": 55, "stix_modified": "2026-12-07T12:00:01.000Z"}', pg_temp.version(1), 'Confidence lowered');
select pg_temp.expect((select count(*) from public.threat_versions where threat_report_id = (select id from t_ids where k = 'green')) = 2, 'two versions kept');
select pg_temp.expect((select current_version = 2 and status = 'submitted' and confidence = 55 from public.threat_reports where id = (select id from t_ids where k = 'green')), 'report moved to v2 and back to submitted');
do $$ begin
  perform public.ts_review_threat('a1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1, 'approved', null, null);
  raise exception 'PHASE 2 TEST FAILED: approved a stale version';
exception when serialization_failure then null; end $$;
select public.ts_review_threat('a1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 2, 'approved', null, 'Matches exercise telemetry');
select pg_temp.expect((select status from public.threat_reports where id = (select id from t_ids where k = 'green')) = 'approved', 'approved v2');

-- 6. Versions and reviews are append-only, even for the service role
do $$ begin
  update public.threat_versions set content_sha256 = repeat('b', 64) where threat_report_id = (select id from t_ids where k = 'green');
  raise exception 'PHASE 2 TEST FAILED: version updated';
exception when insufficient_privilege then null; end $$;
do $$ begin
  delete from public.reviews where threat_report_id = (select id from t_ids where k = 'green');
  raise exception 'PHASE 2 TEST FAILED: review deleted';
exception when insufficient_privilege then null; end $$;

-- 7. Audit trail
select pg_temp.as_owner();
select pg_temp.expect((select count(*) from public.audit_events where organization_id = '0a000000-0000-4000-8000-0000000000a1'
  and action in ('threat.created', 'threat.review_started', 'threat.needs_changes', 'threat.edited', 'threat.approved')) = 6, 'audit events for the workflow');

rollback;

select 'ALL PHASE 2 TESTS PASSED (transaction rolled back)' as result;
