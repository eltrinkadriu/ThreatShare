-- Database-side isolation and role tests for Phase 1 (RLS + SQL functions).
-- Runs in one transaction and ROLLS BACK: it leaves no users or rows behind.
-- Any failed expectation raises an exception and aborts the script.
--   psql "$SUPABASE_DB_URL" -v ON_ERROR_STOP=1 -f supabase/tests/rls_phase1.sql
-- or paste into the Supabase SQL editor.

begin;

-- Synthetic users (.test domain only)
insert into auth.users (id, instance_id, aud, role, email, encrypted_password, raw_app_meta_data, raw_user_meta_data, created_at, updated_at)
values
  ('a0000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'alice@org-a.example.test', '', '{}', '{"display_name":"Alice (Org A owner)"}', now(), now()),
  ('b0000000-0000-4000-8000-00000000000b', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'bob@org-b.example.test',   '', '{}', '{"display_name":"Bob (Org B owner)"}',   now(), now()),
  ('c0000000-0000-4000-8000-00000000000c', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'vera@org-a.example.test',  '', '{}', '{"display_name":"Vera (viewer)"}',       now(), now()),
  ('d0000000-0000-4000-8000-00000000000d', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'adam@org-a.example.test',  '', '{}', '{"display_name":"Adam (admin)"}',        now(), now());

create function pg_temp.act_as(uid uuid) returns void language plpgsql as $$
begin
  perform set_config('role', 'authenticated', true);
  perform set_config('request.jwt.claims', json_build_object('sub', uid, 'role', 'authenticated')::text, true);
end $$;

create function pg_temp.act_as_admin() returns void language plpgsql as $$
begin
  perform set_config('role', 'postgres', true);
  perform set_config('request.jwt.claims', '', true);
end $$;

create function pg_temp.expect(ok boolean, what text) returns void language plpgsql as $$
begin
  if not coalesce(ok, false) then raise exception 'RLS TEST FAILED: %', what; end if;
end $$;

-- Profiles were created by the auth trigger
select pg_temp.expect((select count(*) from public.profiles where id in (
  'a0000000-0000-4000-8000-00000000000a','b0000000-0000-4000-8000-00000000000b',
  'c0000000-0000-4000-8000-00000000000c','d0000000-0000-4000-8000-00000000000d')) = 4, 'profile trigger');

-- Alice creates Org A, Bob creates Org B
select pg_temp.act_as('a0000000-0000-4000-8000-00000000000a');
select public.create_organization('Org A (test)', 'rls-test-org-a', 'synthetic', 'mssp');
select pg_temp.act_as('b0000000-0000-4000-8000-00000000000b');
select public.create_organization('Org B (test)', 'rls-test-org-b', 'synthetic', 'cert');

-- Bob sees only Org B
select pg_temp.expect((select count(*) from public.organizations) = 1, 'Bob sees exactly one organization');
select pg_temp.expect((select slug from public.organizations) = 'rls-test-org-b', 'Bob sees Org B only');
select pg_temp.expect((select count(*) from public.memberships) = 1, 'Bob sees only his own membership');
select pg_temp.expect((select count(*) from public.profiles) = 1, 'Bob sees only his own profile');
select pg_temp.expect((select count(*) from public.audit_events) = 1, 'Bob sees only Org B audit events');

-- Bob cannot even resolve Org A's id through RLS; look the ids up as the database owner.
select pg_temp.act_as_admin();
create temp table t_ids as
  select (select id from public.organizations where slug = 'rls-test-org-a') as org_a,
         (select id from public.organizations where slug = 'rls-test-org-b') as org_b;
grant select on t_ids to authenticated;
select pg_temp.act_as('b0000000-0000-4000-8000-00000000000b');
do $$ begin
  perform public.list_org_members((select org_a from t_ids));
  raise exception 'RLS TEST FAILED: Bob listed Org A members';
exception when no_data_found then null; end $$;

-- Bob cannot update Org A (RLS filters it out: 0 rows)
update public.organizations set name = 'pwned' where id = (select org_a from t_ids);
select pg_temp.act_as_admin();
select pg_temp.expect((select name from public.organizations where slug = 'rls-test-org-a') = 'Org A (test)', 'Bob cannot rename Org A');

-- Bob cannot invite himself into Org A
select pg_temp.act_as('b0000000-0000-4000-8000-00000000000b');
do $$ begin
  perform public.invite_member((select org_a from t_ids), 'bob@org-b.example.test', 'admin');
  raise exception 'RLS TEST FAILED: Bob invited himself into Org A';
exception when insufficient_privilege then null; end $$;

-- Direct writes are not granted to clients at all
do $$ begin
  insert into public.memberships (organization_id, user_id, role) values ((select org_a from t_ids), 'b0000000-0000-4000-8000-00000000000b', 'owner');
  raise exception 'RLS TEST FAILED: direct membership insert allowed';
exception when insufficient_privilege then null; end $$;
do $$ begin
  update public.organizations set verification_status = 'verified' where id = (select org_b from t_ids);
  raise exception 'RLS TEST FAILED: owner changed verification_status';
exception when insufficient_privilege then null; end $$;
do $$ begin
  insert into public.audit_events (action, resource_type) values ('fake.event', 'x');
  raise exception 'RLS TEST FAILED: direct audit insert allowed';
exception when insufficient_privilege then null; end $$;

-- Alice invites Vera (viewer) and Adam (admin); invitees must accept
select pg_temp.act_as('a0000000-0000-4000-8000-00000000000a');
select public.invite_member((select org_a from t_ids), 'vera@org-a.example.test', 'viewer');
select public.invite_member((select org_a from t_ids), 'ADAM@org-a.example.test', 'admin');

select pg_temp.act_as('c0000000-0000-4000-8000-00000000000c');
select pg_temp.expect((select count(*) from public.organizations) = 1, 'invitee can see the inviting org name');
do $$ begin
  perform public.list_org_members((select org_a from t_ids));
  raise exception 'RLS TEST FAILED: invitee listed members before accepting';
exception when no_data_found then null; end $$;
select public.respond_to_invitation((select org_a from t_ids), true);
select pg_temp.expect((select count(*) from public.list_org_members((select org_a from t_ids))) = 3, 'viewer sees the member list after accepting');
select pg_temp.expect((select count(*) from public.list_org_members((select org_a from t_ids)) where email is not null) = 0, 'viewer does not see emails');

-- Viewer cannot invite or change roles
do $$ begin
  perform public.invite_member((select org_a from t_ids), 'bob@org-b.example.test', 'viewer');
  raise exception 'RLS TEST FAILED: viewer invited';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.update_membership((select id from public.memberships where user_id = 'a0000000-0000-4000-8000-00000000000a'), 'viewer', null);
  raise exception 'RLS TEST FAILED: viewer changed a role';
exception when insufficient_privilege then null; end $$;

-- Adam accepts; admin rules
select pg_temp.act_as('d0000000-0000-4000-8000-00000000000d');
select public.respond_to_invitation((select org_a from t_ids), true);
select pg_temp.expect((select count(*) from public.list_org_members((select org_a from t_ids)) where email is not null) = 3, 'admin sees emails');
select public.update_membership((select id from public.memberships where user_id = 'c0000000-0000-4000-8000-00000000000c'), 'analyst', null);
do $$ begin
  perform public.update_membership((select id from public.memberships where user_id = 'c0000000-0000-4000-8000-00000000000c'), 'admin', null);
  raise exception 'RLS TEST FAILED: admin granted admin';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.update_membership((select id from public.memberships where user_id = 'a0000000-0000-4000-8000-00000000000a'), null, 'suspended');
  raise exception 'RLS TEST FAILED: admin suspended the owner';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.update_membership((select id from public.memberships where user_id = 'd0000000-0000-4000-8000-00000000000d'), 'owner', null);
  raise exception 'RLS TEST FAILED: admin promoted self';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.invite_member((select org_a from t_ids), 'bob@org-b.example.test', 'admin');
  raise exception 'RLS TEST FAILED: admin invited an admin';
exception when insufficient_privilege then null; end $$;

-- Owner cannot remove the last owner (self-change is blocked; a second owner is needed first)
select pg_temp.act_as('a0000000-0000-4000-8000-00000000000a');
do $$ begin
  perform public.update_membership((select id from public.memberships where user_id = 'a0000000-0000-4000-8000-00000000000a'), 'viewer', null);
  raise exception 'RLS TEST FAILED: owner demoted self';
exception when insufficient_privilege then null; end $$;

-- Suspended member loses access
select public.update_membership((select id from public.memberships where user_id = 'c0000000-0000-4000-8000-00000000000c'), null, 'suspended');
select pg_temp.act_as('c0000000-0000-4000-8000-00000000000c');
do $$ begin
  perform public.list_org_members((select org_a from t_ids));
  raise exception 'RLS TEST FAILED: suspended member listed members';
exception when no_data_found then null; end $$;
select pg_temp.expect((select count(*) from public.organizations) = 0, 'suspended member cannot read the organization');

-- Audit trail exists and is append-only
select pg_temp.act_as('a0000000-0000-4000-8000-00000000000a');
select pg_temp.expect((select count(*) from public.audit_events) >= 6, 'audit events recorded for Org A');
select pg_temp.act_as_admin();
do $$ begin
  update public.audit_events set action = 'tampered' where true;
  raise exception 'RLS TEST FAILED: audit_events updatable';
exception when insufficient_privilege then null; end $$;

-- anon has no access
select set_config('role', 'anon', true);
do $$ begin
  perform 1 from public.organizations;
  raise exception 'RLS TEST FAILED: anon can read organizations';
exception when insufficient_privilege then null; end $$;

select pg_temp.act_as_admin();
rollback;

select 'ALL PHASE 1 RLS TESTS PASSED (transaction rolled back)' as result;
