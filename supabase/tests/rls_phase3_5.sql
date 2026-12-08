-- Database-side tests for Phases 3–5 (publications, verifications, sharing). Rolls back.
--   pnpm db:test

begin;

insert into auth.users (id, instance_id, aud, role, email, encrypted_password, raw_app_meta_data, raw_user_meta_data, created_at, updated_at)
values
  ('c1000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p5-alice@org-a.example.test', '', '{}', '{}', now(), now()),
  ('c2000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p5-anna@org-a.example.test',  '', '{}', '{}', now(), now()),
  ('c3000000-0000-4000-8000-00000000000a', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p5-vera@org-a.example.test',  '', '{}', '{}', now(), now()),
  ('d1000000-0000-4000-8000-00000000000b', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p5-bob@org-b.example.test',   '', '{}', '{}', now(), now()),
  ('d2000000-0000-4000-8000-00000000000b', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p5-ben@org-b.example.test',   '', '{}', '{}', now(), now()),
  ('e1000000-0000-4000-8000-00000000000c', '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'p5-carol@org-c.example.test', '', '{}', '{}', now(), now());

insert into public.organizations (id, name, slug, created_by) values
  ('0a000000-0000-4000-8000-0000000000a5', 'P5 Org A', 'p5-test-org-a', 'c1000000-0000-4000-8000-00000000000a'),
  ('0b000000-0000-4000-8000-0000000000b5', 'P5 Org B', 'p5-test-org-b', 'd1000000-0000-4000-8000-00000000000b'),
  ('0c000000-0000-4000-8000-0000000000c5', 'P5 Org C', 'p5-test-org-c', 'e1000000-0000-4000-8000-00000000000c');
insert into public.memberships (organization_id, user_id, role) values
  ('0a000000-0000-4000-8000-0000000000a5', 'c1000000-0000-4000-8000-00000000000a', 'owner'),
  ('0a000000-0000-4000-8000-0000000000a5', 'c2000000-0000-4000-8000-00000000000a', 'analyst'),
  ('0a000000-0000-4000-8000-0000000000a5', 'c3000000-0000-4000-8000-00000000000a', 'viewer'),
  ('0b000000-0000-4000-8000-0000000000b5', 'd1000000-0000-4000-8000-00000000000b', 'owner'),
  ('0b000000-0000-4000-8000-0000000000b5', 'd2000000-0000-4000-8000-00000000000b', 'viewer'),
  ('0c000000-0000-4000-8000-0000000000c5', 'e1000000-0000-4000-8000-00000000000c', 'owner');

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
  if not coalesce(ok, false) then raise exception 'PHASE 3-5 TEST FAILED: %', what; end if;
end $$;
-- True when the statement fails (any error).
create function pg_temp.fails(stmt text) returns boolean language plpgsql as $$
begin
  execute stmt;
  return false;
exception when others then
  return true;
end $$;

create function pg_temp.report(p_value text, p_tlp text, p_n int) returns jsonb language sql as $$
  select jsonb_build_object(
    'publisher_organization_id', '0a000000-0000-4000-8000-0000000000a5',
    'title', 'P5 synthetic ' || p_n, 'indicator_type', 'domain', 'indicator_value', p_value,
    'indicator_category', 'malicious-activity', 'confidence', 70, 'severity', 'high', 'tlp_marking', p_tlp,
    'source_note', 'INTERNAL ONLY ' || p_n, 'reference_urls', '[]'::jsonb,
    'stix_indicator_id', 'indicator--00000000-0000-4000-8000-0000000005' || lpad(p_n::text, 2, '0'),
    'stix_report_id', 'report--00000000-0000-4000-8000-0000000005' || lpad(p_n::text, 2, '0'),
    'stix_created', '2026-12-07T12:00:00.000Z', 'stix_modified', '2026-12-07T12:00:00.000Z');
$$;
create function pg_temp.version(p_n int, p_tlp text) returns jsonb language sql as $$
  select jsonb_build_object(
    'content_json', jsonb_build_object('title', 'P5 synthetic ' || p_n, 'tlp', p_tlp, 'indicatorType', 'domain',
                                       'indicatorValue', 'p5-' || p_n || '.example.test', 'severity', 'high',
                                       'confidence', 70, 'sourceNote', 'INTERNAL ONLY ' || p_n),
    'stix_bundle_json', jsonb_build_object('type', 'bundle', 'id', 'bundle--00000000-0000-4000-8000-000000000501',
      'objects', jsonb_build_array(jsonb_build_object(
        'type', 'indicator', 'id', 'indicator--00000000-0000-4000-8000-0000000005' || lpad(p_n::text, 2, '0'),
        'modified', '2026-12-07T12:00:00.000Z'))),
    'stix_object_id', 'indicator--00000000-0000-4000-8000-0000000005' || lpad(p_n::text, 2, '0'),
    'content_sha256', repeat('b', 64));
$$;

-- Fixtures: anna submits three reports (green, red, green); alice approves 1 and 2.
select pg_temp.as_service();
create temp table t_ids (k text primary key, id uuid);
grant all on t_ids to authenticated, service_role;
insert into t_ids select 'green', (public.ts_submit_threat('c2000000-0000-4000-8000-00000000000a', pg_temp.report('p5-1.example.test', 'green', 1), pg_temp.version(1, 'green'))).id;
insert into t_ids select 'red',   (public.ts_submit_threat('c2000000-0000-4000-8000-00000000000a', pg_temp.report('p5-2.example.test', 'red', 2), pg_temp.version(2, 'red'))).id;
insert into t_ids select 'open',  (public.ts_submit_threat('c2000000-0000-4000-8000-00000000000a', pg_temp.report('p5-3.example.test', 'green', 3), pg_temp.version(3, 'green'))).id;
select public.ts_review_threat('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'green'), 1, 'approved', null, null);
select public.ts_review_threat('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k = 'red'), 1, 'approved', null, null);

-- ---------------------------------------------------------------------------
-- Phase 3: publications
-- ---------------------------------------------------------------------------
-- 1. Clients cannot call the service-role publication functions.
select pg_temp.act_as('c1000000-0000-4000-8000-00000000000a');
select pg_temp.expect(pg_temp.fails($$select public.ts_request_publication('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k='green'), 1, 'default')$$),
  'authenticated user cannot call ts_request_publication');
select pg_temp.expect(pg_temp.fails($$select public.ts_claim_publications(5, 60)$$), 'authenticated user cannot claim publications');
select pg_temp.expect(pg_temp.fails($$insert into public.publications (threat_report_id, threat_version_id, version_number, collection_id, stix_object_id, stix_object_version) select id, id, 1, 'x', 'indicator--00000000-0000-4000-8000-000000000501', 'x' from t_ids limit 1$$),
  'clients cannot insert publications directly');

select pg_temp.as_service();
-- 2. Only approved, non-RED, current versions by contributors.
select pg_temp.expect(pg_temp.fails($$select public.ts_request_publication('c3000000-0000-4000-8000-00000000000a', (select id from t_ids where k='green'), 1, 'default')$$),
  'viewer cannot request publication');
select pg_temp.expect(pg_temp.fails($$select public.ts_request_publication('d1000000-0000-4000-8000-00000000000b', (select id from t_ids where k='green'), 1, 'default')$$),
  'other organization cannot request publication');
select pg_temp.expect(pg_temp.fails($$select public.ts_request_publication('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k='open'), 1, 'default')$$),
  'unapproved report cannot be published');
select pg_temp.expect(pg_temp.fails($$select public.ts_request_publication('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k='red'), 1, 'default')$$),
  'TLP:RED cannot be published');

insert into t_ids select 'pub', (public.ts_request_publication('c2000000-0000-4000-8000-00000000000a', (select id from t_ids where k='green'), 1, 'default')).id;
select pg_temp.expect((select publication_status = 'queued' and stix_object_version = '2026-12-07T12:00:00.000Z' from public.publications where id = (select id from t_ids where k='pub')),
  'publication is queued with the object version');
select pg_temp.expect(pg_temp.fails($$select public.ts_request_publication('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k='green'), 1, 'default')$$),
  'a version cannot have two live publications');

-- 3. Worker: claim, submit, register. Registered requires TAR metadata and is terminal.
select pg_temp.expect((select count(*) = 1 and bool_and(stix_object ->> 'id' = 'indicator--00000000-0000-4000-8000-000000000501')
                         from public.ts_claim_publications(5, 60)), 'worker claims the queued publication with its STIX object');
select pg_temp.expect((select count(*) = 0 from public.ts_claim_publications(5, 60)), 'a leased publication is not claimed twice');
select public.ts_update_publication((select id from t_ids where k='pub'),
  '{"publication_status":"submitted","taxii_status_id":"status-x","submit_attempts":1}', 'submitted', '{}');
select pg_temp.expect((select status = 'approved' from public.threat_reports where id = (select id from t_ids where k='green')),
  'submitted (HTTP 202) does not mark the report published');
select pg_temp.expect(pg_temp.fails($$select public.ts_update_publication((select id from t_ids where k='pub'), '{"publication_status":"registered"}', 'registered', '{}')$$),
  'registered without a TAR id is rejected');
select public.ts_update_publication((select id from t_ids where k='pub'),
  '{"publication_status":"registered","tar_id":"urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512","tar_version":1,"registered_at":"2026-12-07T12:00:05Z"}',
  'registered', '{}');
select pg_temp.expect((select status = 'published' from public.threat_reports where id = (select id from t_ids where k='green')),
  'registration marks the current version published');
select pg_temp.expect(pg_temp.fails($$select public.ts_update_publication((select id from t_ids where k='pub'), '{"publication_status":"failed"}', 'failed', '{}')$$),
  'registered publications are terminal');
select pg_temp.expect((select count(*) = 2 from public.publication_events where publication_id = (select id from t_ids where k='pub') and event in ('submitted', 'registered')),
  'publication events are recorded');
select pg_temp.expect((select count(*) = 1 from public.notifications where organization_id = '0a000000-0000-4000-8000-0000000000a5' and kind = 'publication.registered'),
  'registration notifies the publisher organization');

-- 4. Publisher members read publications; another organization does not.
select pg_temp.act_as('c3000000-0000-4000-8000-00000000000a');
select pg_temp.expect((select count(*) = 1 from public.publications), 'publisher viewer sees the publication');
select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect((select count(*) = 0 from public.publications), 'other organization sees no publications before sharing');
select pg_temp.expect(pg_temp.fails($$select public.get_org_publication('0a000000-0000-4000-8000-0000000000a5', (select id from t_ids where k='pub'))$$),
  'cannot use another organization as context');
select pg_temp.expect(pg_temp.fails($$select public.get_org_publication('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='pub'))$$),
  'unshared publication is not found for Org B');

-- 5. Revocation (service role, owner/admin only) keeps versions.
select pg_temp.as_service();
select pg_temp.expect(pg_temp.fails($$select public.ts_revoke_threat('c2000000-0000-4000-8000-00000000000a', (select id from t_ids where k='open'), 'not allowed')$$),
  'analyst cannot revoke');
select public.ts_revoke_threat('c1000000-0000-4000-8000-00000000000a', (select id from t_ids where k='open'), 'False positive');
select pg_temp.expect((select status = 'revoked' and revoked_reason = 'False positive' from public.threat_reports where id = (select id from t_ids where k='open')),
  'revocation records status and reason');
select pg_temp.expect((select count(*) = 1 from public.threat_versions where threat_report_id = (select id from t_ids where k='open')),
  'revocation keeps versions');

-- ---------------------------------------------------------------------------
-- Phase 5: groups and shares
-- ---------------------------------------------------------------------------
select pg_temp.act_as('c2000000-0000-4000-8000-00000000000a');
select pg_temp.expect(pg_temp.fails($$select public.create_sharing_group('0a000000-0000-4000-8000-0000000000a5', 'Nope')$$),
  'analyst cannot create a group');
select pg_temp.act_as('c1000000-0000-4000-8000-00000000000a');
insert into t_ids select 'group', (public.create_sharing_group('0a000000-0000-4000-8000-0000000000a5', 'P5 Pilot group')).id;
select public.invite_org_to_group('0a000000-0000-4000-8000-0000000000a5', (select id from t_ids where k='group'), 'p5-test-org-b');

-- Org B member cannot invite to an invite_only group (even before accepting).
select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect(pg_temp.fails($$select public.invite_org_to_group('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='group'), 'p5-test-org-c')$$),
  'non-owner organization cannot invite to an invite_only group');
select pg_temp.expect((select count(*) = 1 from public.sharing_groups), 'invited organization can see the group');
select pg_temp.expect((select count(*) = 1 from public.organizations where slug = 'p5-test-org-a'), 'invited organization can see the group owner profile');

-- Share before Org B accepts: B cannot read it.
select pg_temp.act_as('c2000000-0000-4000-8000-00000000000a');
insert into t_ids select 'share', (public.share_threat((select id from t_ids where k='green'), (select id from t_ids where k='group'))).id;
select pg_temp.expect(pg_temp.fails($$select public.share_threat((select id from t_ids where k='red'), (select id from t_ids where k='group'))$$),
  'TLP:RED cannot be shared');
select pg_temp.expect(pg_temp.fails($$select public.share_threat((select id from t_ids where k='open'), (select id from t_ids where k='group'))$$),
  'revoked report cannot be shared');
select pg_temp.expect(pg_temp.fails($$select public.share_threat((select id from t_ids where k='green'), (select id from t_ids where k='group'))$$),
  'same version cannot be shared twice to one group');
select pg_temp.act_as('c3000000-0000-4000-8000-00000000000a');
select pg_temp.expect(pg_temp.fails($$select public.share_threat((select id from t_ids where k='green'), (select id from t_ids where k='group'))$$),
  'viewer cannot share');

select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect(pg_temp.fails($$select public.get_shared_threat('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='share'))$$),
  'pending organization cannot read the share');
select public.respond_group_invitation('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='group'), true);

-- Org B viewer reads the exact shared version, without the internal note.
select pg_temp.act_as('d2000000-0000-4000-8000-00000000000b');
select pg_temp.expect((select count(*) = 1 from public.list_shared_threats('0b000000-0000-4000-8000-0000000000b5', 100)),
  'Org B feed lists the shared report');
select pg_temp.expect((select (j -> 'version' -> 'content' ->> 'indicatorValue') = 'p5-1.example.test'
                              and not ((j -> 'version' -> 'content') ? 'sourceNote')
                         from (select public.get_shared_threat('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='share')) j) x),
  'shared detail has the indicator but not the internal note');
select pg_temp.expect((select count(*) = 0 from public.threat_reports), 'recipients cannot read publisher report rows directly');
select pg_temp.expect((select count(*) = 0 from public.threat_versions), 'recipients cannot read version rows directly');
select pg_temp.expect((select count(*) = 1 from public.publications), 'recipients can read the shared version''s publication');
select pg_temp.expect((select (public.get_org_publication('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='pub')) ->> 'origin') = 'shared'),
  'recipient gets the publication with its STIX object for verification');
select pg_temp.expect(pg_temp.fails($$select public.share_threat((select id from t_ids where k='green'), (select id from t_ids where k='group'))$$),
  'recipient cannot share the publisher''s report');

-- Org C sees nothing.
select pg_temp.act_as('e1000000-0000-4000-8000-00000000000c');
select pg_temp.expect((select count(*) = 0 from public.list_shared_threats('0c000000-0000-4000-8000-0000000000c5', 100)), 'Org C feed is empty');
select pg_temp.expect(pg_temp.fails($$select public.get_shared_threat('0c000000-0000-4000-8000-0000000000c5', (select id from t_ids where k='share'))$$), 'Org C cannot read the share');
select pg_temp.expect(pg_temp.fails($$select public.get_shared_threat('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='share'))$$), 'Org C cannot use Org B as context');
select pg_temp.expect((select count(*) = 0 from public.publications), 'Org C sees no publications');
select pg_temp.expect((select count(*) = 0 from public.sharing_groups), 'Org C sees no groups');
select pg_temp.expect((select count(*) = 0 from public.organizations where slug in ('p5-test-org-a', 'p5-test-org-b')), 'Org C cannot see other organizations');

-- ---------------------------------------------------------------------------
-- Phase 4: verification records are server-written only and scoped to the requesting org
-- ---------------------------------------------------------------------------
select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect(pg_temp.fails($$select public.ts_record_verification('d1000000-0000-4000-8000-00000000000b', '0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='pub'), 'threatshare', '{"status":"verified","message":"x","verifiedAt":"2026-12-07T12:00:00Z"}')$$),
  'clients cannot record a verification');
select pg_temp.expect(pg_temp.fails($$insert into public.verifications (publication_id, organization_id, source, status, message, verified_at) values ((select id from t_ids where k='pub'), '0b000000-0000-4000-8000-0000000000b5', 'threatshare', 'verified', 'x', now())$$),
  'clients cannot insert verification rows');
select pg_temp.as_service();
select pg_temp.expect(pg_temp.fails($$select public.ts_record_verification('e1000000-0000-4000-8000-00000000000c', '0c000000-0000-4000-8000-0000000000c5', (select id from t_ids where k='pub'), 'threatshare', '{"status":"verified","message":"x","verifiedAt":"2026-12-07T12:00:00Z"}')$$),
  'service cannot record a verification for an organization without access');
select public.ts_record_verification('d1000000-0000-4000-8000-00000000000b', '0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='pub'), 'threatshare',
  '{"status":"verified","message":"matches","stixObjectId":"indicator--00000000-0000-4000-8000-000000000501","tarId":"urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512","tarVersion":1,"checks":{},"verifiedAt":"2026-12-07T12:00:06Z"}');
select pg_temp.act_as('d2000000-0000-4000-8000-00000000000b');
select pg_temp.expect((select count(*) = 1 from public.verifications), 'Org B sees its verification');
select pg_temp.expect(((public.dashboard_summary('0b000000-0000-4000-8000-0000000000b5') ->> 'verifications_passed')::int = 1
                       and (public.dashboard_summary('0b000000-0000-4000-8000-0000000000b5') ->> 'shared_with_us')::int = 1),
  'Org B dashboard counts come from queries');
select pg_temp.act_as('c1000000-0000-4000-8000-00000000000a');
select pg_temp.expect((select count(*) = 0 from public.verifications), 'Org A does not see Org B''s verifications');
select pg_temp.expect(((public.dashboard_summary('0a000000-0000-4000-8000-0000000000a5') ->> 'registered_publications')::int = 1),
  'Org A dashboard counts its registered publication');

-- ---------------------------------------------------------------------------
-- Revocation of access
-- ---------------------------------------------------------------------------
select pg_temp.act_as('c2000000-0000-4000-8000-00000000000a');
select pg_temp.expect(pg_temp.fails($$select public.revoke_share((select id from t_ids where k='share'), '')$$), 'share revocation needs a reason');
select public.revoke_share((select id from t_ids where k='share'), 'Shared by mistake');
select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect(pg_temp.fails($$select public.get_shared_threat('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='share'))$$),
  'revoked share is no longer readable');
select pg_temp.expect((select count(*) = 0 from public.publications), 'revoked share hides the publication');

-- Re-share, then the owner removes Org B: access ends again.
select pg_temp.act_as('c2000000-0000-4000-8000-00000000000a');
insert into t_ids select 'share2', (public.share_threat((select id from t_ids where k='green'), (select id from t_ids where k='group'))).id;
select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect(pg_temp.fails($$select public.remove_group_member('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='group'), '0a000000-0000-4000-8000-0000000000a5')$$),
  'members cannot remove the owner organization');
select pg_temp.act_as('c1000000-0000-4000-8000-00000000000a');
select public.remove_group_member('0a000000-0000-4000-8000-0000000000a5', (select id from t_ids where k='group'), '0b000000-0000-4000-8000-0000000000b5');
select pg_temp.act_as('d1000000-0000-4000-8000-00000000000b');
select pg_temp.expect(pg_temp.fails($$select public.get_shared_threat('0b000000-0000-4000-8000-0000000000b5', (select id from t_ids where k='share2'))$$),
  'removed organization loses access');

-- Append-only tables
select pg_temp.as_owner();
select pg_temp.expect(pg_temp.fails($$update public.verifications set status = 'mismatch'$$), 'verifications are append-only');
select pg_temp.expect(pg_temp.fails($$delete from public.publication_events$$), 'publication events are append-only');

rollback;
