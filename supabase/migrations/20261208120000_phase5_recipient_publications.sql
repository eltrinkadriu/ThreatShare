-- Fix: the recipient policy on publications subqueried report_shares / sharing_group_members,
-- whose own RLS hides share rows from recipients, so recipients never saw shared publications.
-- Evaluate the share check in a SECURITY DEFINER helper instead.

create or replace function private.version_shared_with_me(p_version uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.report_shares s
      join public.sharing_group_members gm on gm.sharing_group_id = s.sharing_group_id
      join public.memberships m on m.organization_id = gm.organization_id
     where s.threat_version_id = p_version and s.revoked_at is null
       and gm.status = 'active'
       and m.user_id = (select auth.uid()) and m.status = 'active');
$$;
revoke all on function private.version_shared_with_me(uuid) from public, anon;
grant execute on function private.version_shared_with_me(uuid) to authenticated;

drop policy publications_select_recipient on public.publications;
create policy publications_select_recipient on public.publications
  for select to authenticated
  using (private.version_shared_with_me(threat_version_id));
