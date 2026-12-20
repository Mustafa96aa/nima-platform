-- NIMA foundation hardening migration.
-- Apply after 20261220000100_nima_foundation.sql.
-- Fixes recursive membership RLS checks and explicitly grants Data API access.

create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

-- These narrowly scoped SECURITY DEFINER helpers read authorization facts only.
-- They are outside exposed schemas, use a fixed search_path, and always bind
-- the lookup to the authenticated caller.
create or replace function private.is_business_member(target_business_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and exists (
      select 1
      from public.business_members m
      where m.business_id = target_business_id
        and m.user_id = (select auth.uid())
        and m.is_active = true
    );
$$;

create or replace function private.has_business_role(
  target_business_id uuid,
  allowed_roles public.member_role[]
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and exists (
      select 1
      from public.business_members m
      where m.business_id = target_business_id
        and m.user_id = (select auth.uid())
        and m.is_active = true
        and m.role = any(allowed_roles)
    );
$$;

create or replace function private.is_business_owner(target_business_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and exists (
      select 1
      from public.businesses b
      where b.id = target_business_id
        and b.owner_user_id = (select auth.uid())
    );
$$;

revoke all on function private.is_business_member(uuid) from public, anon;
revoke all on function private.has_business_role(uuid, public.member_role[]) from public, anon;
revoke all on function private.is_business_owner(uuid) from public, anon;
grant execute on function private.is_business_member(uuid) to authenticated;
grant execute on function private.has_business_role(uuid, public.member_role[]) to authenticated;
grant execute on function private.is_business_owner(uuid) to authenticated;

-- Remove the original SECURITY INVOKER helpers after dropping policies that use them.
drop policy if exists businesses_select_member on public.businesses;
drop policy if exists businesses_update_managers on public.businesses;
drop policy if exists branches_select_member on public.branches;
drop policy if exists branches_manage_owner_manager on public.branches;
drop policy if exists members_select_self_or_business_owner on public.business_members;
drop policy if exists members_manage_owner on public.business_members;
drop policy if exists program_select_member on public.loyalty_programs;
drop policy if exists program_manage_owner_manager on public.loyalty_programs;
drop policy if exists cards_select_customer_or_member on public.customer_cards;
drop policy if exists cards_manage_owner_manager on public.customer_cards;
drop policy if exists ledger_select_member_or_customer on public.loyalty_ledger;
drop policy if exists rewards_select_member on public.rewards;
drop policy if exists rewards_manage_owner_manager on public.rewards;
drop policy if exists audit_select_owner_manager on public.audit_events;

drop function if exists public.is_business_member(uuid);
drop function if exists public.has_business_role(uuid, public.member_role[]);

-- Business policies: membership lookups no longer recurse through business_members RLS.
create policy businesses_select_member on public.businesses
for select to authenticated
using (
  owner_user_id = (select auth.uid())
  or (select private.is_business_member(id))
);

create policy businesses_update_managers on public.businesses
for update to authenticated
using (
  (select private.has_business_role(id, array['owner','manager']::public.member_role[]))
)
with check (
  (select private.has_business_role(id, array['owner','manager']::public.member_role[]))
);

-- Branches
create policy branches_select_member on public.branches
for select to authenticated
using ((select private.is_business_member(business_id)));

create policy branches_manage_owner_manager on public.branches
for all to authenticated
using (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
)
with check (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
);

-- A user sees their own membership row; only the business owner sees/manages all rows.
create policy members_select_self_or_business_owner on public.business_members
for select to authenticated
using (
  user_id = (select auth.uid())
  or (select private.is_business_owner(business_id))
);

create policy members_manage_owner on public.business_members
for all to authenticated
using ((select private.is_business_owner(business_id)))
with check ((select private.is_business_owner(business_id)));

-- Loyalty program
create policy program_select_member on public.loyalty_programs
for select to authenticated
using ((select private.is_business_member(business_id)));

create policy program_manage_owner_manager on public.loyalty_programs
for all to authenticated
using (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
)
with check (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
);

-- Customer cards
create policy cards_select_customer_or_member on public.customer_cards
for select to authenticated
using (
  exists (
    select 1
    from public.customers c
    where c.id = customer_id
      and c.user_id = (select auth.uid())
  )
  or (select private.is_business_member(business_id))
);

create policy cards_manage_owner_manager on public.customer_cards
for all to authenticated
using (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
)
with check (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
);

-- Ledger is append-only from client roles. Writes must go through validated server logic.
create policy ledger_select_member_or_customer on public.loyalty_ledger
for select to authenticated
using (
  (select private.is_business_member(business_id))
  or exists (
    select 1
    from public.customer_cards cc
    join public.customers c on c.id = cc.customer_id
    where cc.id = card_id
      and c.user_id = (select auth.uid())
  )
);

-- Rewards and audit events
create policy rewards_select_member on public.rewards
for select to authenticated
using ((select private.is_business_member(business_id)));

create policy rewards_manage_owner_manager on public.rewards
for all to authenticated
using (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
)
with check (
  (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
);

create policy audit_select_owner_manager on public.audit_events
for select to authenticated
using (
  business_id is not null
  and (select private.has_business_role(business_id, array['owner','manager']::public.member_role[]))
);

-- Explicit grants are required on current Supabase projects: RLS does not grant
-- table access, and newly created public tables are no longer exposed by default.
revoke all on all tables in schema public from anon, authenticated;
grant all on all tables in schema public to service_role;

grant select, insert, update on public.profiles to authenticated;
grant select, insert, update on public.businesses to authenticated;
grant select, insert, update on public.branches to authenticated;
grant select, insert, update on public.business_members to authenticated;
grant select, insert on public.customers to authenticated;
grant select, insert, update on public.loyalty_programs to authenticated;
grant select, insert, update on public.customer_cards to authenticated;
grant select on public.loyalty_ledger to authenticated;
grant select, insert, update on public.rewards to authenticated;
grant select on public.audit_events to authenticated;

grant usage on type public.business_status to authenticated;
grant usage on type public.member_role to authenticated;
grant usage on type public.loyalty_mode to authenticated;
grant usage on type public.ledger_kind to authenticated;
