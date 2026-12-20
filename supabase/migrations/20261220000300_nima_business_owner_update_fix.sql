-- NIMA security correction.
-- Apply only AFTER the foundation migration and the timestamped hardening migration.
-- Managers must not be able to change business ownership, approval status, or slug.

begin;

drop policy if exists businesses_update_managers on public.businesses;
drop policy if exists businesses_update_owner_only on public.businesses;

create policy businesses_update_owner_only
on public.businesses
for update
to authenticated
using (owner_user_id = (select auth.uid()))
with check (owner_user_id = (select auth.uid()));

commit;
