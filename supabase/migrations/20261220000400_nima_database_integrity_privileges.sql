-- NIMA database integrity and merchant privilege correction.
-- Must run after:
-- 20261220000100_nima_foundation.sql
-- 20261220000200_nima_foundation_hardening.sql
-- 20261220000300_nima_business_owner_update_fix.sql

begin;

-- 1) Prevent a merchant from approving or suspending their own business.
-- Column-level privileges replace the broad table-level INSERT/UPDATE grants.
revoke insert, update on table public.businesses from authenticated;

grant insert (name, slug, owner_user_id, contact_email, contact_phone)
on table public.businesses to authenticated;

grant update (name, slug, contact_email, contact_phone)
on table public.businesses to authenticated;

-- The existing businesses_insert_owner RLS policy still requires
-- owner_user_id = auth.uid(). status therefore uses its database default
-- ('pending') and can only be changed by trusted administrative/server code.

-- 2) Enforce tenant consistency for branch/card references in the ledger.
alter table public.branches
  add constraint branches_business_id_id_key unique (business_id, id);

alter table public.customer_cards
  add constraint customer_cards_business_id_id_key unique (business_id, id);

alter table public.loyalty_ledger
  add constraint loyalty_ledger_card_same_business_fk
  foreign key (business_id, card_id)
  references public.customer_cards (business_id, id)
  on delete cascade;

alter table public.loyalty_ledger
  add constraint loyalty_ledger_branch_same_business_fk
  foreign key (business_id, branch_id)
  references public.branches (business_id, id)
  on delete set null (branch_id);

-- 3) A reward must have a real redemption cost.
alter table public.rewards
  add constraint rewards_requires_at_least_one_cost
  check (stamps_cost is not null or points_cost is not null);

-- 4) Reward costs must be compatible with the business loyalty mode.
create or replace function private.enforce_reward_program_mode()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
declare
  current_mode public.loyalty_mode;
begin
  select lp.mode
    into current_mode
  from public.loyalty_programs lp
  where lp.business_id = new.business_id;

  if not found then
    raise exception 'A loyalty program must exist before rewards can be configured';
  end if;

  if current_mode = 'stamps' and new.points_cost is not null then
    raise exception 'Points cost is not allowed for a stamps-only program';
  end if;

  if current_mode = 'points' and new.stamps_cost is not null then
    raise exception 'Stamps cost is not allowed for a points-only program';
  end if;

  if new.stamps_cost is null and new.points_cost is null then
    raise exception 'A reward must require stamps, points, or both';
  end if;

  return new;
end;
$$;

create trigger rewards_validate_program_mode
before insert or update of business_id, stamps_cost, points_cost
on public.rewards
for each row
execute function private.enforce_reward_program_mode();

create or replace function private.prevent_incompatible_loyalty_mode_change()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if new.mode = 'stamps' and exists (
    select 1 from public.rewards r
    where r.business_id = new.business_id and r.points_cost is not null
  ) then
    raise exception 'Remove points-based reward costs before switching to stamps-only mode';
  end if;

  if new.mode = 'points' and exists (
    select 1 from public.rewards r
    where r.business_id = new.business_id and r.stamps_cost is not null
  ) then
    raise exception 'Remove stamps-based reward costs before switching to points-only mode';
  end if;

  return new;
end;
$$;

create trigger loyalty_program_validate_mode_change
before update of mode
on public.loyalty_programs
for each row
execute function private.prevent_incompatible_loyalty_mode_change();

commit;
