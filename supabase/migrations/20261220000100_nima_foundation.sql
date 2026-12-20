-- NIMA foundation schema. All tenant-owned rows carry business_id.
-- RLS is enabled on every public application table.
create extension if not exists pgcrypto;

create type public.business_status as enum ('pending', 'active', 'rejected', 'suspended', 'expired');
create type public.member_role as enum ('owner', 'manager', 'cashier', 'custom');
create type public.loyalty_mode as enum ('stamps', 'points', 'both');
create type public.ledger_kind as enum ('stamp', 'points', 'redeem', 'adjustment', 'reversal');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  preferred_language text not null default 'ar' check (preferred_language in ('ar','en')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.businesses (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name)) between 2 and 160),
  slug text not null unique,
  owner_user_id uuid not null references auth.users(id),
  status public.business_status not null default 'pending',
  contact_email text,
  contact_phone text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.branches (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  name text not null,
  address text,
  is_active boolean not null default true,
  qr_token_hash text not null unique,
  created_at timestamptz not null default now(),
  unique (business_id, name)
);

create table public.business_members (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role public.member_role not null,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  unique (business_id, user_id)
);

-- Automatically establish the owner's tenant membership when a business is created.
create or replace function public.add_business_owner_membership()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.business_members (business_id, user_id, role)
  values (new.id, new.owner_user_id, 'owner');
  return new;
end;
$$;
revoke all on function public.add_business_owner_membership() from public, anon, authenticated;

create trigger business_owner_membership_after_insert
after insert on public.businesses
for each row execute function public.add_business_owner_membership();

create table public.customers (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table public.loyalty_programs (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null unique references public.businesses(id) on delete cascade,
  mode public.loyalty_mode not null,
  stamps_per_reward integer check (stamps_per_reward is null or stamps_per_reward > 0),
  points_per_currency_unit numeric(12,4) check (points_per_currency_unit is null or points_per_currency_unit > 0),
  is_active boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (
    (mode = 'stamps' and stamps_per_reward is not null) or
    (mode = 'points' and points_per_currency_unit is not null) or
    (mode = 'both' and stamps_per_reward is not null and points_per_currency_unit is not null)
  )
);

create table public.customer_cards (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  customer_id uuid not null references public.customers(id) on delete cascade,
  card_number text not null,
  stamps_balance integer not null default 0 check (stamps_balance >= 0),
  points_balance bigint not null default 0 check (points_balance >= 0),
  joined_at timestamptz not null default now(),
  is_active boolean not null default true,
  unique (business_id, customer_id),
  unique (business_id, card_number)
);

create table public.loyalty_ledger (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  branch_id uuid references public.branches(id) on delete set null,
  card_id uuid not null references public.customer_cards(id) on delete cascade,
  actor_user_id uuid references auth.users(id),
  kind public.ledger_kind not null,
  stamps_delta integer not null default 0,
  points_delta bigint not null default 0,
  idempotency_key text not null,
  note text,
  created_at timestamptz not null default now(),
  unique (business_id, idempotency_key)
);

create table public.rewards (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  name text not null,
  description text,
  stamps_cost integer check (stamps_cost is null or stamps_cost > 0),
  points_cost bigint check (points_cost is null or points_cost > 0),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table public.audit_events (
  id uuid primary key default gen_random_uuid(),
  business_id uuid references public.businesses(id) on delete cascade,
  actor_user_id uuid references auth.users(id),
  event_type text not null,
  entity_type text not null,
  entity_id uuid,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index branches_business_id_idx on public.branches(business_id);
create index members_user_business_idx on public.business_members(user_id, business_id) where is_active;
create index cards_business_customer_idx on public.customer_cards(business_id, customer_id);
create index ledger_card_created_idx on public.loyalty_ledger(card_id, created_at desc);
create index audit_business_created_idx on public.audit_events(business_id, created_at desc);

-- Helper is SECURITY INVOKER (default); it cannot bypass row-level security.
create or replace function public.is_business_member(target_business_id uuid)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (
    select 1
    from public.business_members m
    where m.business_id = target_business_id
      and m.user_id = (select auth.uid())
      and m.is_active = true
  );
$$;

create or replace function public.has_business_role(target_business_id uuid, allowed_roles public.member_role[])
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (
    select 1
    from public.business_members m
    where m.business_id = target_business_id
      and m.user_id = (select auth.uid())
      and m.is_active = true
      and m.role = any(allowed_roles)
  );
$$;

alter table public.profiles enable row level security;
alter table public.businesses enable row level security;
alter table public.branches enable row level security;
alter table public.business_members enable row level security;
alter table public.customers enable row level security;
alter table public.loyalty_programs enable row level security;
alter table public.customer_cards enable row level security;
alter table public.loyalty_ledger enable row level security;
alter table public.rewards enable row level security;
alter table public.audit_events enable row level security;

create policy "profiles_select_own" on public.profiles for select to authenticated using (id = (select auth.uid()));
create policy "profiles_insert_own" on public.profiles for insert to authenticated with check (id = (select auth.uid()));
create policy "profiles_update_own" on public.profiles for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));

create policy "businesses_select_member" on public.businesses for select to authenticated
using (owner_user_id = (select auth.uid()) or public.is_business_member(id));
create policy "businesses_insert_owner" on public.businesses for insert to authenticated
with check (owner_user_id = (select auth.uid()));
create policy "businesses_update_managers" on public.businesses for update to authenticated
using (public.has_business_role(id, array['owner','manager']::public.member_role[]))
with check (public.has_business_role(id, array['owner','manager']::public.member_role[]));

create policy "branches_select_member" on public.branches for select to authenticated
using (public.is_business_member(business_id));
create policy "branches_manage_owner_manager" on public.branches for all to authenticated
using (public.has_business_role(business_id, array['owner','manager']::public.member_role[]))
with check (public.has_business_role(business_id, array['owner','manager']::public.member_role[]));

-- Avoid recursive RLS evaluation on business_members: members see their own row;
-- the business owner can see and administer all memberships for that business.
create policy "members_select_self_or_business_owner" on public.business_members for select to authenticated
using (
  user_id = (select auth.uid())
  or exists (
    select 1 from public.businesses b
    where b.id = business_id and b.owner_user_id = (select auth.uid())
  )
);
create policy "members_manage_owner" on public.business_members for all to authenticated
using (
  exists (
    select 1 from public.businesses b
    where b.id = business_id and b.owner_user_id = (select auth.uid())
  )
)
with check (
  exists (
    select 1 from public.businesses b
    where b.id = business_id and b.owner_user_id = (select auth.uid())
  )
);

create policy "customers_select_own" on public.customers for select to authenticated
using (user_id = (select auth.uid()));
create policy "customers_insert_own" on public.customers for insert to authenticated
with check (user_id = (select auth.uid()));

create policy "program_select_member" on public.loyalty_programs for select to authenticated
using (public.is_business_member(business_id));
create policy "program_manage_owner_manager" on public.loyalty_programs for all to authenticated
using (public.has_business_role(business_id, array['owner','manager']::public.member_role[]))
with check (public.has_business_role(business_id, array['owner','manager']::public.member_role[]));

create policy "cards_select_customer_or_member" on public.customer_cards for select to authenticated
using (
  exists (select 1 from public.customers c where c.id = customer_id and c.user_id = (select auth.uid()))
  or public.is_business_member(business_id)
);
create policy "cards_manage_owner_manager" on public.customer_cards for all to authenticated
using (public.has_business_role(business_id, array['owner','manager']::public.member_role[]))
with check (public.has_business_role(business_id, array['owner','manager']::public.member_role[]));

create policy "ledger_select_member_or_customer" on public.loyalty_ledger for select to authenticated
using (
  public.is_business_member(business_id)
  or exists (
    select 1 from public.customer_cards cc
    join public.customers c on c.id = cc.customer_id
    where cc.id = card_id and c.user_id = (select auth.uid())
  )
);
-- No direct INSERT/UPDATE/DELETE policy for the ledger.
-- Ledger writes will be implemented through validated server-side transaction functions.

create policy "rewards_select_member" on public.rewards for select to authenticated
using (public.is_business_member(business_id));
create policy "rewards_manage_owner_manager" on public.rewards for all to authenticated
using (public.has_business_role(business_id, array['owner','manager']::public.member_role[]))
with check (public.has_business_role(business_id, array['owner','manager']::public.member_role[]));

create policy "audit_select_owner_manager" on public.audit_events for select to authenticated
using (business_id is not null and public.has_business_role(business_id, array['owner','manager']::public.member_role[]));
-- Audit events are intentionally append-only and have no client write policy.
