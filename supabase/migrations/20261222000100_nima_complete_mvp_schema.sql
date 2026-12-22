-- NIMA complete MVP schema extension and integrity hardening.
-- Prerequisites: migrations 001, 002, 003 in timestamp order.
-- This migration is intentionally a single consolidated deliverable. It does not
-- apply itself to any remote Supabase project.

begin;

-- ---------------------------------------------------------------------------
-- A. Foundation integrity and merchant column privileges
-- ---------------------------------------------------------------------------
revoke insert, update on table public.businesses from authenticated;

alter table public.branches
  add constraint branches_business_id_id_key unique (business_id, id);
alter table public.customer_cards
  add constraint customer_cards_business_id_id_key unique (business_id, id);
alter table public.loyalty_ledger
  add constraint loyalty_ledger_card_same_business_fk
  foreign key (business_id, card_id)
  references public.customer_cards (business_id, id) on delete cascade;
alter table public.loyalty_ledger
  add constraint loyalty_ledger_branch_same_business_fk
  foreign key (business_id, branch_id)
  references public.branches (business_id, id) on delete set null (branch_id);
alter table public.rewards
  add constraint rewards_requires_at_least_one_cost
  check (stamps_cost is not null or points_cost is not null);

create or replace function private.enforce_reward_program_mode()
returns trigger language plpgsql security invoker set search_path = '' as $$
declare current_mode public.loyalty_mode;
begin
  select lp.mode into current_mode from public.loyalty_programs lp
  where lp.business_id = new.business_id
  for update;
  if not found then raise exception 'A loyalty program must exist before rewards can be configured'; end if;
  if current_mode = 'stamps' and new.points_cost is not null then
    raise exception 'Points cost is not allowed for a stamps-only program';
  end if;
  if current_mode = 'points' and new.stamps_cost is not null then
    raise exception 'Stamps cost is not allowed for a points-only program';
  end if;
  return new;
end; $$;
create trigger rewards_validate_program_mode
before insert or update of business_id, stamps_cost, points_cost on public.rewards
for each row execute function private.enforce_reward_program_mode();

create or replace function private.prevent_incompatible_loyalty_mode_change()
returns trigger language plpgsql security invoker set search_path = '' as $$
begin
  if new.mode = 'stamps' and exists (select 1 from public.rewards r
      where r.business_id = new.business_id and r.points_cost is not null) then
    raise exception 'Remove points-based reward costs before switching to stamps-only mode';
  end if;
  if new.mode = 'points' and exists (select 1 from public.rewards r
      where r.business_id = new.business_id and r.stamps_cost is not null) then
    raise exception 'Remove stamps-based reward costs before switching to points-only mode';
  end if;
  return new;
end; $$;
create trigger loyalty_program_validate_mode_change
before update of mode on public.loyalty_programs
for each row execute function private.prevent_incompatible_loyalty_mode_change();

-- ---------------------------------------------------------------------------
-- B. Merchant applications and platform administration
-- ---------------------------------------------------------------------------
create table public.merchant_applications (
  id uuid primary key default gen_random_uuid(),
  applicant_user_id uuid not null references auth.users(id) on delete cascade,
  proposed_business_name text not null check (length(trim(proposed_business_name)) between 2 and 160),
  contact_name text not null,
  contact_phone text not null,
  contact_email text,
  business_type text not null,
  address text,
  notes text,
  status text not null default 'pending' check (status in ('pending','under_review','approved','rejected','withdrawn')),
  rejection_reason text,
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  reapply_after timestamptz,
  created_business_id uuid references public.businesses(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((status <> 'rejected') or rejection_reason is not null)
);
create index merchant_applications_applicant_idx on public.merchant_applications(applicant_user_id, created_at desc);
create index merchant_applications_review_idx on public.merchant_applications(status, created_at);

create or replace function private.enforce_merchant_reapply_cooldown()
returns trigger language plpgsql security invoker set search_path = '' as $$
begin
  if tg_op='UPDATE' and new.status='rejected' and old.status is distinct from 'rejected' and new.reapply_after is null then
    new.reapply_after := now() + interval '30 days';
  end if;
  if tg_op='INSERT' and exists (
    select 1 from public.merchant_applications a
    where a.applicant_user_id=new.applicant_user_id and a.status='rejected'
      and a.reapply_after is not null and a.reapply_after > now()
  ) then
    raise exception 'You may reapply after the rejection cooldown has ended';
  end if;
  return new;
end; $$;
create trigger merchant_application_reapply_cooldown
before insert or update of status on public.merchant_applications
for each row execute function private.enforce_merchant_reapply_cooldown();

create table public.platform_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  admin_role text not null check (admin_role in ('super_admin','operations','support','finance','reviewer')),
  is_active boolean not null default true,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

create table public.platform_admin_audit_events (
  id uuid primary key default gen_random_uuid(),
  actor_user_id uuid references auth.users(id),
  action text not null,
  target_type text not null,
  target_id uuid,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index platform_admin_audit_created_idx on public.platform_admin_audit_events(created_at desc);

create or replace function private.is_platform_admin()
returns boolean language sql stable security definer set search_path = '' as $$
  select (select auth.uid()) is not null and exists (
    select 1 from public.platform_admins a
    where a.user_id=(select auth.uid()) and a.is_active=true
  );
$$;
revoke all on function private.is_platform_admin() from public, anon;
grant execute on function private.is_platform_admin() to authenticated;

-- ---------------------------------------------------------------------------
-- C. Employee permissions (role plus explicit per-member grants)
-- ---------------------------------------------------------------------------
create table public.permission_definitions (
  permission_key text primary key,
  description text not null,
  created_at timestamptz not null default now()
);
insert into public.permission_definitions(permission_key, description) values
 ('dashboard.view','View merchant dashboard'),
 ('customers.view','View customers and cards'),
 ('customers.manage','Manage customer records'),
 ('loyalty.issue','Issue stamps or points'),
 ('loyalty.reverse','Reverse an incorrect loyalty transaction'),
 ('rewards.view','View rewards'),
 ('rewards.manage','Create and edit rewards'),
 ('redemptions.create','Redeem rewards'),
 ('branches.view','View branches'),
 ('branches.manage','Manage branches'),
 ('employees.view','View employees'),
 ('employees.manage','Manage employees and permissions'),
 ('program.manage','Manage loyalty program settings'),
 ('campaigns.manage','Manage campaigns'),
 ('geofence.manage','Manage proximity notification rules'),
 ('billing.view','View subscription and invoices'),
 ('support.create','Create support tickets')
on conflict (permission_key) do nothing;

create table public.role_permission_defaults (
  role public.member_role not null,
  permission_key text not null references public.permission_definitions(permission_key) on delete cascade,
  allowed boolean not null,
  primary key (role,permission_key)
);
insert into public.role_permission_defaults(role,permission_key,allowed) values
 ('manager','dashboard.view',true),('manager','customers.view',true),('manager','customers.manage',true),
 ('manager','loyalty.issue',true),('manager','loyalty.reverse',true),('manager','rewards.view',true),
 ('manager','rewards.manage',true),('manager','redemptions.create',true),('manager','branches.view',true),
 ('manager','branches.manage',true),('manager','employees.view',true),('manager','employees.manage',false),
 ('manager','program.manage',true),('manager','campaigns.manage',true),('manager','geofence.manage',true),('manager','billing.view',false),('manager','support.create',true),
 ('cashier','dashboard.view',false),('cashier','customers.view',true),('cashier','customers.manage',false),
 ('cashier','loyalty.issue',true),('cashier','loyalty.reverse',false),('cashier','rewards.view',true),
 ('cashier','rewards.manage',false),('cashier','redemptions.create',true),('cashier','branches.view',true),
 ('cashier','branches.manage',false),('cashier','employees.view',false),('cashier','employees.manage',false),
 ('cashier','program.manage',false),('cashier','campaigns.manage',false),('cashier','geofence.manage',false),('cashier','billing.view',false),('cashier','support.create',true),
 ('custom','dashboard.view',false),('custom','customers.view',false),('custom','customers.manage',false),
 ('custom','loyalty.issue',false),('custom','loyalty.reverse',false),('custom','rewards.view',false),
 ('custom','rewards.manage',false),('custom','redemptions.create',false),('custom','branches.view',false),
 ('custom','branches.manage',false),('custom','employees.view',false),('custom','employees.manage',false),
 ('custom','program.manage',false),('custom','campaigns.manage',false),('custom','geofence.manage',false),('custom','billing.view',false),('custom','support.create',false)
on conflict (role,permission_key) do nothing;

alter table public.business_members add constraint business_members_business_id_id_key unique (business_id, id);

create table public.business_member_permissions (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null,
  member_id uuid not null,
  permission_key text not null references public.permission_definitions(permission_key),
  granted boolean not null,
  granted_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  unique (business_id, member_id, permission_key),
  foreign key (business_id, member_id)
    references public.business_members(business_id, id) on delete cascade
);
create index member_permissions_member_idx on public.business_member_permissions(business_id, member_id);

create or replace function private.has_business_permission(target_business_id uuid, target_permission_key text)
returns boolean language sql stable security definer set search_path = '' as $$
  select (select auth.uid()) is not null and exists (
    select 1 from public.business_members m
    where m.business_id=target_business_id and m.user_id=(select auth.uid()) and m.is_active=true
      and case when m.role='owner' then true else coalesce(
        (select p.granted from public.business_member_permissions p
         where p.business_id=m.business_id and p.member_id=m.id and p.permission_key=target_permission_key),
        (select d.allowed from public.role_permission_defaults d
         where d.role=m.role and d.permission_key=target_permission_key), false)
      end
  );
$$;
revoke all on function private.has_business_permission(uuid,text) from public, anon;
grant execute on function private.has_business_permission(uuid,text) to authenticated;


-- ---------------------------------------------------------------------------
-- D. Reward redemption records
-- ---------------------------------------------------------------------------
alter table public.rewards add constraint rewards_business_id_id_key unique (business_id, id);

create table public.reward_redemptions (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  branch_id uuid,
  card_id uuid not null,
  reward_id uuid not null,
  redeemed_by uuid references auth.users(id),
  status text not null default 'completed' check (status in ('pending','completed','cancelled','reversed')),
  stamps_spent integer not null default 0 check (stamps_spent >= 0),
  points_spent bigint not null default 0 check (points_spent >= 0),
  idempotency_key text not null,
  note text,
  redeemed_at timestamptz not null default now(),
  reversed_at timestamptz,
  unique (business_id, idempotency_key),
  foreign key (business_id, card_id) references public.customer_cards(business_id, id) on delete cascade,
  foreign key (business_id, branch_id) references public.branches(business_id, id) on delete set null (branch_id),
  foreign key (business_id, reward_id) references public.rewards(business_id, id) on delete restrict,
  check (stamps_spent > 0 or points_spent > 0)
);
create index redemptions_card_date_idx on public.reward_redemptions(card_id, redeemed_at desc);
create index redemptions_business_date_idx on public.reward_redemptions(business_id, redeemed_at desc);

-- ---------------------------------------------------------------------------
-- E. Plans, subscriptions, invoices and manual payment verification
-- ---------------------------------------------------------------------------
create table public.subscription_plans (
  id uuid primary key default gen_random_uuid(),
  plan_code text not null unique check (plan_code in ('basic','advanced','business')),
  name text not null,
  monthly_price_usd numeric(10,2) not null check (monthly_price_usd >= 0),
  max_customers integer not null check (max_customers > 0),
  max_employees integer not null check (max_employees > 0),
  max_branches integer,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  check (max_branches is null or max_branches > 0)
);
insert into public.subscription_plans(plan_code,name,monthly_price_usd,max_customers,max_employees,max_branches) values
 ('basic','Basic',10,500,5,null),
 ('advanced','Advanced',17.50,2500,15,null),
 ('business','Business',25,10000,50,null)
on conflict (plan_code) do nothing;

create table public.platform_pricing_settings (
  id smallint primary key default 1 check (id=1),
  merchant_setup_fee_usd numeric(10,2) not null default 20 check (merchant_setup_fee_usd >= 0),
  additional_branch_setup_fee_usd numeric(10,2) not null default 5 check (additional_branch_setup_fee_usd >= 0),
  updated_at timestamptz not null default now()
);
insert into public.platform_pricing_settings(id,merchant_setup_fee_usd,additional_branch_setup_fee_usd)
values (1,20,5) on conflict (id) do nothing;

create table public.business_subscriptions (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  plan_id uuid not null references public.subscription_plans(id),
  status text not null default 'pending' check (status in ('pending','active','past_due','expired','cancelled','suspended')),
  starts_at timestamptz,
  current_period_start date,
  current_period_end date,
  activated_at timestamptz,
  ended_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (current_period_end is null or current_period_start is null or current_period_end >= current_period_start)
);

create unique index business_one_open_subscription_idx on public.business_subscriptions(business_id)
  where status in ('pending','active','past_due','suspended');
alter table public.business_subscriptions add constraint business_subscriptions_business_id_id_key unique (business_id,id);

create table public.business_deletion_requests (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  requested_by uuid not null references auth.users(id),
  reason text,
  status text not null default 'pending' check (status in ('pending','under_review','approved','rejected','cancelled','completed')),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  scheduled_for timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);
create index business_deletion_requests_status_idx on public.business_deletion_requests(status,created_at);

create table public.data_retention_jobs (
  id uuid primary key default gen_random_uuid(),
  business_id uuid references public.businesses(id) on delete set null,
  job_type text not null check (job_type in ('business_export','business_delete','attachment_cleanup','expired_notification_cleanup')),
  status text not null default 'queued' check (status in ('queued','processing','completed','failed','cancelled')),
  scheduled_at timestamptz not null default now(),
  started_at timestamptz,
  completed_at timestamptz,
  details jsonb not null default '{}'::jsonb,
  error_detail text,
  created_at timestamptz not null default now()
);
create index data_retention_jobs_due_idx on public.data_retention_jobs(status,scheduled_at);

create table public.billing_invoices (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  subscription_id uuid,
  invoice_number text not null unique,
  amount_syp numeric(16,2) not null check (amount_syp >= 0),
  reference_amount_usd numeric(10,2),
  exchange_rate numeric(16,4) not null check (exchange_rate > 0),
  currency char(3) not null default 'SYP' check (currency = 'SYP'),
  status text not null default 'unpaid' check (status in ('unpaid','awaiting_review','paid','rejected','void','overdue')),
  period_start date,
  period_end date,
  due_at timestamptz not null,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  check (period_end is null or period_start is null or period_end >= period_start),
  foreign key (business_id,subscription_id) references public.business_subscriptions(business_id,id) on delete set null (subscription_id)
);
alter table public.billing_invoices add constraint billing_invoices_business_id_id_key unique (business_id,id);
create index invoices_business_due_idx on public.billing_invoices(business_id, due_at desc);

create table public.manual_payment_proofs (
  id uuid primary key default gen_random_uuid(),
  invoice_id uuid not null,
  business_id uuid not null references public.businesses(id) on delete cascade,
  provider text not null check (provider in ('sham_cash','paymira','other')),
  sender_reference text,
  amount_syp numeric(16,2) not null check (amount_syp > 0),
  storage_path text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  submitted_by uuid not null references auth.users(id),
  reviewed_by uuid references auth.users(id),
  review_note text,
  submitted_at timestamptz not null default now(),
  reviewed_at timestamptz,
  foreign key (business_id,invoice_id) references public.billing_invoices(business_id,id) on delete cascade
);
create index payment_proofs_invoice_idx on public.manual_payment_proofs(invoice_id, submitted_at desc);

create table public.subscription_reminder_log (
  id uuid primary key default gen_random_uuid(),
  subscription_id uuid not null references public.business_subscriptions(id) on delete cascade,
  business_id uuid not null references public.businesses(id) on delete cascade,
  reminder_kind text not null check (reminder_kind in ('seven_days','two_days','one_day','expiry_day','expired')),
  scheduled_for timestamptz not null,
  sent_at timestamptz,
  status text not null default 'queued' check (status in ('queued','sent','failed','cancelled')),
  unique (subscription_id,reminder_kind,scheduled_for)
);
create index subscription_reminders_due_idx on public.subscription_reminder_log(status,scheduled_for);

-- ---------------------------------------------------------------------------
-- F. Campaigns and quoted/approved campaign charges
-- ---------------------------------------------------------------------------
create table public.campaigns (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  title text not null,
  body text not null,
  image_path text,
  contact_phone text,
  placement text not null check (placement in ('category_sponsored','home_featured','ads_feed','limited_featured')),
  status text not null default 'draft' check (status in ('draft','quoted','awaiting_approval','awaiting_payment','scheduled','active','completed','rejected','cancelled')),
  starts_at timestamptz,
  ends_at timestamptz,
  created_by uuid references auth.users(id),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  check (ends_at is null or starts_at is null or ends_at > starts_at)
);
create index campaigns_business_status_idx on public.campaigns(business_id,status,created_at desc);

alter table public.campaigns add constraint campaigns_business_id_id_key unique (business_id,id);

create table public.campaign_quotes (
  id uuid primary key default gen_random_uuid(),
  campaign_id uuid not null,
  business_id uuid not null references public.businesses(id) on delete cascade,
  amount_syp numeric(16,2) not null check (amount_syp > 0),
  exchange_rate numeric(16,4) not null check (exchange_rate > 0),
  valid_until timestamptz not null,
  status text not null default 'pending' check (status in ('pending','accepted','declined','expired','superseded')),
  issued_by uuid references auth.users(id),
  responded_at timestamptz,
  created_at timestamptz not null default now(),
  foreign key (business_id,campaign_id) references public.campaigns(business_id,id) on delete cascade
);
create index campaign_quotes_business_idx on public.campaign_quotes(business_id,created_at desc);

-- ---------------------------------------------------------------------------
-- G. Consent, proximity rules and notification delivery tracking
-- ---------------------------------------------------------------------------
create table public.customer_notification_consents (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  channel text not null check (channel in ('web_push','email','sms','in_app','geolocation')),
  purpose text not null,
  granted boolean not null,
  policy_version text,
  granted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  unique (customer_id,channel,purpose)
);

create table public.geofence_rules (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  branch_id uuid not null,
  radius_meters integer not null check (radius_meters between 50 and 5000),
  title text not null,
  message text not null,
  is_active boolean not null default false,
  starts_at timestamptz,
  ends_at timestamptz,
  created_at timestamptz not null default now(),
  foreign key (business_id,branch_id) references public.branches(business_id,id) on delete cascade,
  check (ends_at is null or starts_at is null or ends_at > starts_at)
);
create index geofence_rules_branch_idx on public.geofence_rules(branch_id) where is_active;

create table public.geofence_events (
  id uuid primary key default gen_random_uuid(),
  rule_id uuid not null references public.geofence_rules(id) on delete cascade,
  customer_id uuid not null references public.customers(id) on delete cascade,
  event_key text not null,
  occurred_at timestamptz not null default now(),
  notification_job_id uuid,
  status text not null default 'recorded' check (status in ('recorded','queued','sent','suppressed','failed')),
  unique (rule_id,customer_id,event_key)
);
create index geofence_events_customer_idx on public.geofence_events(customer_id,occurred_at desc);

create table public.customer_push_subscriptions (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  endpoint text not null unique,
  p256dh_key text not null,
  auth_key text not null,
  user_agent text,
  is_active boolean not null default true,
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index customer_push_subscriptions_customer_idx
  on public.customer_push_subscriptions(customer_id) where is_active;

create table public.notification_jobs (
  id uuid primary key default gen_random_uuid(),
  business_id uuid references public.businesses(id) on delete cascade,
  customer_id uuid references public.customers(id) on delete cascade,
  notification_type text not null,
  payload jsonb not null default '{}'::jsonb,
  scheduled_at timestamptz not null default now(),
  status text not null default 'queued' check (status in ('queued','processing','sent','failed','cancelled')),
  attempts integer not null default 0 check (attempts >= 0),
  last_error text,
  created_at timestamptz not null default now()
);
create index notification_jobs_due_idx on public.notification_jobs(status,scheduled_at);
alter table public.geofence_events add constraint geofence_events_notification_job_fk
  foreign key (notification_job_id) references public.notification_jobs(id) on delete set null;

create table public.notification_delivery_logs (
  id uuid primary key default gen_random_uuid(),
  job_id uuid references public.notification_jobs(id) on delete set null,
  customer_id uuid references public.customers(id) on delete set null,
  channel text not null,
  provider_message_id text,
  status text not null check (status in ('sent','delivered','failed','opened')),
  error_detail text,
  occurred_at timestamptz not null default now()
);
create index notification_logs_customer_idx on public.notification_delivery_logs(customer_id,occurred_at desc);

-- ---------------------------------------------------------------------------
-- H. Apple Wallet / Google Wallet registrations
-- ---------------------------------------------------------------------------
create table public.wallet_pass_registrations (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  card_id uuid not null,
  wallet_provider text not null check (wallet_provider in ('apple','google')),
  device_library_identifier text,
  pass_type_identifier text,
  serial_number text not null,
  push_token text,
  object_id text,
  is_active boolean not null default true,
  last_updated_at timestamptz,
  created_at timestamptz not null default now(),
  foreign key (business_id,card_id) references public.customer_cards(business_id,id) on delete cascade,
  unique (wallet_provider,serial_number),
  unique (wallet_provider,device_library_identifier,serial_number)
);
create index wallet_pass_card_idx on public.wallet_pass_registrations(card_id) where is_active;

-- ---------------------------------------------------------------------------
-- I. Support tickets, messages and private attachment metadata
-- ---------------------------------------------------------------------------
create table public.support_tickets (
  id uuid primary key default gen_random_uuid(),
  business_id uuid references public.businesses(id) on delete cascade,
  customer_id uuid references public.customers(id) on delete cascade,
  opened_by uuid not null references auth.users(id),
  assigned_admin_id uuid references auth.users(id),
  subject text not null,
  category text not null default 'general',
  priority text not null default 'normal' check (priority in ('low','normal','high','urgent')),
  status text not null default 'open' check (status in ('open','in_progress','waiting_user','resolved','closed')),
  whatsapp_contact text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (business_id is not null or customer_id is not null)
);
create index support_tickets_status_idx on public.support_tickets(status,priority,updated_at desc);
create index support_tickets_business_idx on public.support_tickets(business_id,updated_at desc);

create table public.support_messages (
  id uuid primary key default gen_random_uuid(),
  ticket_id uuid not null references public.support_tickets(id) on delete cascade,
  sender_user_id uuid references auth.users(id),
  sender_is_admin boolean not null default false,
  message text not null,
  created_at timestamptz not null default now()
);
alter table public.support_messages add constraint support_messages_ticket_id_id_key unique (ticket_id,id);
create index support_messages_ticket_idx on public.support_messages(ticket_id,created_at);

create table public.support_attachments (
  id uuid primary key default gen_random_uuid(),
  ticket_id uuid not null references public.support_tickets(id) on delete cascade,
  message_id uuid,
  uploaded_by uuid not null references auth.users(id),
  storage_path text not null,
  file_name text not null,
  mime_type text not null,
  file_size_bytes bigint not null check (file_size_bytes between 1 and 10485760),
  created_at timestamptz not null default now(),
  foreign key (ticket_id,message_id) references public.support_messages(ticket_id,id) on delete cascade
);
create index support_attachments_ticket_idx on public.support_attachments(ticket_id);

-- ---------------------------------------------------------------------------
-- J. Versioned legal documents and recorded consents
-- ---------------------------------------------------------------------------
create table public.legal_document_versions (
  id uuid primary key default gen_random_uuid(),
  document_type text not null check (document_type in ('terms','privacy','merchant_terms','marketing_consent')),
  version text not null,
  language text not null check (language in ('ar','en')),
  content_path text not null,
  content_hash text not null,
  is_current boolean not null default false,
  published_at timestamptz,
  created_at timestamptz not null default now(),
  unique (document_type,version,language)
);
create unique index legal_one_current_per_language_idx
  on public.legal_document_versions(document_type,language) where is_current;

create table public.user_legal_consents (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  document_version_id uuid not null references public.legal_document_versions(id),
  consented boolean not null,
  source text not null default 'web' check (source in ('web','mobile','admin')),
  ip_hash text,
  user_agent text,
  consented_at timestamptz not null default now(),
  unique (user_id,document_version_id)
);
create index legal_consents_user_idx on public.user_legal_consents(user_id,consented_at desc);

-- ---------------------------------------------------------------------------
-- K. Atomic, permission-checked loyalty operations
-- ---------------------------------------------------------------------------
create or replace function public.record_loyalty_transaction(
  p_business_id uuid,
  p_branch_id uuid,
  p_card_id uuid,
  p_kind public.ledger_kind,
  p_stamps_delta integer,
  p_points_delta bigint,
  p_idempotency_key text,
  p_note text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_card public.customer_cards%rowtype;
  v_program public.loyalty_programs%rowtype;
  v_existing public.loyalty_ledger%rowtype;
  v_new_id uuid;
  v_permission text;
begin
  if (select auth.uid()) is null then raise exception 'Authentication required'; end if;
  if p_idempotency_key is null or length(trim(p_idempotency_key)) not between 1 and 200 then
    raise exception 'A valid idempotency key is required';
  end if;
  if p_stamps_delta is null or p_points_delta is null then
    raise exception 'Balance deltas must be supplied';
  end if;
  if p_kind is null or p_kind not in ('stamp','points','adjustment','reversal') then
    raise exception 'Use the reward redemption operation for redeem ledger entries';
  end if;
  if coalesce(p_stamps_delta,0)=0 and coalesce(p_points_delta,0)=0 then
    raise exception 'A loyalty transaction must change a balance';
  end if;
  v_permission := case when p_kind in ('adjustment','reversal') then 'loyalty.reverse' else 'loyalty.issue' end;
  if not (select private.has_business_permission(p_business_id,v_permission)) then
    raise exception 'You do not have permission to perform this loyalty operation';
  end if;

  select * into v_card from public.customer_cards c
  where c.id=p_card_id and c.business_id=p_business_id for update;
  if not found then raise exception 'Customer card not found for this business'; end if;

  select * into v_existing from public.loyalty_ledger l
  where l.business_id=p_business_id and l.idempotency_key=p_idempotency_key;
  if found then
    if v_existing.card_id is distinct from p_card_id or v_existing.kind is distinct from p_kind
       or v_existing.stamps_delta is distinct from p_stamps_delta
       or v_existing.points_delta is distinct from p_points_delta then
      raise exception 'Idempotency key was already used for a different transaction';
    end if;
    return v_existing.id;
  end if;

  select * into v_program from public.loyalty_programs lp where lp.business_id=p_business_id for share;
  if not found or not v_program.is_active then raise exception 'The loyalty program is not active'; end if;
  if v_program.mode='stamps' and coalesce(p_points_delta,0)<>0 then raise exception 'Points are disabled for this program'; end if;
  if v_program.mode='points' and coalesce(p_stamps_delta,0)<>0 then raise exception 'Stamps are disabled for this program'; end if;
  if p_kind='stamp' and (p_stamps_delta<=0 or p_points_delta<>0) then raise exception 'Invalid stamp transaction'; end if;
  if p_kind='points' and (p_points_delta<=0 or p_stamps_delta<>0) then raise exception 'Invalid points transaction'; end if;
  if p_branch_id is not null and not exists (
    select 1 from public.branches b where b.id=p_branch_id and b.business_id=p_business_id and b.is_active
  ) then raise exception 'Branch is invalid or inactive'; end if;
  if v_card.stamps_balance + p_stamps_delta < 0 or v_card.points_balance + p_points_delta < 0 then
    raise exception 'Insufficient loyalty balance';
  end if;

  insert into public.loyalty_ledger(business_id,branch_id,card_id,actor_user_id,kind,stamps_delta,points_delta,idempotency_key,note)
  values (p_business_id,p_branch_id,p_card_id,(select auth.uid()),p_kind,p_stamps_delta,p_points_delta,p_idempotency_key,p_note)
  on conflict (business_id,idempotency_key) do nothing returning id into v_new_id;
  if v_new_id is null then
    select * into v_existing from public.loyalty_ledger l
    where l.business_id=p_business_id and l.idempotency_key=p_idempotency_key;
    if v_existing.card_id is distinct from p_card_id or v_existing.kind is distinct from p_kind
       or v_existing.stamps_delta is distinct from p_stamps_delta
       or v_existing.points_delta is distinct from p_points_delta then
      raise exception 'Idempotency key was already used for a different transaction';
    end if;
    return v_existing.id;
  end if;

  update public.customer_cards set
    stamps_balance=stamps_balance+p_stamps_delta,
    points_balance=points_balance+p_points_delta
  where id=p_card_id and business_id=p_business_id;
  return v_new_id;
end;
$$;
revoke all on function public.record_loyalty_transaction(uuid,uuid,uuid,public.ledger_kind,integer,bigint,text,text) from public, anon;
grant execute on function public.record_loyalty_transaction(uuid,uuid,uuid,public.ledger_kind,integer,bigint,text,text) to authenticated;

create or replace function public.redeem_loyalty_reward(
  p_business_id uuid,
  p_branch_id uuid,
  p_card_id uuid,
  p_reward_id uuid,
  p_idempotency_key text,
  p_note text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_card public.customer_cards%rowtype;
  v_reward public.rewards%rowtype;
  v_program public.loyalty_programs%rowtype;
  v_existing public.reward_redemptions%rowtype;
  v_new_id uuid;
  v_stamps integer;
  v_points bigint;
begin
  if (select auth.uid()) is null then raise exception 'Authentication required'; end if;
  if p_idempotency_key is null or length(trim(p_idempotency_key)) not between 1 and 200 then
    raise exception 'A valid idempotency key is required';
  end if;
  if not (select private.has_business_permission(p_business_id,'redemptions.create')) then
    raise exception 'You do not have permission to redeem rewards';
  end if;

  select * into v_card from public.customer_cards c
  where c.id=p_card_id and c.business_id=p_business_id for update;
  if not found then raise exception 'Customer card not found for this business'; end if;

  select * into v_existing from public.reward_redemptions r
  where r.business_id=p_business_id and r.idempotency_key=p_idempotency_key;
  if found then
    if v_existing.card_id is distinct from p_card_id or v_existing.reward_id is distinct from p_reward_id then
      raise exception 'Idempotency key was already used for a different redemption';
    end if;
    return v_existing.id;
  end if;

  select * into v_program from public.loyalty_programs lp where lp.business_id=p_business_id for share;
  if not found or not v_program.is_active then raise exception 'The loyalty program is not active'; end if;
  select * into v_reward from public.rewards r
  where r.id=p_reward_id and r.business_id=p_business_id and r.is_active;
  if not found then raise exception 'Reward not found or inactive'; end if;
  if v_program.mode='stamps' and v_reward.points_cost is not null then raise exception 'Reward is incompatible with stamps-only mode'; end if;
  if v_program.mode='points' and v_reward.stamps_cost is not null then raise exception 'Reward is incompatible with points-only mode'; end if;
  v_stamps := coalesce(v_reward.stamps_cost,0);
  v_points := coalesce(v_reward.points_cost,0);
  if v_stamps=0 and v_points=0 then raise exception 'Reward has no redemption cost'; end if;
  if v_card.stamps_balance < v_stamps or v_card.points_balance < v_points then
    raise exception 'Insufficient loyalty balance';
  end if;
  if p_branch_id is not null and not exists (
    select 1 from public.branches b where b.id=p_branch_id and b.business_id=p_business_id and b.is_active
  ) then raise exception 'Branch is invalid or inactive'; end if;

  insert into public.reward_redemptions(business_id,branch_id,card_id,reward_id,redeemed_by,status,stamps_spent,points_spent,idempotency_key,note)
  values (p_business_id,p_branch_id,p_card_id,p_reward_id,(select auth.uid()),'completed',v_stamps,v_points,p_idempotency_key,p_note)
  on conflict (business_id,idempotency_key) do nothing returning id into v_new_id;
  if v_new_id is null then
    select * into v_existing from public.reward_redemptions r
    where r.business_id=p_business_id and r.idempotency_key=p_idempotency_key;
    if v_existing.card_id is distinct from p_card_id or v_existing.reward_id is distinct from p_reward_id then
      raise exception 'Idempotency key was already used for a different redemption';
    end if;
    return v_existing.id;
  end if;

  update public.customer_cards set
    stamps_balance=stamps_balance-v_stamps,
    points_balance=points_balance-v_points
  where id=p_card_id and business_id=p_business_id;

  insert into public.loyalty_ledger(business_id,branch_id,card_id,actor_user_id,kind,stamps_delta,points_delta,idempotency_key,note)
  values (p_business_id,p_branch_id,p_card_id,(select auth.uid()),'redeem',-v_stamps,-v_points,
          'redemption:'||p_idempotency_key,p_note);
  return v_new_id;
end;
$$;
revoke all on function public.redeem_loyalty_reward(uuid,uuid,uuid,uuid,text,text) from public, anon;
grant execute on function public.redeem_loyalty_reward(uuid,uuid,uuid,uuid,text,text) to authenticated;

-- ---------------------------------------------------------------------------
-- L. Enable RLS and establish explicit access boundaries
-- Administrative and background writes are performed by trusted server code.
-- ---------------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array[
    'merchant_applications','platform_admins','platform_admin_audit_events','permission_definitions',
    'business_member_permissions','role_permission_defaults','reward_redemptions','subscription_plans',
    'business_subscriptions','platform_pricing_settings','business_deletion_requests','data_retention_jobs','billing_invoices','manual_payment_proofs','subscription_reminder_log',
    'campaigns','campaign_quotes','customer_notification_consents',
    'geofence_rules','geofence_events','customer_push_subscriptions','notification_jobs','notification_delivery_logs',
    'wallet_pass_registrations','support_tickets','support_messages',
    'support_attachments','legal_document_versions','user_legal_consents'
  ] loop
    execute format('alter table public.%I enable row level security', t);
  end loop;
end $$;

-- Applicant-owned application records.
create policy merchant_applications_select_own on public.merchant_applications
for select to authenticated using (applicant_user_id = (select auth.uid()));
create policy merchant_applications_insert_own on public.merchant_applications
for insert to authenticated with check (applicant_user_id = (select auth.uid()));
create policy merchant_applications_update_own_pending on public.merchant_applications
for update to authenticated using (applicant_user_id = (select auth.uid()) and status in ('pending','withdrawn'))
with check (applicant_user_id = (select auth.uid()) and status in ('pending','withdrawn'));

-- Apply employee permission overrides to the relevant merchant operations.
drop policy if exists branches_manage_owner_manager on public.branches;
create policy branches_manage_owner_manager on public.branches
for all to authenticated using ((select private.has_business_permission(business_id,'branches.manage')))
with check ((select private.has_business_permission(business_id,'branches.manage')));

drop policy if exists program_manage_owner_manager on public.loyalty_programs;
create policy program_manage_owner_manager on public.loyalty_programs
for all to authenticated using ((select private.has_business_permission(business_id,'program.manage')))
with check ((select private.has_business_permission(business_id,'program.manage')));

drop policy if exists rewards_manage_owner_manager on public.rewards;
create policy rewards_manage_owner_manager on public.rewards
for all to authenticated using ((select private.has_business_permission(business_id,'rewards.manage')))
with check ((select private.has_business_permission(business_id,'rewards.manage')));

-- Employee permission assignments are visible/manageable by business owner only.
create policy permission_definitions_select_authenticated on public.permission_definitions
for select to authenticated using (true);
create policy role_permission_defaults_select_authenticated on public.role_permission_defaults
for select to authenticated using (true);
create policy member_permissions_select_owner on public.business_member_permissions
for select to authenticated using ((select private.is_business_owner(business_id)));
create policy member_permissions_manage_owner on public.business_member_permissions
for all to authenticated using ((select private.is_business_owner(business_id)))
with check ((select private.is_business_owner(business_id)));

create policy redemptions_select_customer_or_member on public.reward_redemptions
for select to authenticated using (
  (select private.is_business_member(business_id)) or exists (
    select 1 from public.customer_cards cc join public.customers c on c.id=cc.customer_id
    where cc.id=card_id and c.user_id=(select auth.uid())
  )
);

-- Plans are readable to signed-in users; subscription and billing details to tenant members.
create policy plans_select_authenticated on public.subscription_plans
for select to authenticated using (is_active);
create policy pricing_settings_select_authenticated on public.platform_pricing_settings
for select to authenticated using (true);
create policy subscriptions_select_member on public.business_subscriptions
for select to authenticated using ((select private.has_business_permission(business_id,'billing.view')));
create policy business_deletion_select_owner on public.business_deletion_requests
for select to authenticated using ((select private.is_business_owner(business_id)));
create policy business_deletion_insert_owner on public.business_deletion_requests
for insert to authenticated with check (requested_by=(select auth.uid()) and (select private.is_business_owner(business_id)));
create policy invoices_select_member on public.billing_invoices
for select to authenticated using ((select private.has_business_permission(business_id,'billing.view')));
create policy payment_proofs_select_member on public.manual_payment_proofs
for select to authenticated using ((select private.has_business_permission(business_id,'billing.view')));
create policy payment_proofs_insert_member on public.manual_payment_proofs
for insert to authenticated with check (
  submitted_by=(select auth.uid()) and (select private.has_business_role(business_id,array['owner']::public.member_role[]))
);

create policy campaigns_select_member on public.campaigns
for select to authenticated using ((select private.is_business_member(business_id)));
create policy campaigns_manage_owner_manager on public.campaigns
for all to authenticated using ((select private.has_business_permission(business_id,'campaigns.manage')))
with check ((select private.has_business_permission(business_id,'campaigns.manage')));
create policy campaign_quotes_select_member on public.campaign_quotes
for select to authenticated using ((select private.has_business_permission(business_id,'campaigns.manage')));

-- Customers can manage their own channel and location consent records.
create policy notification_consents_select_own on public.customer_notification_consents
for select to authenticated using (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())));
create policy notification_consents_insert_own on public.customer_notification_consents
for insert to authenticated with check (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())));
create policy notification_consents_update_own on public.customer_notification_consents
for update to authenticated using (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())))
with check (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())));

create policy customer_push_select_own on public.customer_push_subscriptions
for select to authenticated using (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())));
create policy customer_push_insert_own on public.customer_push_subscriptions
for insert to authenticated with check (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())));
create policy customer_push_update_own on public.customer_push_subscriptions
for update to authenticated using (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())))
with check (exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())));

create policy geofence_rules_select_member on public.geofence_rules
for select to authenticated using ((select private.is_business_member(business_id)));
create policy geofence_rules_manage_owner_manager on public.geofence_rules
for all to authenticated using ((select private.has_business_permission(business_id,'geofence.manage')))
with check ((select private.has_business_permission(business_id,'geofence.manage')));

create policy wallet_pass_select_customer_or_member on public.wallet_pass_registrations
for select to authenticated using (
  (select private.is_business_member(business_id)) or exists (
    select 1 from public.customer_cards cc join public.customers c on c.id=cc.customer_id
    where cc.id=card_id and c.user_id=(select auth.uid())
  )
);

-- Ticket access is restricted to its opener, the associated tenant, or an admin.
create policy support_tickets_select_participant on public.support_tickets
for select to authenticated using (
  opened_by=(select auth.uid())
  or (business_id is not null and (select private.is_business_member(business_id)))
  or (customer_id is not null and exists (select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())))
  or (select private.is_platform_admin())
);
create policy support_tickets_insert_own on public.support_tickets
for insert to authenticated with check (opened_by=(select auth.uid()) and (
  (business_id is not null and (select private.is_business_member(business_id)) and customer_id is null)
  or (business_id is null and customer_id is not null and exists(select 1 from public.customers c where c.id=customer_id and c.user_id=(select auth.uid())))
));
create policy support_messages_select_participant on public.support_messages
for select to authenticated using (exists (select 1 from public.support_tickets t where t.id=ticket_id and (
  t.opened_by=(select auth.uid()) or (t.business_id is not null and (select private.is_business_member(t.business_id)))
  or (t.customer_id is not null and exists(select 1 from public.customers c where c.id=t.customer_id and c.user_id=(select auth.uid())))
  or (select private.is_platform_admin())
)));
create policy support_messages_insert_participant on public.support_messages
for insert to authenticated with check (sender_user_id=(select auth.uid()) and sender_is_admin=false and exists (
  select 1 from public.support_tickets t where t.id=ticket_id and (
    t.opened_by=(select auth.uid()) or (t.business_id is not null and (select private.is_business_member(t.business_id)))
    or (t.customer_id is not null and exists(select 1 from public.customers c where c.id=t.customer_id and c.user_id=(select auth.uid())))
    or (select private.is_platform_admin())
  )
));
create policy support_attachments_select_participant on public.support_attachments
for select to authenticated using (exists (select 1 from public.support_tickets t where t.id=ticket_id and (
  t.opened_by=(select auth.uid()) or (t.business_id is not null and (select private.is_business_member(t.business_id)))
  or (t.customer_id is not null and exists(select 1 from public.customers c where c.id=t.customer_id and c.user_id=(select auth.uid())))
  or (select private.is_platform_admin())
)));
create policy support_attachments_insert_participant on public.support_attachments
for insert to authenticated with check (uploaded_by=(select auth.uid()) and exists (
  select 1 from public.support_tickets t where t.id=ticket_id and (
    t.opened_by=(select auth.uid()) or (t.business_id is not null and (select private.is_business_member(t.business_id)))
    or (t.customer_id is not null and exists(select 1 from public.customers c where c.id=t.customer_id and c.user_id=(select auth.uid())))
    or (select private.is_platform_admin())
  )
));

create policy legal_versions_select_current on public.legal_document_versions
for select to authenticated using (is_current);
create policy legal_consents_select_own on public.user_legal_consents
for select to authenticated using (user_id=(select auth.uid()));
create policy legal_consents_insert_own on public.user_legal_consents
for insert to authenticated with check (user_id=(select auth.uid()));

-- Internal admin tables have no authenticated client policies. Only service_role
-- may access them; RLS remains enabled as defense in depth.

-- Explicit table grants: RLS still determines which rows can be read/written.
revoke all on all tables in schema public from anon, authenticated;
grant all on all tables in schema public to service_role;

grant select, insert, update on public.profiles to authenticated;
grant select on public.businesses to authenticated;
grant insert (name, slug, owner_user_id, contact_email, contact_phone) on public.businesses to authenticated;
grant update (name, slug, contact_email, contact_phone) on public.businesses to authenticated;
grant select, insert, update on public.branches to authenticated;
grant select, insert, update on public.business_members to authenticated;
grant select, insert on public.customers to authenticated;
grant select, insert, update on public.loyalty_programs to authenticated;
grant select on public.customer_cards to authenticated;
grant select on public.loyalty_ledger to authenticated;
grant select, insert, update on public.rewards to authenticated;
grant select on public.audit_events to authenticated;

grant select, insert on public.merchant_applications to authenticated;
revoke update on public.merchant_applications from authenticated;
grant update (status) on public.merchant_applications to authenticated;
grant select on public.permission_definitions to authenticated;
grant select on public.role_permission_defaults to authenticated;
grant select, insert, update, delete on public.business_member_permissions to authenticated;
grant select on public.reward_redemptions to authenticated;
grant select on public.subscription_plans to authenticated;
grant select on public.platform_pricing_settings to authenticated;
grant select on public.business_subscriptions to authenticated;
grant select, insert on public.business_deletion_requests to authenticated;
grant select on public.billing_invoices to authenticated;
grant select, insert on public.manual_payment_proofs to authenticated;
grant select, insert, update on public.campaigns to authenticated;
grant select on public.campaign_quotes to authenticated;
grant select, insert, update on public.customer_notification_consents to authenticated;
grant select, insert, update on public.geofence_rules to authenticated;
grant select, insert, update on public.customer_push_subscriptions to authenticated;
revoke select on public.wallet_pass_registrations from authenticated;
grant select (id,business_id,card_id,wallet_provider,object_id,is_active,last_updated_at,created_at)
  on public.wallet_pass_registrations to authenticated;
grant select, insert on public.support_tickets to authenticated;
grant select, insert on public.support_messages to authenticated;
grant select, insert on public.support_attachments to authenticated;
grant select on public.legal_document_versions to authenticated;
grant select, insert on public.user_legal_consents to authenticated;

grant usage on type public.business_status to authenticated;
grant usage on type public.member_role to authenticated;
grant usage on type public.loyalty_mode to authenticated;
grant usage on type public.ledger_kind to authenticated;

commit;
