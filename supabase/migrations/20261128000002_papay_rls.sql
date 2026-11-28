-- =============================================================================
-- Papay — Row Level Security and table privileges
--
-- Principle: the browser (anon / authenticated roles) can only READ its own
-- rows. It can never INSERT/UPDATE/DELETE wallets, transactions, top-up or
-- transfer rows. Those are written exclusively by SECURITY DEFINER functions
-- (see 0003) that validate the caller and run atomically.
-- =============================================================================

alter table public.profiles          enable row level security;
alter table public.wallets           enable row level security;
alter table public.merchants         enable row level security;
alter table public.transactions      enable row level security;
alter table public.payment_methods   enable row level security;
alter table public.notifications     enable row level security;
alter table public.top_up_requests   enable row level security;
alter table public.transfer_requests enable row level security;

-- Defence in depth: strip the default Data API grants, then add back only
-- what the frontend actually needs. RLS still applies on top of these.
revoke all on public.profiles, public.wallets, public.merchants, public.transactions,
              public.payment_methods, public.notifications, public.top_up_requests,
              public.transfer_requests
  from anon, authenticated;

grant select on public.profiles, public.wallets, public.merchants, public.transactions,
                public.payment_methods, public.notifications, public.top_up_requests,
                public.transfer_requests
  to authenticated;

-- Only these profile columns are user-editable (never id / email / timestamps).
grant update (full_name, phone, notify_transactions, notify_promotions, notify_security)
  on public.profiles to authenticated;

-- Payment methods are fully user-managed (insert + delete; no update).
grant insert (method_type, provider_name, account_reference, user_id), delete
  on public.payment_methods to authenticated;

-- Notifications: user may mark as read and delete, nothing else.
grant update (is_read), delete on public.notifications to authenticated;

-- ---------------------------------------------------------------------------
-- profiles
-- ---------------------------------------------------------------------------
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own" on public.profiles
  for select to authenticated using (id = (select auth.uid()));

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles
  for update to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- wallets: read-only for the owner. No update policy exists, so balances can
-- not be modified from the frontend even if a grant were added by mistake.
-- ---------------------------------------------------------------------------
drop policy if exists "wallets_select_own" on public.wallets;
create policy "wallets_select_own" on public.wallets
  for select to authenticated using (user_id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- merchants: any signed-in user can read active demo merchants.
-- ---------------------------------------------------------------------------
drop policy if exists "merchants_select_active" on public.merchants;
create policy "merchants_select_active" on public.merchants
  for select to authenticated using (is_active);

-- ---------------------------------------------------------------------------
-- transactions: owner of the wallet can read; nobody can write directly.
-- ---------------------------------------------------------------------------
drop policy if exists "transactions_select_own" on public.transactions;
create policy "transactions_select_own" on public.transactions
  for select to authenticated using (
    wallet_id in (select w.id from public.wallets w where w.user_id = (select auth.uid()))
  );

-- ---------------------------------------------------------------------------
-- payment_methods
-- ---------------------------------------------------------------------------
drop policy if exists "payment_methods_select_own" on public.payment_methods;
create policy "payment_methods_select_own" on public.payment_methods
  for select to authenticated using (user_id = (select auth.uid()));

drop policy if exists "payment_methods_insert_own" on public.payment_methods;
create policy "payment_methods_insert_own" on public.payment_methods
  for insert to authenticated with check (user_id = (select auth.uid()));

drop policy if exists "payment_methods_delete_own" on public.payment_methods;
create policy "payment_methods_delete_own" on public.payment_methods
  for delete to authenticated using (user_id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- notifications
-- ---------------------------------------------------------------------------
drop policy if exists "notifications_select_own" on public.notifications;
create policy "notifications_select_own" on public.notifications
  for select to authenticated using (user_id = (select auth.uid()));

drop policy if exists "notifications_update_own" on public.notifications;
create policy "notifications_update_own" on public.notifications
  for update to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));

drop policy if exists "notifications_delete_own" on public.notifications;
create policy "notifications_delete_own" on public.notifications
  for delete to authenticated using (user_id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- top_up_requests: read own
-- ---------------------------------------------------------------------------
drop policy if exists "top_up_requests_select_own" on public.top_up_requests;
create policy "top_up_requests_select_own" on public.top_up_requests
  for select to authenticated using (user_id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- transfer_requests: sender or recipient can read
-- ---------------------------------------------------------------------------
drop policy if exists "transfer_requests_select_party" on public.transfer_requests;
create policy "transfer_requests_select_party" on public.transfer_requests
  for select to authenticated using (
    sender_wallet_id in (select w.id from public.wallets w where w.user_id = (select auth.uid()))
    or recipient_wallet_id in (select w.id from public.wallets w where w.user_id = (select auth.uid()))
  );
