-- =============================================================================
-- Papay Digital Wallet — schema, constraints, indexes, triggers
-- All money values use NUMERIC(18,2) and are stored in IDR.
-- All financial operations are SIMULATIONS. No real money is moved.
-- =============================================================================

create extension if not exists pgcrypto with schema extensions;

-- Private schema for helpers. It is NOT exposed through the Data API.
create schema if not exists private;
revoke all on schema private from public;

-- -----------------------------------------------------------------------------
-- profiles
-- -----------------------------------------------------------------------------
create table if not exists public.profiles (
  id                    uuid primary key references auth.users (id) on delete cascade,
  full_name             text not null check (char_length(trim(full_name)) between 2 and 100),
  email                 text not null check (char_length(email) between 3 and 255),
  phone                 text check (phone is null or phone ~ '^\+?[0-9]{8,16}$'),
  notify_transactions   boolean not null default true,
  notify_promotions     boolean not null default false,
  notify_security       boolean not null default true,
  created_at            timestamptz not null default now(),
  updated_at            timestamptz not null default now()
);
create unique index if not exists profiles_email_lower_idx on public.profiles (lower(email));

-- -----------------------------------------------------------------------------
-- wallets (exactly one per user)
-- -----------------------------------------------------------------------------
create table if not exists public.wallets (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null unique references public.profiles (id) on delete cascade,
  balance     numeric(18,2) not null default 0,
  currency    char(3) not null default 'IDR',
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  constraint wallets_balance_non_negative check (balance >= 0),
  constraint wallets_balance_max check (balance <= 100000000),
  constraint wallets_currency_idr check (currency = 'IDR')
);

-- -----------------------------------------------------------------------------
-- merchants (demo QRIS merchants, referenced by QR payloads)
-- -----------------------------------------------------------------------------
create table if not exists public.merchants (
  id          uuid primary key default gen_random_uuid(),
  code        text not null unique check (code ~ '^[A-Z0-9]{4,20}$'),
  name        text not null,
  category    text not null,
  city        text not null,
  is_active   boolean not null default true,
  created_at  timestamptz not null default now()
);

-- -----------------------------------------------------------------------------
-- transactions (ledger entries, one per wallet movement)
-- -----------------------------------------------------------------------------
create table if not exists public.transactions (
  id                 uuid primary key default gen_random_uuid(),
  wallet_id          uuid not null references public.wallets (id) on delete cascade,
  transaction_code   text not null unique,
  transaction_type   text not null check (transaction_type in ('topup','withdraw','transfer_in','transfer_out','payment')),
  direction          text not null check (direction in ('credit','debit')),
  amount             numeric(18,2) not null check (amount > 0),
  balance_after      numeric(18,2) not null check (balance_after >= 0),
  description        text not null,
  merchant_name      text,
  counterparty_name  text,
  payment_method     text not null,
  status             text not null default 'success' check (status in ('pending','success','failed')),
  reference_id       uuid,
  idempotency_key    text,
  created_at         timestamptz not null default now(),
  constraint transactions_direction_matches_type check (
    (transaction_type in ('topup','transfer_in') and direction = 'credit') or
    (transaction_type in ('withdraw','transfer_out','payment') and direction = 'debit')
  ),
  constraint transactions_idempotency_unique unique (wallet_id, idempotency_key)
);
create index if not exists transactions_wallet_created_idx on public.transactions (wallet_id, created_at desc);
create index if not exists transactions_wallet_type_idx on public.transactions (wallet_id, transaction_type);

-- -----------------------------------------------------------------------------
-- payment_methods (saved by the user, used as top-up / withdraw shortcuts)
-- -----------------------------------------------------------------------------
create table if not exists public.payment_methods (
  id                 uuid primary key default gen_random_uuid(),
  user_id            uuid not null references public.profiles (id) on delete cascade,
  method_type        text not null check (method_type in ('ewallet','bank','virtual_account','card')),
  provider_name      text not null check (char_length(provider_name) between 2 and 50),
  account_reference  text not null check (account_reference ~ '^[0-9]{4,20}$'),  -- cards: last 4 digits only
  created_at         timestamptz not null default now(),
  constraint payment_methods_unique unique (user_id, method_type, provider_name, account_reference)
);
create index if not exists payment_methods_user_idx on public.payment_methods (user_id);

-- -----------------------------------------------------------------------------
-- notifications
-- -----------------------------------------------------------------------------
create table if not exists public.notifications (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles (id) on delete cascade,
  title       text not null,
  message     text not null,
  category    text not null default 'info' check (category in ('info','transaction','security','promo')),
  is_read     boolean not null default false,
  created_at  timestamptz not null default now()
);
create index if not exists notifications_user_created_idx on public.notifications (user_id, created_at desc);
create index if not exists notifications_user_unread_idx on public.notifications (user_id) where not is_read;

-- -----------------------------------------------------------------------------
-- top_up_requests
-- -----------------------------------------------------------------------------
create table if not exists public.top_up_requests (
  id               uuid primary key default gen_random_uuid(),
  user_id          uuid not null references public.profiles (id) on delete cascade,
  amount           numeric(18,2) not null check (amount > 0),
  payment_method   text not null check (payment_method in ('ewallet','bank_transfer','virtual_account')),
  provider_name    text not null,
  status           text not null default 'pending' check (status in ('pending','success','failed')),
  idempotency_key  text not null,
  created_at       timestamptz not null default now(),
  constraint top_up_requests_idempotency_unique unique (user_id, idempotency_key)
);
create index if not exists top_up_requests_user_idx on public.top_up_requests (user_id, created_at desc);

-- -----------------------------------------------------------------------------
-- transfer_requests
-- -----------------------------------------------------------------------------
create table if not exists public.transfer_requests (
  id                   uuid primary key default gen_random_uuid(),
  sender_wallet_id     uuid not null references public.wallets (id) on delete cascade,
  recipient_wallet_id  uuid not null references public.wallets (id) on delete cascade,
  amount               numeric(18,2) not null check (amount > 0),
  note                 text check (note is null or char_length(note) <= 100),
  status               text not null default 'pending' check (status in ('pending','success','failed')),
  idempotency_key      text not null,
  created_at           timestamptz not null default now(),
  constraint transfer_requests_not_self check (sender_wallet_id <> recipient_wallet_id),
  constraint transfer_requests_idempotency_unique unique (sender_wallet_id, idempotency_key)
);
create index if not exists transfer_requests_sender_idx on public.transfer_requests (sender_wallet_id, created_at desc);
create index if not exists transfer_requests_recipient_idx on public.transfer_requests (recipient_wallet_id, created_at desc);

-- =============================================================================
-- Triggers
-- =============================================================================

create or replace function private.touch_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists profiles_touch on public.profiles;
create trigger profiles_touch before update on public.profiles
  for each row execute function private.touch_updated_at();

drop trigger if exists wallets_touch on public.wallets;
create trigger wallets_touch before update on public.wallets
  for each row execute function private.touch_updated_at();

-- Create profile + wallet + welcome notification for every new auth user.
create or replace function private.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_name text;
begin
  v_name := nullif(trim(coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name', '')), '');
  if v_name is null or char_length(v_name) < 2 then
    v_name := split_part(new.email, '@', 1);
  end if;
  if char_length(v_name) < 2 then
    v_name := 'Pengguna Papay';
  end if;

  insert into public.profiles (id, full_name, email)
  values (new.id, left(v_name, 100), lower(new.email));

  insert into public.wallets (user_id) values (new.id);

  insert into public.notifications (user_id, title, message, category)
  values (new.id, 'Selamat datang di Papay',
          'Akun Anda sudah aktif. Lakukan top up untuk mulai bertransaksi.', 'info');
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function private.handle_new_user();

-- Keep profile email in sync when the user changes it through Supabase Auth.
create or replace function private.handle_user_email_change()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.email is distinct from old.email and new.email is not null then
    update public.profiles set email = lower(new.email) where id = new.id;
  end if;
  return new;
end;
$$;

drop trigger if exists on_auth_user_email_changed on auth.users;
create trigger on_auth_user_email_changed after update of email on auth.users
  for each row execute function private.handle_user_email_change();

-- =============================================================================
-- Demo merchants
-- =============================================================================
insert into public.merchants (code, name, category, city) values
  ('KOPISENJA',  'Kopi Senja',            'Kafe',        'Jakarta Selatan'),
  ('WARUNGNUS',  'Warung Nusantara',      'Restoran',    'Bandung'),
  ('MINIKITA',   'Minimarket Kita',       'Ritel',       'Surabaya'),
  ('APOTEKSHT',  'Apotek Sehat Selalu',   'Kesehatan',   'Yogyakarta'),
  ('ELEKMAJU',   'Toko Elektronik Maju',  'Elektronik',  'Jakarta Barat'),
  ('BUKUPINTAR', 'Toko Buku Pintar',      'Buku',        'Semarang')
on conflict (code) do nothing;
