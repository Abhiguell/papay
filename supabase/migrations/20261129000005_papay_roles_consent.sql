-- =============================================================================
-- Papay — account roles, account status, simulation consent, audit log,
-- and admin read-only functions.
--
-- Add-only migration: no table is dropped or rebuilt, and every existing
-- profile keeps its data (new columns get safe defaults: role 'user',
-- status 'active', consent false).
--
-- Trust model
--   * role / account_status are NOT user-editable: they are left out of the
--     column-level UPDATE grant and a trigger blocks changes made through the
--     API roles. Only the database owner (SQL editor) or service_role changes
--     them, e.g. with private.set_user_role(...).
--   * Admins get NO extra RLS access to other users' wallets, transactions,
--     payment methods or notifications. They see other users only through
--     the SECURITY DEFINER functions below, which check the role server-side
--     and return safe profile fields and aggregate counts only.
--   * Consent changes go through set_simulation_consent(), which records the
--     timestamp and writes an audit entry.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- profiles: new columns
-- -----------------------------------------------------------------------------
alter table public.profiles
  add column if not exists role                  text not null default 'user',
  add column if not exists account_status        text not null default 'active',
  add column if not exists simulation_consent    boolean not null default false,
  add column if not exists simulation_consent_at timestamptz;

alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('admin', 'user'));

alter table public.profiles drop constraint if exists profiles_account_status_check;
alter table public.profiles add constraint profiles_account_status_check
  check (account_status in ('active', 'suspended'));

-- An admin can never be a simulation target, so an admin row cannot hold consent.
alter table public.profiles drop constraint if exists profiles_admin_no_consent;
alter table public.profiles add constraint profiles_admin_no_consent
  check (role = 'user' or simulation_consent = false);

create index if not exists profiles_role_idx on public.profiles (role);
create index if not exists profiles_simulation_eligible_idx on public.profiles (id)
  where role = 'user' and account_status = 'active' and simulation_consent;

-- Defence in depth: even if a future grant accidentally exposed these columns,
-- API roles still cannot change role or account status.
create or replace function private.protect_profile_privileged_columns()
returns trigger language plpgsql set search_path = '' as $$
begin
  if current_user in ('anon', 'authenticated')
     and (new.role is distinct from old.role or new.account_status is distinct from old.account_status) then
    raise exception 'Role dan status akun tidak dapat diubah dari aplikasi.' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists profiles_protect_privileged on public.profiles;
create trigger profiles_protect_privileged before update on public.profiles
  for each row execute function private.protect_profile_privileged_columns();

-- -----------------------------------------------------------------------------
-- audit_log: append-only record of privileged / security-relevant actions.
-- Written only by SECURITY DEFINER functions; readable only by admins.
-- -----------------------------------------------------------------------------
create table if not exists public.audit_log (
  id          bigint generated always as identity primary key,
  actor_id    uuid references public.profiles (id) on delete set null,
  action      text not null check (action ~ '^[a-z][a-z0-9_.]{2,63}$'),
  target_id   uuid,
  details     jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now()
);
create index if not exists audit_log_created_idx on public.audit_log (created_at desc);
create index if not exists audit_log_actor_idx on public.audit_log (actor_id, created_at desc);

alter table public.audit_log enable row level security;
revoke all on public.audit_log from anon, authenticated;

create or replace function private.audit(p_action text, p_target uuid default null, p_details jsonb default '{}'::jsonb)
returns void language sql security definer set search_path = '' as $$
  insert into public.audit_log (actor_id, action, target_id, details)
  values (auth.uid(), p_action, p_target, coalesce(p_details, '{}'::jsonb));
$$;

-- -----------------------------------------------------------------------------
-- Role helpers (private schema: not reachable through the Data API)
-- -----------------------------------------------------------------------------
create or replace function private.is_admin(p_uid uuid default auth.uid())
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.profiles p
     where p.id = p_uid and p.role = 'admin' and p.account_status = 'active'
  );
$$;

create or replace function private.require_admin()
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
begin
  if not private.is_admin(v_uid) then
    raise exception 'Akses ditolak. Halaman ini khusus admin.' using errcode = '42501';
  end if;
  return v_uid;
end;
$$;

-- Single source of truth for "may this user be targeted by a simulation".
-- Used by the Security Lab gateway (phase 4); defined here with the columns.
create or replace function private.is_simulation_eligible(p_user uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.profiles p
      join auth.users u on u.id = p.id
     where p.id = p_user
       and p.role = 'user'
       and p.account_status = 'active'
       and p.simulation_consent
  );
$$;

-- Owner-only helper to promote / demote an account (run in the SQL editor).
-- Demoting to 'user' or promoting to 'admin' always clears simulation consent
-- for admins, keeping the profiles_admin_no_consent constraint satisfied.
create or replace function private.set_user_role(p_email text, p_role text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_profile public.profiles;
begin
  if p_role not in ('admin', 'user') then
    raise exception 'Role harus admin atau user.';
  end if;
  update public.profiles
     set role = p_role,
         simulation_consent = case when p_role = 'admin' then false else simulation_consent end,
         simulation_consent_at = case when p_role = 'admin' then null else simulation_consent_at end
   where email = lower(trim(p_email))
  returning * into v_profile;
  if v_profile.id is null then
    raise exception 'User % tidak ditemukan.', p_email;
  end if;
  insert into public.audit_log (actor_id, action, target_id, details)
  values (null, 'account.role_changed', v_profile.id, jsonb_build_object('role', p_role, 'by', 'database_owner'));
  return jsonb_build_object('id', v_profile.id, 'email', v_profile.email, 'role', v_profile.role);
end;
$$;

-- -----------------------------------------------------------------------------
-- User-facing: simulation consent
-- -----------------------------------------------------------------------------
create or replace function public.set_simulation_consent(p_consent boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
  v_profile public.profiles;
begin
  if p_consent is null then
    raise exception 'Pilihan persetujuan wajib diisi.' using errcode = '22023';
  end if;
  select * into v_profile from public.profiles where id = v_uid for update;
  if v_profile.id is null then
    raise exception 'Profil tidak ditemukan.' using errcode = 'P0002';
  end if;
  if p_consent and v_profile.role <> 'user' then
    raise exception 'Akun admin tidak dapat menjadi target simulasi.' using errcode = '22023';
  end if;

  if v_profile.simulation_consent is distinct from p_consent then
    update public.profiles
       set simulation_consent = p_consent,
           simulation_consent_at = now()
     where id = v_uid
    returning * into v_profile;
    perform private.audit(
      case when p_consent then 'simulation.consent_granted' else 'simulation.consent_revoked' end,
      v_uid, '{}'::jsonb);
  end if;

  return jsonb_build_object(
    'simulation_consent', v_profile.simulation_consent,
    'simulation_consent_at', v_profile.simulation_consent_at);
end;
$$;

-- -----------------------------------------------------------------------------
-- Admin-facing: read-only overview and user directory
-- -----------------------------------------------------------------------------

-- Aggregate counts only. No balances, no transaction contents.
-- security_incidents is filled in once the security_events table exists (phase 4).
create or replace function public.admin_overview()
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  v_result jsonb;
begin
  perform private.require_admin();
  select jsonb_build_object(
    'total_users',          (select count(*) from public.profiles),
    'active_users',         (select count(*) from public.profiles where account_status = 'active'),
    'active_users_30d',     (select count(*) from public.profiles p join auth.users u on u.id = p.id
                              where p.account_status = 'active'
                                and coalesce(u.last_sign_in_at, u.created_at) >= now() - interval '30 days'),
    'suspended_users',      (select count(*) from public.profiles where account_status = 'suspended'),
    'admin_users',          (select count(*) from public.profiles where role = 'admin'),
    'consenting_users',     (select count(*) from public.profiles
                              where role = 'user' and account_status = 'active' and simulation_consent),
    'new_users_7d',         (select count(*) from public.profiles where created_at >= now() - interval '7 days'),
    'total_wallets',        (select count(*) from public.wallets),
    'total_transactions',   (select count(*) from public.transactions),
    'transactions_24h',     (select count(*) from public.transactions where created_at >= now() - interval '24 hours'),
    'security_incidents',   null,
    'recent_security_events', '[]'::jsonb,
    'generated_at',         now()
  ) into v_result;
  return v_result;
end;
$$;

-- Paginated user directory with search and filters. Returns safe profile
-- fields only: never passwords, tokens, balances or transactions.
create or replace function public.admin_list_users(
  p_search  text    default null,
  p_role    text    default null,
  p_status  text    default null,
  p_consent boolean default null,
  p_limit   integer default 25,
  p_offset  integer default 0
)
-- Volatile (not STABLE) because it writes an audit entry.
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_search text := nullif(trim(coalesce(p_search, '')), '');
  v_pattern text;
  v_limit integer := least(greatest(coalesce(p_limit, 25), 1), 100);
  v_offset integer := greatest(coalesce(p_offset, 0), 0);
  v_total bigint;
  v_rows jsonb;
begin
  perform private.require_admin();
  if v_search is not null and char_length(v_search) > 100 then
    raise exception 'Kata kunci pencarian terlalu panjang.' using errcode = '22023';
  end if;
  if p_role is not null and p_role not in ('admin', 'user') then
    raise exception 'Filter role tidak valid.' using errcode = '22023';
  end if;
  if p_status is not null and p_status not in ('active', 'suspended') then
    raise exception 'Filter status tidak valid.' using errcode = '22023';
  end if;
  -- Escape LIKE wildcards so the search is literal.
  v_pattern := '%' || replace(replace(replace(lower(coalesce(v_search, '')), '\', '\\'), '%', '\%'), '_', '\_') || '%';

  with filtered as (
    select p.id, p.full_name, p.email, p.role, p.account_status,
           p.simulation_consent, p.simulation_consent_at, p.created_at,
           u.last_sign_in_at
      from public.profiles p
      left join auth.users u on u.id = p.id
     where (v_search is null
            or lower(p.full_name) like v_pattern
            or p.email like v_pattern
            or p.id::text = v_search)
       and (p_role is null or p.role = p_role)
       and (p_status is null or p.account_status = p_status)
       and (p_consent is null or p.simulation_consent = p_consent)
  )
  select (select count(*) from filtered),
         coalesce((select jsonb_agg(to_jsonb(f) order by f.created_at desc)
                     from (select * from filtered order by created_at desc limit v_limit offset v_offset) f),
                  '[]'::jsonb)
    into v_total, v_rows;

  perform private.audit('admin.users_listed', null,
    jsonb_build_object('search', v_search is not null, 'role', p_role, 'status', p_status,
                       'consent', p_consent, 'offset', v_offset));

  return jsonb_build_object('total', v_total, 'limit', v_limit, 'offset', v_offset, 'users', v_rows);
end;
$$;

-- Recent audit entries for the admin dashboard.
create or replace function public.admin_recent_audit(p_limit integer default 20)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.require_admin();
  return coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', a.id, 'action', a.action, 'created_at', a.created_at,
             'actor_email', pa.email, 'target_email', pt.email) order by a.created_at desc)
      from (select * from public.audit_log order by created_at desc
             limit least(greatest(coalesce(p_limit, 20), 1), 100)) a
      left join public.profiles pa on pa.id = a.actor_id
      left join public.profiles pt on pt.id = a.target_id
  ), '[]'::jsonb);
end;
$$;

-- -----------------------------------------------------------------------------
-- Privileges
-- -----------------------------------------------------------------------------
revoke all on all functions in schema private from public, anon, authenticated;

revoke all on function public.set_simulation_consent(boolean)                                 from public, anon;
revoke all on function public.admin_overview()                                                from public, anon;
revoke all on function public.admin_list_users(text, text, text, boolean, integer, integer)   from public, anon;
revoke all on function public.admin_recent_audit(integer)                                     from public, anon;

grant execute on function public.set_simulation_consent(boolean)                               to authenticated;
grant execute on function public.admin_overview()                                              to authenticated;
grant execute on function public.admin_list_users(text, text, text, boolean, integer, integer) to authenticated;
grant execute on function public.admin_recent_audit(integer)                                   to authenticated;
