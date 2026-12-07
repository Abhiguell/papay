-- =============================================================================
-- Papay — log of suspicious / denied attempts (who, from where, when, what).
--
-- Records real attempts to do something forbidden, for administrators:
--   * a signed-in user calling admin functions,
--   * a user trying to pay, acknowledge or open another user's security event,
--   * forged, stale or replayed requests to the Security Lab gateway,
--   * Papay accounts that are not admins trying to sign in to the Security Lab.
-- Stored: user ID + email (when the caller is signed in), IP address and
-- browser (user agent) as reported by the request headers, time, action,
-- and how often it repeated within the hour.
--
-- Why some functions now RETURN a "forbidden" result instead of raising an
-- error: in PostgreSQL an error rolls back everything the request wrote,
-- including the log entry. Logging and then returning a denial keeps the
-- evidence while still refusing the action.
--
-- Privacy (UU PDP): only admins can read this, nothing beyond normal request
-- metadata is collected, and entries are deleted after 90 days.
-- Add-only migration: one new table, new and replaced functions.
-- =============================================================================

create table if not exists public.security_attempts (
  id            bigint generated always as identity primary key,
  source        text not null check (source in ('papay', 'gateway', 'lab')),
  action        text not null check (action ~ '^[a-z][a-z0-9_.]{2,63}$'),
  user_id       uuid references auth.users (id) on delete set null,
  email         text check (email is null or char_length(email) <= 255),
  ip            text check (ip is null or char_length(ip) <= 64),
  user_agent    text check (user_agent is null or char_length(user_agent) <= 200),
  details       jsonb not null default '{}'::jsonb,
  hour_bucket   timestamptz not null default date_trunc('hour', now()),
  attempts      integer not null default 1 check (attempts > 0),
  first_seen_at timestamptz not null default now(),
  last_seen_at  timestamptz not null default now()
);
-- Repeats of the same thing from the same caller in the same hour are counted,
-- not stored again, so a flood of forged requests cannot fill the table.
create unique index if not exists security_attempts_dedupe_idx on public.security_attempts
  (source, action, coalesce(user_id::text, ''), coalesce(ip, ''), hour_bucket);
create index if not exists security_attempts_seen_idx on public.security_attempts (last_seen_at desc);

alter table public.security_attempts enable row level security;
revoke all on public.security_attempts from anon, authenticated;
-- No policies: only the SECURITY DEFINER functions below read or write it.

-- Client IP and user agent of the current Data API request (Supabase puts the
-- request headers in this setting). Null when called outside an HTTP request.
create or replace function private.request_meta()
returns jsonb language plpgsql stable set search_path = '' as $$
declare
  h jsonb;
begin
  begin
    h := nullif(current_setting('request.headers', true), '')::jsonb;
  exception when others then
    h := null;
  end;
  if h is null then
    return '{}'::jsonb;
  end if;
  return jsonb_build_object(
    'ip', left(trim(coalesce(h ->> 'cf-connecting-ip', split_part(h ->> 'x-forwarded-for', ',', 1), h ->> 'x-real-ip')), 64),
    'user_agent', left(h ->> 'user-agent', 200));
end;
$$;

create or replace function private.record_attempt(
  p_source text, p_action text, p_user uuid, p_details jsonb default '{}'::jsonb,
  p_ip text default null, p_user_agent text default null
) returns void language plpgsql security definer set search_path = '' as $$
declare
  v_meta jsonb := private.request_meta();
  v_ip text := left(nullif(trim(coalesce(p_ip, v_meta ->> 'ip')), ''), 64);
  v_ua text := left(nullif(coalesce(p_user_agent, v_meta ->> 'user_agent'), ''), 200);
  v_email text;
begin
  if p_user is not null then
    select email into v_email from public.profiles where id = p_user;
  end if;
  insert into public.security_attempts (source, action, user_id, email, ip, user_agent, details)
  values (p_source, p_action, case when exists (select 1 from auth.users where id = p_user) then p_user end,
          v_email, v_ip, v_ua, coalesce(p_details, '{}'::jsonb))
  on conflict (source, action, coalesce(user_id::text, ''), coalesce(ip, ''), hour_bucket)
  do update set attempts = public.security_attempts.attempts + 1,
                last_seen_at = now(),
                user_agent = coalesce(excluded.user_agent, public.security_attempts.user_agent);
  -- Retention: keep 90 days.
  delete from public.security_attempts where last_seen_at < now() - interval '90 days';
end;
$$;

-- A denial that is returned (not raised), so the attempt log survives.
create or replace function private.denied(p_message text)
returns jsonb language sql immutable set search_path = '' as $$
  select jsonb_build_object('error', jsonb_build_object('code', 'forbidden', 'message', p_message));
$$;

-- Admin check that records a denied attempt. Returns true for active admins.
create or replace function private.check_admin(p_function text)
returns boolean language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
begin
  if private.is_admin(v_uid) then
    return true;
  end if;
  perform private.record_attempt('papay', 'admin.function_denied', v_uid, jsonb_build_object('function', p_function));
  return false;
end;
$$;

-- -----------------------------------------------------------------------------
-- Admin functions: same results as before for admins; non-admins are logged
-- and receive {"error": {"code": "forbidden", ...}}.
-- -----------------------------------------------------------------------------
create or replace function public.admin_overview()
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_result jsonb;
begin
  if not private.check_admin('admin_overview') then
    return private.denied('Akses ditolak. Halaman ini khusus admin.');
  end if;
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
    'security_incidents',   (select count(*) from public.security_events),
    'suspicious_attempts_24h', (select coalesce(sum(attempts), 0) from public.security_attempts
                                 where last_seen_at >= now() - interval '24 hours'),
    'recent_security_events', coalesce((
        select jsonb_agg(jsonb_build_object('incident_id', e.incident_id, 'title', e.title, 'severity', e.severity,
                                            'status', e.status, 'user_email', p.email, 'created_at', e.created_at,
                                            'acknowledged', e.acknowledged_at is not null) order by e.created_at desc)
          from (select * from public.security_events order by created_at desc limit 8) e
          left join public.profiles p on p.id = e.user_id), '[]'::jsonb),
    'generated_at',         now()
  ) into v_result;
  return v_result;
end;
$$;

create or replace function public.admin_list_users(
  p_search  text    default null,
  p_role    text    default null,
  p_status  text    default null,
  p_consent boolean default null,
  p_limit   integer default 25,
  p_offset  integer default 0
)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_search text := nullif(trim(coalesce(p_search, '')), '');
  v_pattern text;
  v_limit integer := least(greatest(coalesce(p_limit, 25), 1), 100);
  v_offset integer := greatest(coalesce(p_offset, 0), 0);
  v_total bigint;
  v_rows jsonb;
begin
  if not private.check_admin('admin_list_users') then
    return private.denied('Akses ditolak. Halaman ini khusus admin.');
  end if;
  if v_search is not null and char_length(v_search) > 100 then
    raise exception 'Kata kunci pencarian terlalu panjang.' using errcode = '22023';
  end if;
  if p_role is not null and p_role not in ('admin', 'user') then
    raise exception 'Filter role tidak valid.' using errcode = '22023';
  end if;
  if p_status is not null and p_status not in ('active', 'suspended') then
    raise exception 'Filter status tidak valid.' using errcode = '22023';
  end if;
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

create or replace function public.admin_recent_audit(p_limit integer default 20)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.check_admin('admin_recent_audit') then
    return private.denied('Akses ditolak. Halaman ini khusus admin.');
  end if;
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

-- The attempt log for the Admin Dashboard.
create or replace function public.admin_security_attempts(p_limit integer default 50)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.check_admin('admin_security_attempts') then
    return private.denied('Akses ditolak. Halaman ini khusus admin.');
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(s) - 'hour_bucket' order by s.last_seen_at desc)
      from (select * from public.security_attempts order by last_seen_at desc
             limit least(greatest(coalesce(p_limit, 50), 1), 200)) s
  ), '[]'::jsonb);
end;
$$;

-- -----------------------------------------------------------------------------
-- User functions on security events: touching another user's incident is logged.
-- -----------------------------------------------------------------------------
create or replace function private.foreign_event(p_event_id uuid, p_incident text, p_uid uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.security_events
     where (id = p_event_id or incident_id = p_incident) and user_id <> p_uid);
$$;

create or replace function public.mark_security_event_displayed(p_event_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
  v public.security_events;
begin
  update public.security_events
     set displayed_at = coalesce(displayed_at, now()), is_read = true
   where id = p_event_id and user_id = v_uid
  returning * into v;
  if not found then
    if private.foreign_event(p_event_id, null, v_uid) then
      perform private.record_attempt('papay', 'event.other_user_access', v_uid, jsonb_build_object('event_id', p_event_id));
      return private.denied('Event keamanan tidak ditemukan.');
    end if;
    raise exception 'Event keamanan tidak ditemukan.' using errcode = 'P0002';
  end if;
  return jsonb_build_object('id', v.id, 'displayed_at', v.displayed_at);
end;
$$;

create or replace function public.acknowledge_security_event(p_event_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
  v public.security_events;
begin
  update public.security_events
     set acknowledged_at = coalesce(acknowledged_at, now()),
         displayed_at = coalesce(displayed_at, now()),
         is_read = true,
         timeline = case when acknowledged_at is null
                         then timeline || jsonb_build_array(private.timeline_entry(status, 'Peringatan dikonfirmasi oleh pengguna.'))
                         else timeline end
   where id = p_event_id and user_id = v_uid
  returning * into v;
  if not found then
    if private.foreign_event(p_event_id, null, v_uid) then
      perform private.record_attempt('papay', 'event.other_user_acknowledge', v_uid, jsonb_build_object('event_id', p_event_id));
      return private.denied('Event keamanan tidak ditemukan.');
    end if;
    raise exception 'Event keamanan tidak ditemukan.' using errcode = 'P0002';
  end if;
  return jsonb_build_object('id', v.id, 'acknowledged_at', v.acknowledged_at, 'status', v.status);
end;
$$;

create or replace function public.pay_simulation_ransom(p_incident_id text, p_idempotency_key text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
  v_event public.security_events;
  v_wallet public.wallets;
  v_tx public.transactions;
begin
  perform private.validate_key(p_idempotency_key);

  select * into v_event from public.security_events
   where incident_id = p_incident_id and user_id = v_uid
   for update;
  if not found then
    if private.foreign_event(null, p_incident_id, v_uid) then
      perform private.record_attempt('papay', 'ransom.other_user_payment', v_uid, jsonb_build_object('incident_id', p_incident_id));
      return private.denied('Insiden simulasi tidak ditemukan.');
    end if;
    raise exception 'Insiden simulasi tidak ditemukan.' using errcode = 'P0002';
  end if;
  if v_event.simulation_type <> 'ransomware' or v_event.ransom_amount is null then
    raise exception 'Insiden ini tidak memiliki tebusan simulasi.' using errcode = '22023';
  end if;

  v_wallet := private.lock_own_wallet(v_uid);

  select * into v_tx from public.transactions
   where wallet_id = v_wallet.id and (idempotency_key = p_idempotency_key or incident_id = v_event.incident_id)
   order by created_at limit 1;
  if found then
    if v_tx.incident_id is distinct from v_event.incident_id then
      raise exception 'Kunci transaksi sudah dipakai untuk transaksi lain.' using errcode = '22023';
    end if;
    return private.tx_result(v_tx, v_wallet.balance, true)
           || jsonb_build_object('incident_id', v_event.incident_id, 'payment_status', 'paid');
  end if;
  if v_event.payment_status = 'paid' then
    raise exception 'Tebusan simulasi untuk insiden ini sudah dibayar.' using errcode = '23505';
  end if;
  if v_event.status in ('resolved', 'stopped') then
    raise exception 'Simulasi sudah selesai; tidak ada yang perlu dibayar.' using errcode = '22023';
  end if;
  if v_wallet.balance < v_event.ransom_amount then
    raise exception 'Saldo tidak mencukupi.' using errcode = 'P0001', hint = 'INSUFFICIENT_FUNDS';
  end if;

  update public.wallets set balance = balance - v_event.ransom_amount
   where id = v_wallet.id
  returning * into v_wallet;

  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, merchant_name, payment_method,
                                   status, reference_id, idempotency_key, incident_id)
  values (v_wallet.id, private.new_tx_code('SIM'), 'payment', 'debit', v_event.ransom_amount, v_wallet.balance,
          'Ransomware Simulation Payment', 'Papay Security Lab (Simulasi)', 'Saldo Papay (virtual)',
          'completed_simulation', v_event.id, p_idempotency_key, v_event.incident_id)
  returning * into v_tx;

  update public.security_events
     set payment_status = 'paid',
         paid_at = v_tx.created_at,
         payment_transaction_id = v_tx.id,
         affected_items = (
           select coalesce(jsonb_agg(case when i ->> 'status' <> 'recovered'
                                          then i || '{"status":"recovered","recovered_by":"ransom_payment"}'::jsonb
                                          else i end order by (i ->> 'position')::int), '[]'::jsonb)
             from jsonb_array_elements(affected_items) i),
         timeline = timeline || jsonb_build_array(private.timeline_entry(status,
                      'Tebusan simulasi ' || private.format_idr(v_event.ransom_amount) || ' dibayar dengan saldo virtual.'))
   where id = v_event.id;

  perform private.notify(v_uid, 'Pembayaran simulasi tercatat',
    'Ransomware Simulation Payment ' || private.format_idr(v_event.ransom_amount) || ' untuk ' || v_event.incident_id ||
    '. Ini simulasi: di dunia nyata, membayar tebusan tidak menjamin file kembali.', 'transaction');

  return private.tx_result(v_tx, v_wallet.balance, false)
         || jsonb_build_object('incident_id', v_event.incident_id, 'payment_status', 'paid');
end;
$$;

-- -----------------------------------------------------------------------------
-- Gateway (service_role only): attempts seen by the Edge Function.
-- -----------------------------------------------------------------------------
create or replace function public.lab_record_attempt(
  p_action text, p_ip text default null, p_user_agent text default null,
  p_user uuid default null, p_details jsonb default '{}'::jsonb
) returns void language plpgsql security definer set search_path = '' as $$
begin
  if p_action is null or p_action !~ '^(gateway|lab)\.[a-z0-9_]{2,40}$' then
    return;
  end if;
  perform private.record_attempt(split_part(p_action, '.', 1), p_action, p_user,
                                 case when jsonb_typeof(p_details) = 'object' then p_details else '{}'::jsonb end,
                                 p_ip, p_user_agent);
end;
$$;

-- -----------------------------------------------------------------------------
-- Privileges
-- -----------------------------------------------------------------------------
revoke all on all functions in schema private from public, anon, authenticated;

revoke all on function public.admin_security_attempts(integer) from public, anon;
grant execute on function public.admin_security_attempts(integer) to authenticated;

revoke all on function public.lab_record_attempt(text, text, text, uuid, jsonb) from public, anon, authenticated;
grant execute on function public.lab_record_attempt(text, text, text, uuid, jsonb) to service_role;
