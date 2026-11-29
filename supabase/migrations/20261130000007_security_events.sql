-- =============================================================================
-- Papay — security events from the Security Lab + virtual ransom payment.
--
-- * public.security_events: one row per simulation incident, owned by exactly
--   one user. Browsers can only SELECT their own rows (RLS) and change two
--   timestamps through RPCs. Rows are created ONLY by the Security Lab gateway
--   (service_role), which re-checks eligibility and is idempotent per incident.
-- * pay_simulation_ransom(): a user pays the simulated ransom of their own
--   ransomware incident from their existing (virtual) Papay wallet. Atomic,
--   one payment per incident, never negative, recorded in the existing
--   transactions table as "Ransomware Simulation Payment".
--
-- Add-only changes to existing tables: transactions gets a nullable
-- incident_id column (+ unique index) and the status value
-- 'completed_simulation'. No existing row is modified.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- security_events
-- -----------------------------------------------------------------------------
create table if not exists public.security_events (
  id                      uuid primary key default gen_random_uuid(),
  incident_id             text not null unique check (incident_id ~ '^SIM-[0-9]{4}-[0-9]{3,6}$'),
  user_id                 uuid not null references auth.users (id) on delete cascade,
  simulation_type         text not null check (simulation_type in ('suspicious_login', 'phishing', 'unusual_transaction', 'ransomware')),
  title                   text not null check (char_length(title) between 3 and 120),
  message                 text not null check (char_length(message) between 3 and 500),
  severity                text not null check (severity in ('low', 'medium', 'high', 'critical')),
  status                  text not null default 'detected'
                          check (status in ('running', 'detected', 'contained', 'resolved', 'stopped')),
  is_simulation           boolean not null default true check (is_simulation),
  is_read                 boolean not null default false,
  displayed_at            timestamptz,
  acknowledged_at         timestamptz,
  details                 jsonb not null default '{}'::jsonb check (jsonb_typeof(details) = 'object'),
  timeline                jsonb not null default '[]'::jsonb check (jsonb_typeof(timeline) = 'array'),
  affected_items          jsonb not null default '[]'::jsonb check (jsonb_typeof(affected_items) = 'array'),
  ransom_amount           numeric(18,2) check (ransom_amount is null or (ransom_amount > 0 and ransom_amount <= 1000000)),
  payment_status          text check (payment_status is null or payment_status in ('unpaid', 'paid')),
  paid_at                 timestamptz,
  payment_transaction_id  uuid,
  source                  text not null default 'papay-security-lab',
  occurred_at             timestamptz not null default now(),
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now(),
  constraint security_events_ransom_consistent check (
    (simulation_type = 'ransomware' and ransom_amount is not null and payment_status is not null)
    or (simulation_type <> 'ransomware' and ransom_amount is null and payment_status is null)
  )
);
create index if not exists security_events_user_created_idx on public.security_events (user_id, created_at desc);
create index if not exists security_events_user_pending_idx on public.security_events (user_id, created_at)
  where acknowledged_at is null;

drop trigger if exists security_events_touch on public.security_events;
create trigger security_events_touch before update on public.security_events
  for each row execute function private.touch_updated_at();

alter table public.security_events enable row level security;
revoke all on public.security_events from anon, authenticated;
grant select on public.security_events to authenticated;

drop policy if exists "security_events_select_own" on public.security_events;
create policy "security_events_select_own" on public.security_events
  for select to authenticated using (user_id = (select auth.uid()));
-- No insert/update/delete policies: writes happen only in the functions below.

-- Realtime (Supabase): new rows are pushed to the owner; RLS still applies.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables
                      where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'security_events') then
    execute 'alter publication supabase_realtime add table public.security_events';
  end if;
end $$;

-- -----------------------------------------------------------------------------
-- transactions: record simulation payments in the existing ledger
-- -----------------------------------------------------------------------------
alter table public.transactions add column if not exists incident_id text;
create unique index if not exists transactions_one_payment_per_incident
  on public.transactions (incident_id) where incident_id is not null;

alter table public.transactions drop constraint if exists transactions_status_check;
alter table public.transactions add constraint transactions_status_check
  check (status in ('pending', 'success', 'failed', 'completed_simulation'));

-- -----------------------------------------------------------------------------
-- Helpers
-- -----------------------------------------------------------------------------
create or replace function private.timeline_entry(p_status text, p_message text, p_at timestamptz default now())
returns jsonb language sql immutable set search_path = '' as $$
  select jsonb_build_object('status', p_status, 'message', p_message, 'at', p_at);
$$;

-- Keep only short, plain-text values from the lab payload.
create or replace function private.clean_text(p jsonb, p_max integer)
returns text language sql immutable set search_path = '' as $$
  select case when jsonb_typeof(p) = 'string' then left(p #>> '{}', p_max) end;
$$;

create or replace function private.clean_text_array(p jsonb, p_items integer, p_max integer)
returns jsonb language sql immutable set search_path = '' as $$
  select coalesce(jsonb_agg(to_jsonb(left(v #>> '{}', p_max))), '[]'::jsonb)
    from (select v from jsonb_array_elements(case when jsonb_typeof(p) = 'array' then p else '[]'::jsonb end) v
           where jsonb_typeof(v) = 'string' limit p_items) s;
$$;

-- -----------------------------------------------------------------------------
-- Gateway (service_role only): ingest, status sync, payment status read-back
-- -----------------------------------------------------------------------------
create or replace function public.lab_ingest_security_event(p_event jsonb)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_incident text := p_event ->> 'incident_id';
  v_user uuid;
  v_type text := p_event ->> 'simulation_type';
  v_existing public.security_events;
  v_row public.security_events;
  v_items jsonb := '[]'::jsonb;
  v_amount numeric;
  v_title text;
  v_message text;
begin
  if jsonb_typeof(p_event) <> 'object' then
    raise exception 'event must be an object' using errcode = '22023';
  end if;
  begin
    v_user := (p_event ->> 'user_id')::uuid;
  exception when others then
    return jsonb_build_object('accepted', false, 'reason', 'invalid_user');
  end;
  if v_incident is null or v_incident !~ '^SIM-[0-9]{4}-[0-9]{3,6}$' then
    return jsonb_build_object('accepted', false, 'reason', 'invalid_incident');
  end if;

  -- Idempotency: the same incident can never be (re)assigned to another user.
  select * into v_existing from public.security_events where incident_id = v_incident;
  if found then
    if v_existing.user_id <> v_user then
      insert into public.audit_log (action, target_id, details)
      values ('lab.event_conflict', v_user, jsonb_build_object('incident_id', v_incident));
      return jsonb_build_object('accepted', false, 'reason', 'incident_conflict');
    end if;
    return jsonb_build_object('accepted', true, 'duplicate', true, 'id', v_existing.id);
  end if;

  -- Eligibility is checked again at delivery time.
  if not private.is_simulation_eligible(v_user) then
    insert into public.audit_log (action, target_id, details)
    values ('lab.event_rejected', v_user, jsonb_build_object('incident_id', v_incident, 'reason', 'ineligible'));
    return jsonb_build_object('accepted', false, 'reason', 'target_ineligible');
  end if;

  if v_type = 'ransomware' then
    v_amount := (p_event ->> 'ransom_amount')::numeric;
    if v_amount is null or v_amount <= 0 or v_amount > 1000000 or v_amount <> trunc(v_amount) then
      return jsonb_build_object('accepted', false, 'reason', 'invalid_ransom');
    end if;
    select coalesce(jsonb_agg(jsonb_build_object(
             'position', (i ->> 'position')::int,
             'name', left(i ->> 'name', 80),
             'kind', left(i ->> 'kind', 20),
             'status', 'encrypted_simulated',
             'recovered_by', null) order by (i ->> 'position')::int), '[]'::jsonb)
      into v_items
      from (select i from jsonb_array_elements(coalesce(p_event -> 'affected_items', '[]'::jsonb)) i limit 10) s;
  end if;

  v_title := private.clean_text(p_event -> 'title', 120);
  v_message := private.clean_text(p_event -> 'message', 500);

  insert into public.security_events (incident_id, user_id, simulation_type, title, message, severity, status,
                                      details, timeline, affected_items, ransom_amount, payment_status, occurred_at)
  values (v_incident, v_user, v_type, v_title, v_message, p_event ->> 'severity',
          coalesce(p_event ->> 'status', 'detected'),
          jsonb_build_object(
            'what_happened', private.clean_text(p_event #> '{details,what_happened}', 600),
            'why_alert', private.clean_text(p_event #> '{details,why_alert}', 600),
            'red_flags', private.clean_text_array(p_event #> '{details,red_flags}', 8, 200),
            'recommended_actions', private.clean_text_array(p_event #> '{details,recommended_actions}', 8, 200)),
          jsonb_build_array(private.timeline_entry(coalesce(p_event ->> 'status', 'detected'),
                                                    'Simulasi dimulai oleh Papay Security Lab.')),
          v_items, v_amount, case when v_type = 'ransomware' then 'unpaid' end, now())
  returning * into v_row;

  perform private.notify(v_user, 'SIMULASI: ' || v_row.title,
    'Peringatan dari simulasi keamanan terkendali (' || v_row.incident_id || '). Tidak ada data nyata yang terdampak.',
    'security');
  insert into public.audit_log (action, target_id, details)
  values ('lab.event_delivered', v_user, jsonb_build_object('incident_id', v_incident, 'type', v_type));

  return jsonb_build_object('accepted', true, 'duplicate', false, 'id', v_row.id);
end;
$$;

-- Status changes after delivery. The incident must belong to the given user.
create or replace function public.lab_update_event_status(p_incident_id text, p_user_id uuid, p_status text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v public.security_events;
  v_msg text;
begin
  if p_status not in ('running', 'detected', 'contained', 'resolved', 'stopped') then
    return jsonb_build_object('updated', false, 'reason', 'invalid_status');
  end if;
  select * into v from public.security_events where incident_id = p_incident_id for update;
  if not found then
    return jsonb_build_object('updated', false, 'reason', 'not_found');
  end if;
  if v.user_id <> p_user_id then
    return jsonb_build_object('updated', false, 'reason', 'incident_conflict');
  end if;
  if v.status = p_status then
    return jsonb_build_object('updated', true, 'duplicate', true);
  end if;
  v_msg := case p_status
    when 'detected' then 'Aktivitas simulasi terdeteksi.'
    when 'contained' then 'Simulasi berhasil diisolasi.'
    when 'resolved' then 'Insiden simulasi diselesaikan.'
    when 'stopped' then 'Simulasi dihentikan oleh admin.'
    else 'Simulasi berjalan.' end;
  update public.security_events
     set status = p_status,
         timeline = timeline || jsonb_build_array(private.timeline_entry(p_status, v_msg)),
         affected_items = case when p_status in ('resolved', 'stopped') then (
           select coalesce(jsonb_agg(case when i ->> 'status' = 'encrypted_simulated'
                                          then i || '{"status":"recovered","recovered_by":"incident_response"}'::jsonb
                                          else i end order by (i ->> 'position')::int), '[]'::jsonb)
             from jsonb_array_elements(affected_items) i) else affected_items end
   where id = v.id;
  return jsonb_build_object('updated', true, 'duplicate', false);
end;
$$;

create or replace function public.lab_get_event_status(p_incident_ids text[])
returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'incident_id', e.incident_id, 'status', e.status, 'payment_status', e.payment_status,
           'paid_at', e.paid_at, 'acknowledged_at', e.acknowledged_at, 'displayed_at', e.displayed_at,
           'affected_items', e.affected_items)), '[]'::jsonb)
    from public.security_events e
   where e.incident_id = any (p_incident_ids[1:50]);
$$;

-- -----------------------------------------------------------------------------
-- User RPCs (own events only)
-- -----------------------------------------------------------------------------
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
    raise exception 'Event keamanan tidak ditemukan.' using errcode = 'P0002';
  end if;
  return jsonb_build_object('id', v.id, 'acknowledged_at', v.acknowledged_at, 'status', v.status);
end;
$$;

-- Pay the simulated ransom of the caller's own ransomware incident with the
-- caller's own (virtual) Papay balance. Atomic; one payment per incident.
create or replace function public.pay_simulation_ransom(p_incident_id text, p_idempotency_key text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
  v_event public.security_events;
  v_wallet public.wallets;
  v_tx public.transactions;
begin
  perform private.validate_key(p_idempotency_key);

  -- Event first, then wallet: the same lock order everywhere avoids deadlocks.
  select * into v_event from public.security_events
   where incident_id = p_incident_id and user_id = v_uid
   for update;
  if not found then
    raise exception 'Insiden simulasi tidak ditemukan.' using errcode = 'P0002';
  end if;
  if v_event.simulation_type <> 'ransomware' or v_event.ransom_amount is null then
    raise exception 'Insiden ini tidak memiliki tebusan simulasi.' using errcode = '22023';
  end if;

  v_wallet := private.lock_own_wallet(v_uid);

  -- Replays (same key, or the incident already paid) return the original payment.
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
-- Admin overview now includes security incidents (aggregate + recent, no PII beyond email)
-- -----------------------------------------------------------------------------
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
    'security_incidents',   (select count(*) from public.security_events),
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

-- -----------------------------------------------------------------------------
-- Privileges
-- -----------------------------------------------------------------------------
revoke all on all functions in schema private from public, anon, authenticated;

revoke all on function public.lab_ingest_security_event(jsonb)            from public, anon, authenticated;
revoke all on function public.lab_update_event_status(text, uuid, text)   from public, anon, authenticated;
revoke all on function public.lab_get_event_status(text[])                from public, anon, authenticated;
grant execute on function public.lab_ingest_security_event(jsonb)          to service_role;
grant execute on function public.lab_update_event_status(text, uuid, text) to service_role;
grant execute on function public.lab_get_event_status(text[])              to service_role;

revoke all on function public.mark_security_event_displayed(uuid)   from public, anon;
revoke all on function public.acknowledge_security_event(uuid)      from public, anon;
revoke all on function public.pay_simulation_ransom(text, text)     from public, anon;
grant execute on function public.mark_security_event_displayed(uuid) to authenticated;
grant execute on function public.acknowledge_security_event(uuid)    to authenticated;
grant execute on function public.pay_simulation_ransom(text, text)   to authenticated;
