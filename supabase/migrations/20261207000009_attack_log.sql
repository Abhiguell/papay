-- =============================================================================
-- Papay — attack log for simulations (admins only).
--
-- For every simulated attack, admins can see who launched it (the real admin
-- account: user ID + email), the victim, timing and outcome. The victim never
-- sees the attacker's real identity: it lives in a separate table that has no
-- grants and no policies for browser roles, so neither the Data API nor
-- Realtime can expose it. The victim only sees fictional attacker indicators
-- (alias, documentation-range IP, device, location) on their own event.
--
-- Add-only migration: one new table, one nullable column, new functions.
-- =============================================================================

-- Real identity of the attacker (the admin who launched the simulation).
create table if not exists public.security_event_attackers (
  event_id           uuid primary key references public.security_events (id) on delete cascade,
  launched_by        uuid references auth.users (id) on delete set null,
  launched_by_email  text,
  recorded_at        timestamptz not null default now()
);
alter table public.security_event_attackers enable row level security;
revoke all on public.security_event_attackers from anon, authenticated;
-- No policies: only SECURITY DEFINER functions read or write it.

-- Fictional attacker indicators the victim may see (training material).
alter table public.security_events
  add column if not exists attacker_indicators jsonb not null default '{}'::jsonb;
alter table public.security_events drop constraint if exists security_events_attacker_indicators_object;
alter table public.security_events add constraint security_events_attacker_indicators_object
  check (jsonb_typeof(attacker_indicators) = 'object');

-- -----------------------------------------------------------------------------
-- Gateway (service_role only): attach the attacker to a delivered event.
-- -----------------------------------------------------------------------------
create or replace function public.lab_record_attacker(
  p_incident_id text, p_user_id uuid, p_admin uuid, p_indicators jsonb default '{}'::jsonb
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v public.security_events;
  v_admin uuid;
  v_email text;
  v_ind jsonb;
begin
  select * into v from public.security_events where incident_id = p_incident_id;
  if not found then
    return jsonb_build_object('recorded', false, 'reason', 'not_found');
  end if;
  if v.user_id <> p_user_id then
    return jsonb_build_object('recorded', false, 'reason', 'incident_conflict');
  end if;
  -- Only an active admin can be recorded as the attacker: the identity cannot be spoofed.
  if private.is_admin(p_admin) then
    v_admin := p_admin;
    select email into v_email from public.profiles where id = p_admin;
  end if;
  -- Keep only short, plain-text fictional indicators.
  v_ind := jsonb_strip_nulls(jsonb_build_object(
    'alias',    private.clean_text(p_indicators -> 'alias', 24),
    'ip',       private.clean_text(p_indicators -> 'ip', 45),
    'device',   private.clean_text(p_indicators -> 'device', 60),
    'location', private.clean_text(p_indicators -> 'location', 60),
    'fictional', true));
  -- First record wins, like the attacker identity: retries cannot rewrite the trace.
  update public.security_events set attacker_indicators = v_ind
   where id = v.id and attacker_indicators = '{}'::jsonb;
  insert into public.security_event_attackers (event_id, launched_by, launched_by_email)
  values (v.id, v_admin, v_email)
  on conflict (event_id) do update
     set launched_by = coalesce(public.security_event_attackers.launched_by, excluded.launched_by),
         launched_by_email = coalesce(public.security_event_attackers.launched_by_email, excluded.launched_by_email);
  return jsonb_build_object('recorded', true, 'attacker_verified', v_admin is not null);
end;
$$;

-- -----------------------------------------------------------------------------
-- Admin view: one row per simulated attack.
-- -----------------------------------------------------------------------------
create or replace function private.timeline_time(p_timeline jsonb, p_status text)
returns timestamptz language sql immutable set search_path = '' as $$
  select min((t ->> 'at')::timestamptz) from jsonb_array_elements(p_timeline) t where t ->> 'status' = p_status;
$$;

create or replace function public.admin_attack_log(p_limit integer default 50)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.check_admin('admin_attack_log') then
    return private.denied('Akses ditolak. Halaman ini khusus admin.');
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
             'incident_id', e.incident_id,
             'simulation_type', e.simulation_type,
             'title', e.title,
             'severity', e.severity,
             'status', e.status,
             'started_at', e.created_at,
             'contained_at', private.timeline_time(e.timeline, 'contained'),
             'ended_at', coalesce(private.timeline_time(e.timeline, 'resolved'), private.timeline_time(e.timeline, 'stopped')),
             'attacker_id', a.launched_by,
             'attacker_email', coalesce(pa.email, a.launched_by_email),
             'victim_id', e.user_id,
             'victim_email', pv.email,
             'ransom_amount', e.ransom_amount,
             'payment_status', e.payment_status,
             'paid_at', e.paid_at,
             'acknowledged_at', e.acknowledged_at,
             'attacker_indicators', e.attacker_indicators
           ) order by e.created_at desc)
      from (select * from public.security_events order by created_at desc
             limit least(greatest(coalesce(p_limit, 50), 1), 200)) e
      left join public.security_event_attackers a on a.event_id = e.id
      left join public.profiles pa on pa.id = a.launched_by
      left join public.profiles pv on pv.id = e.user_id
  ), '[]'::jsonb);
end;
$$;

-- -----------------------------------------------------------------------------
-- Privileges
-- -----------------------------------------------------------------------------
revoke all on all functions in schema private from public, anon, authenticated;

revoke all on function public.lab_record_attacker(text, uuid, uuid, jsonb) from public, anon, authenticated;
grant execute on function public.lab_record_attacker(text, uuid, uuid, jsonb) to service_role;

revoke all on function public.admin_attack_log(integer) from public, anon;
grant execute on function public.admin_attack_log(integer) to authenticated;
