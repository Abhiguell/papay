-- =============================================================================
-- Papay — Security Lab gateway functions (backend-to-backend only).
--
-- The Security Lab never receives database credentials. It calls the
-- `security-lab-gateway` Edge Function with HMAC-signed requests; that
-- function (holding the service_role key in Supabase secrets) calls the
-- functions below. They are executable ONLY by service_role: the browser
-- roles (anon, authenticated) cannot call them at all.
--
-- Add-only migration: one private table for replay protection, functions.
-- =============================================================================

-- Replay protection: every signed gateway request carries a one-time nonce.
create table if not exists private.lab_gateway_nonces (
  nonce    text primary key check (nonce ~ '^[a-f0-9]{32}$'),
  seen_at  timestamptz not null default now()
);
create index if not exists lab_gateway_nonces_seen_idx on private.lab_gateway_nonces (seen_at);

-- Returns true the first time a nonce is seen, false on any replay.
create or replace function public.lab_gateway_claim_nonce(p_nonce text)
returns boolean language plpgsql security definer set search_path = '' as $$
declare
  v_rows integer;
begin
  if p_nonce is null or p_nonce !~ '^[a-f0-9]{32}$' then
    return false;
  end if;
  -- Signed requests older than 5 minutes are rejected by the gateway anyway,
  -- so nonces older than 15 minutes can be forgotten.
  delete from private.lab_gateway_nonces where seen_at < now() - interval '15 minutes';
  insert into private.lab_gateway_nonces (nonce) values (p_nonce) on conflict do nothing;
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

-- Eligibility with a reason, shared by list and check.
create or replace function private.lab_target_reason(p public.profiles)
returns text language sql immutable set search_path = '' as $$
  select case
    when p.id is null then 'not_found'
    when p.role <> 'user' then 'admin_account'
    when p.account_status <> 'active' then 'account_inactive'
    when not p.simulation_consent then 'no_consent'
    else null
  end;
$$;

-- Is this Papay user an active admin? Used to authorise Security Lab sign-in.
create or replace function public.lab_get_admin(p_user uuid)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  v public.profiles;
begin
  select * into v from public.profiles where id = p_user;
  if v.id is null or v.role <> 'admin' or v.account_status <> 'active' then
    return jsonb_build_object('is_admin', false);
  end if;
  return jsonb_build_object('is_admin', true, 'id', v.id, 'email', v.email, 'full_name', v.full_name);
end;
$$;

-- Target directory for the Security Lab's selection screen. Safe fields only.
create or replace function public.lab_list_targets(
  p_search        text    default null,
  p_eligible_only boolean default false,
  p_limit         integer default 25,
  p_offset        integer default 0
)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  v_search text := nullif(trim(coalesce(p_search, '')), '');
  v_pattern text;
  v_limit integer := least(greatest(coalesce(p_limit, 25), 1), 100);
  v_offset integer := greatest(coalesce(p_offset, 0), 0);
  v_total bigint;
  v_rows jsonb;
begin
  if v_search is not null and char_length(v_search) > 100 then
    raise exception 'search too long' using errcode = '22023';
  end if;
  v_pattern := '%' || replace(replace(replace(lower(coalesce(v_search, '')), '\', '\\'), '%', '\%'), '_', '\_') || '%';

  with filtered as (
    select p.id, p.full_name, p.email, p.role, p.account_status, p.simulation_consent,
           p.simulation_consent_at, p.created_at, private.lab_target_reason(p) as ineligible_reason
      from public.profiles p
     where (v_search is null or lower(p.full_name) like v_pattern or p.email like v_pattern or p.id::text = v_search)
       and (not coalesce(p_eligible_only, false) or private.lab_target_reason(p) is null)
  )
  select (select count(*) from filtered),
         coalesce((select jsonb_agg(to_jsonb(f) || jsonb_build_object('eligible', f.ineligible_reason is null)
                                    order by f.ineligible_reason is not null, f.full_name)
                     from (select * from filtered order by ineligible_reason is not null, full_name
                            limit v_limit offset v_offset) f), '[]'::jsonb)
    into v_total, v_rows;

  return jsonb_build_object('total', v_total, 'limit', v_limit, 'offset', v_offset, 'users', v_rows);
end;
$$;

-- Authoritative eligibility check for exactly one user. The Security Lab calls
-- this when a simulation is created AND again when it is started.
create or replace function public.lab_check_target(p_user uuid, p_admin uuid default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v public.profiles;
  v_reason text;
begin
  select * into v from public.profiles where id = p_user;
  v_reason := private.lab_target_reason(v);
  insert into public.audit_log (actor_id, action, target_id, details)
  values (case when private.is_admin(p_admin) then p_admin end, 'lab.target_checked',
          case when v.id is not null then v.id end,
          jsonb_build_object('eligible', v_reason is null, 'reason', v_reason));
  if v.id is null then
    return jsonb_build_object('eligible', false, 'reason', 'not_found');
  end if;
  return jsonb_build_object(
    'eligible', v_reason is null,
    'reason', v_reason,
    'user', jsonb_build_object('id', v.id, 'full_name', v.full_name, 'email', v.email, 'role', v.role,
                               'account_status', v.account_status, 'simulation_consent', v.simulation_consent));
end;
$$;

-- -----------------------------------------------------------------------------
-- Privileges: service_role only.
-- -----------------------------------------------------------------------------
revoke all on table private.lab_gateway_nonces from public, anon, authenticated;
revoke all on all functions in schema private from public, anon, authenticated;

revoke all on function public.lab_gateway_claim_nonce(text)                      from public, anon, authenticated;
revoke all on function public.lab_get_admin(uuid)                                from public, anon, authenticated;
revoke all on function public.lab_list_targets(text, boolean, integer, integer)  from public, anon, authenticated;
revoke all on function public.lab_check_target(uuid, uuid)                       from public, anon, authenticated;

grant execute on function public.lab_gateway_claim_nonce(text)                     to service_role;
grant execute on function public.lab_get_admin(uuid)                               to service_role;
grant execute on function public.lab_list_targets(text, boolean, integer, integer) to service_role;
grant execute on function public.lab_check_target(uuid, uuid)                      to service_role;
