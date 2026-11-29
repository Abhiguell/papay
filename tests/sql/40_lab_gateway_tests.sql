-- Tests for migration 0006: Security Lab gateway functions (service_role only).
-- Runs after 30_roles_admin_tests.sql. State at this point:
--   alice (1111…) admin, active  | bob (2222…) user, active, no consent
--   carol (3333…) user, active, consented
\set ON_ERROR_STOP 1
\set QUIET 1

reset role;
select set_config('request.jwt.claims', '', false);
grant usage on schema t to service_role;
grant execute on all functions in schema t to service_role;

-- ---------------------------------------------------------------------------
-- Browser roles cannot reach any gateway function
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.fails($$select public.lab_list_targets()$$, 'permission denied', 'admin user (browser) cannot list lab targets');
select t.fails($$select public.lab_check_target('22222222-2222-2222-2222-222222222222')$$, 'permission denied', 'browser cannot check targets');
select t.fails($$select public.lab_get_admin('11111111-1111-1111-1111-111111111111')$$, 'permission denied', 'browser cannot call lab_get_admin');
select t.fails($$select public.lab_gateway_claim_nonce(md5('x'))$$, 'permission denied', 'browser cannot claim nonces');
reset role;
set role anon;
select t.fails($$select public.lab_list_targets()$$, 'permission denied', 'anon cannot list lab targets');
reset role;

-- ---------------------------------------------------------------------------
-- service_role (used only inside the Edge Function)
-- ---------------------------------------------------------------------------
set role service_role;
select set_config('request.jwt.claims', '', false);

select t.ok((public.lab_get_admin('11111111-1111-1111-1111-111111111111') ->> 'is_admin')::boolean, 'alice recognised as admin');
select t.ok(not (public.lab_get_admin('22222222-2222-2222-2222-222222222222') ->> 'is_admin')::boolean, 'bob is not admin');
select t.ok(not (public.lab_get_admin('99999999-9999-9999-9999-999999999999') ->> 'is_admin')::boolean, 'unknown id is not admin');
select t.ok(not (public.lab_get_admin('22222222-2222-2222-2222-222222222222') ? 'email'), 'non-admin lookup leaks no profile data');

-- Target directory
select t.ok((public.lab_list_targets() ->> 'total')::int = 3, 'lists all users');
select t.ok((public.lab_list_targets(p_eligible_only => true) ->> 'total')::int = 1, 'eligible filter');
select t.ok((public.lab_list_targets(p_eligible_only => true) -> 'users' -> 0 ->> 'email') = 'carol@papay.test', 'carol is the eligible one');
select t.ok((public.lab_list_targets() -> 'users' -> 0 ->> 'eligible')::boolean, 'eligible users sorted first');
select t.ok((select count(*) from jsonb_array_elements(public.lab_list_targets() -> 'users') u
              where u ->> 'ineligible_reason' = 'admin_account' and u ->> 'email' = 'alice@papay.test') = 1, 'admin flagged admin_account');
select t.ok((select count(*) from jsonb_array_elements(public.lab_list_targets() -> 'users') u
              where u ->> 'ineligible_reason' = 'no_consent' and u ->> 'email' = 'bob@papay.test') = 1, 'bob flagged no_consent');
select t.ok((public.lab_list_targets(p_search => 'CAROL') ->> 'total')::int = 1, 'search works');
select t.ok((public.lab_list_targets(p_search => '_') ->> 'total')::int = 0, 'wildcards literal');
select t.ok(not ((public.lab_list_targets() -> 'users' -> 0) ?| array['phone', 'balance', 'notify_promotions']), 'only safe fields');

-- Authoritative check
select t.ok((public.lab_check_target('33333333-3333-3333-3333-333333333333', '11111111-1111-1111-1111-111111111111') ->> 'eligible')::boolean, 'carol eligible');
select t.ok((public.lab_check_target('22222222-2222-2222-2222-222222222222') ->> 'reason') = 'no_consent', 'bob rejected: no consent');
select t.ok((public.lab_check_target('11111111-1111-1111-1111-111111111111') ->> 'reason') = 'admin_account', 'admin rejected');
select t.ok((public.lab_check_target('99999999-9999-9999-9999-999999999999') ->> 'reason') = 'not_found', 'unknown id rejected');
reset role;
select t.ok((select count(*) from public.audit_log where action = 'lab.target_checked') = 4, 'every target check audited');
select t.ok((select actor_id from public.audit_log where action = 'lab.target_checked' order by id limit 1) = '11111111-1111-1111-1111-111111111111',
            'audit records the verified admin');

-- Suspension and revocation take effect immediately
update public.profiles set account_status = 'suspended' where id = '33333333-3333-3333-3333-333333333333';
set role service_role;
select t.ok((public.lab_check_target('33333333-3333-3333-3333-333333333333') ->> 'reason') = 'account_inactive', 'suspended user rejected');
reset role;
update public.profiles set account_status = 'active', simulation_consent = false where id = '33333333-3333-3333-3333-333333333333';
set role service_role;
select t.ok((public.lab_check_target('33333333-3333-3333-3333-333333333333') ->> 'reason') = 'no_consent', 'revoked consent rejected');

-- Nonces: first use wins, replays refused, garbage refused
select t.ok(public.lab_gateway_claim_nonce(md5('nonce-1')), 'fresh nonce accepted');
select t.ok(not public.lab_gateway_claim_nonce(md5('nonce-1')), 'replayed nonce refused');
select t.ok(not public.lab_gateway_claim_nonce('not-a-nonce'), 'malformed nonce refused');
reset role;
update public.profiles set simulation_consent = true, simulation_consent_at = now() where id = '33333333-3333-3333-3333-333333333333';

\echo 'LAB GATEWAY TESTS PASSED'
