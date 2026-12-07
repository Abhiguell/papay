-- Tests for migration 0005: roles, account status, simulation consent,
-- audit log and admin read-only functions.
-- Runs after 10_wallet_tests.sql (reuses its users alice/bob/carol and t.*).
\set ON_ERROR_STOP 1
\set QUIET 1

reset role;
select set_config('request.jwt.claims', '', false);

-- ---------------------------------------------------------------------------
-- Defaults preserve existing users
-- ---------------------------------------------------------------------------
select t.ok((select count(*) from public.profiles where role = 'user' and account_status = 'active' and not simulation_consent) = 3,
            'existing profiles default to active users without consent');
select t.ok((select count(*) from public.wallets) = 3, 'wallets untouched by migration');

-- Promote Alice through the owner-only helper
select t.ok((private.set_user_role('alice@papay.test', 'admin') ->> 'role') = 'admin', 'owner can promote admin');
select t.ok((select count(*) from public.audit_log where action = 'account.role_changed') = 1, 'role change audited');
select t.fails($$select private.set_user_role('nobody@papay.test', 'admin')$$, 'tidak ditemukan', 'promote unknown email fails');
select t.fails($$select private.set_user_role('bob@papay.test', 'root')$$, 'admin atau user', 'invalid role rejected');

-- ---------------------------------------------------------------------------
-- Users cannot escalate
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);

select t.fails($$update public.profiles set role = 'admin' where id = auth.uid()$$, 'permission denied', 'user cannot set own role');
select t.fails($$update public.profiles set account_status = 'suspended' where id = auth.uid()$$, 'permission denied', 'user cannot set own status');
select t.fails($$update public.profiles set simulation_consent = true where id = auth.uid()$$, 'permission denied', 'consent column not directly writable');
select t.fails($$select private.is_admin()$$, 'permission denied', 'private helpers unreachable');
select t.fails($$select private.set_user_role('bob@papay.test', 'admin')$$, 'permission denied', 'user cannot call promote helper');
select t.ok((select role from public.profiles where id = auth.uid()) = 'user', 'user can read own role');
select t.ok((select count(*) from public.profiles) = 1, 'user still sees only own profile');

-- Admin functions refuse normal users (the refusal is returned, so it can be logged)
select t.ok((public.admin_overview() -> 'error' ->> 'code') = 'forbidden', 'user cannot read admin overview');
select t.ok(not (public.admin_overview() ? 'total_users'), 'refusal carries no data');
select t.ok((public.admin_list_users() -> 'error' ->> 'message') like '%khusus admin%', 'user cannot list users');
select t.ok((public.admin_recent_audit() -> 'error' ->> 'code') = 'forbidden', 'user cannot read audit log via rpc');
select t.ok((public.admin_security_attempts() -> 'error' ->> 'code') = 'forbidden', 'user cannot read the attempt log');
select t.fails($$select * from public.security_attempts$$, 'permission denied', 'user cannot read security_attempts table');
select t.fails($$select * from public.audit_log$$, 'permission denied', 'user cannot read audit_log table');
select t.fails($$insert into public.audit_log (action) values ('forged.entry')$$, 'permission denied', 'user cannot forge audit entries');

-- Normal profile edits still work
update public.profiles set phone = '081234567890' where id = auth.uid();
select t.ok((select phone from public.profiles where id = auth.uid()) = '081234567890',
            'user can still edit allowed profile columns');

-- ---------------------------------------------------------------------------
-- Simulation consent
-- ---------------------------------------------------------------------------
select t.ok((public.set_simulation_consent(true) ->> 'simulation_consent')::boolean, 'user opts in');
select t.ok((select simulation_consent and simulation_consent_at is not null from public.profiles where id = auth.uid()), 'consent and timestamp stored');
select t.ok((public.set_simulation_consent(true) ->> 'simulation_consent')::boolean, 'opt in again is a no-op');
select t.fails($$select public.set_simulation_consent(null)$$, 'wajib diisi', 'null consent rejected');

reset role;
select t.ok(private.is_simulation_eligible('22222222-2222-2222-2222-222222222222'), 'opted-in user is eligible');
select t.ok(not private.is_simulation_eligible('33333333-3333-3333-3333-333333333333'), 'user without consent not eligible');
select t.ok(not private.is_simulation_eligible('11111111-1111-1111-1111-111111111111'), 'admin not eligible');
select t.ok(not private.is_simulation_eligible('99999999-9999-9999-9999-999999999999'), 'unknown id not eligible');
select t.ok((select count(*) from public.audit_log where action = 'simulation.consent_granted') = 1, 'consent grant audited once');

-- Revoke: immediately ineligible
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);
select t.ok(not (public.set_simulation_consent(false) ->> 'simulation_consent')::boolean, 'user opts out');
reset role;
select t.ok(not private.is_simulation_eligible('22222222-2222-2222-2222-222222222222'), 'revoked consent makes user ineligible');
select t.ok((select count(*) from public.audit_log where action = 'simulation.consent_revoked') = 1, 'consent revoke audited');

-- Suspended user is not eligible even with consent
update public.profiles set simulation_consent = true, simulation_consent_at = now() where id = '33333333-3333-3333-3333-333333333333';
select t.ok(private.is_simulation_eligible('33333333-3333-3333-3333-333333333333'), 'carol eligible before suspension');
update public.profiles set account_status = 'suspended' where id = '33333333-3333-3333-3333-333333333333';
select t.ok(not private.is_simulation_eligible('33333333-3333-3333-3333-333333333333'), 'suspended user not eligible');

-- Constraint: admins cannot hold consent
select t.fails($$update public.profiles set simulation_consent = true where id = '11111111-1111-1111-1111-111111111111'$$,
               'profiles_admin_no_consent', 'admin consent blocked by constraint');

-- Admin cannot opt in through the RPC
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.fails($$select public.set_simulation_consent(true)$$, 'tidak dapat menjadi target', 'admin cannot opt in');

-- ---------------------------------------------------------------------------
-- Admin read-only access
-- ---------------------------------------------------------------------------
select t.ok((public.admin_overview() ->> 'total_users')::int = 3, 'admin overview counts users');
select t.ok((public.admin_overview() ->> 'active_users')::int = 2, 'admin overview counts active users');
select t.ok((public.admin_overview() ->> 'admin_users')::int = 1, 'admin overview counts admins');
select t.ok((public.admin_overview() ->> 'total_wallets')::int = 3, 'admin overview counts wallets');
select t.ok((public.admin_overview() ->> 'total_transactions')::int > 0, 'admin overview counts transactions');
select t.ok(not (public.admin_overview() ? 'total_balance'), 'overview exposes no balances');

select t.ok((public.admin_list_users() ->> 'total')::int = 3, 'admin lists all users');
select t.ok((public.admin_list_users(p_search => 'BOB') -> 'users' -> 0 ->> 'email') = 'bob@papay.test', 'search is case-insensitive');
select t.ok((public.admin_list_users(p_search => '%') ->> 'total')::int = 0, 'LIKE wildcards are literal');
select t.ok((public.admin_list_users(p_role => 'admin') ->> 'total')::int = 1, 'filter by role');
select t.ok((public.admin_list_users(p_status => 'suspended') ->> 'total')::int = 1, 'filter by status');
select t.ok((public.admin_list_users(p_consent => true) ->> 'total')::int = 1, 'filter by consent');
select t.ok((public.admin_list_users(p_limit => 500) ->> 'limit')::int = 100, 'page size capped at 100');
select t.ok((public.admin_list_users(p_search => '22222222-2222-2222-2222-222222222222') ->> 'total')::int = 1, 'search by user id');
select t.ok(not ((public.admin_list_users() -> 'users' -> 0) ?| array['balance','encrypted_password','phone']),
            'user directory exposes only safe fields');
select t.fails($$select public.admin_list_users(p_role => 'root')$$, 'tidak valid', 'invalid role filter rejected');
select t.ok(jsonb_array_length(public.admin_recent_audit(5)) between 1 and 5, 'admin reads recent audit entries');

-- Admin gets NO extra row access to other users' data
select t.ok((select count(*) from public.profiles) = 1, 'admin sees only own profile row directly');
select t.ok((select count(*) from public.wallets) = 1, 'admin sees only own wallet');
select t.ok((select count(*) from public.transactions t2 join public.wallets w on w.id = t2.wallet_id
              where w.user_id <> auth.uid()) = 0, 'admin cannot read other users transactions');
select t.ok((select count(*) from public.notifications where user_id <> auth.uid()) = 0, 'admin cannot read other users notifications');
select t.fails($$update public.profiles set role = 'user' where id = auth.uid()$$, 'permission denied', 'admin cannot change roles from the app');

-- Suspended admin loses admin access
reset role;
update public.profiles set account_status = 'suspended' where id = '11111111-1111-1111-1111-111111111111';
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.ok((public.admin_overview() -> 'error' ->> 'code') = 'forbidden', 'suspended admin denied');

-- Every denied admin call above was logged with the caller's ID and email.
reset role;
select t.ok((select sum(attempts) from public.security_attempts
              where action = 'admin.function_denied' and email = 'bob@papay.test') >= 5, 'bob''s admin attempts logged and counted');
select t.ok((select count(*) from public.security_attempts
              where action = 'admin.function_denied' and email = 'bob@papay.test') = 1, 'repeats in the same hour share one row');
select t.ok(exists (select 1 from public.security_attempts
                     where action = 'admin.function_denied' and user_id = '11111111-1111-1111-1111-111111111111'),
            'suspended admin attempt logged');

-- Anonymous
reset role;
update public.profiles set account_status = 'active' where id in ('11111111-1111-1111-1111-111111111111', '33333333-3333-3333-3333-333333333333');
set role anon;
select t.fails($$select public.admin_overview()$$, 'permission denied', 'anon cannot call admin overview');
select t.fails($$select public.set_simulation_consent(true)$$, 'permission denied', 'anon cannot set consent');
reset role;
select set_config('request.jwt.claims', '', false);

\echo 'ROLE AND ADMIN TESTS PASSED'
